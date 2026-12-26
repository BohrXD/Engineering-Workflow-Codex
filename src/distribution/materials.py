"""EW/A1 deterministic material indexes and the separately authorized OPA bootstrap."""
from http.client import HTTPSConnection, HTTPException
import io
import os
from pathlib import Path
import re
import stat
import zipfile
from urllib.parse import urlsplit

from bridge.providers import recovery_catalogue, release_lock, verify_artifact, verifyCombination
from core.decode import canonical, strict_loads
from core.store import digest, require
from pack.build import sha
from pack.host_lock import directory, plain_read
from pack.restore import _atomic


ROOT = Path(__file__).resolve().parents[1]
DOCS = frozenset("docs/" + name + ".md" for name in ("使用说明", "模块开发", "接口与迁移", "许可"))
INDEX = "modules/index.json"


def _runtime_modules(index):
    catalogue = recovery_catalogue()
    modules = index["modules"]
    require(modules.keys() >= catalogue["modules"].keys(), "MISSING")
    for name, row in catalogue["modules"].items():
        module = modules[name]
        require(index["files"].get(row["path"]) == row["sha256"]
                and all(module.get(k) == row.get(k) for k in
                        ("id", "version", "api", "source", "license", "external")), "STALE")
    for name in modules.keys() - catalogue["modules"].keys():
        require("external" not in modules[name], "SCOPE")  # 新外置依赖须先增补恢复来源。


def derived(index, lock, created, *, product=None, expected=None):
    """旧版三参 ABI 不变。运行索引必须用独立受审的同版构建描述。"""
    require(canonical(lock) == canonical(release_lock()), "STALE")
    runtime = product is not None or expected is not None
    if runtime:
        product = verifyCombination(product, expected=expected)
        require(created == product["source"]["created"] and index.get("api") == "EW.Ext/2.0", "STALE")
        _runtime_modules(index)
    else:
        require(index.get("api") == "EW.Ext/1.0", "INCOMPATIBLE")
    rows = lock["components"]
    require(lock["routes"].keys().isdisjoint(index["modules"].keys() | index["aliases"].keys()), "CONFLICT")
    components = {}
    modules = {}
    packages, relations = [], []
    def add(name, row, comment, relation="DEPENDS_ON"):
        key = "SPDXRef-" + str(len(packages))
        source = row["source"]
        location = source if source.startswith("https://") else "NOASSERTION"
        license_id = row["license"] if row["license"] in ("MIT", "Apache-2.0") else "NOASSERTION"
        packages.append(dict(SPDXID=key, name=name, versionInfo=row["version"], downloadLocation=location,
            licenseDeclared=license_id, licenseConcluded="NOASSERTION", copyrightText="NOASSERTION",
            filesAnalyzed=False, comment=comment + " / " + row["license"] + " / see licenses.json"))
        parent = runtime and len(packages) > 1
        relations.append(dict(spdxElementId="SPDXRef-0" if parent else "SPDXRef-DOCUMENT",
                              relationshipType=relation if parent else "DESCRIBES", relatedSpdxElement=key))

    if runtime:
        add("engineering-workflow", dict(version=product["version"], source="local", license="LicenseRef-EW-Authored"),
            "Runtime commit " + product["source"]["commit"])
    for row in rows:
        name = row["id"]
        files = [a for a in row["artifacts"] if a["mode"] == "bundle"]
        notices = []
        for a in files:
            path = "media/" + a["root"] + "/" + a["path"]
            if path.endswith("/LICENSE"):
                notices.append(path)
            elif name == "bmad" and path.endswith(".tgz"):
                notices.append(path + "!package/LICENSE")
            elif name == "spec-kit" and path.endswith(".whl"):
                notices.append(path + "!specify_cli-" + row["version"] + ".dist-info/licenses/LICENSE")
            elif name == "engineering-workflow":
                notices.extend([path + "!sbom.spdx.json", path + "!offline/notices/"])
        require(not files or notices, "MISSING")
        components[name] = dict(version=row["version"], license=row["license"], source=row["source"],
            bundledNotices=notices, external=not files or len(files) != len(row["artifacts"]),
            artifacts=row["artifacts"], requires=row["requires"], modifications=row["changes"], artifactHash=row["artifactHash"])
        if runtime and name == "engineering-workflow":
            add(name + "-material-baseline", row, "Pinned material source", "GENERATED_FROM")
            add(name + "-core", dict(row, version=product["core"]["version"]), "Embedded core", "CONTAINS")
        elif runtime and "hostContract" in row:
            add(name, row, "Host contract only. Re-probe the installed version")
            if "cli" in row:
                add(name + "-cli", row["cli"], "Separately pinned CLI")
        else:
            add(name, row, "Component contract from distribution/release.lock.json")
        if runtime:
            for tool, spec in sorted(row.get("tools", {}).items()):
                add(tool, spec, "External tool required by " + name)
    for name, row in sorted(index["modules"].items()):
        files = {k: v for k, v in index["files"].items() if k.startswith("modules/" + name + "/")}
        modules[name] = dict(version=row["version"], license=row["license"], source=row["source"],
            externalReference=row.get("external"), files=files)
        add(name, row, "Module material inventory", "CONTAINS")
    licenses = dict(components=components, modules=modules)
    if runtime:
        from bridge.supply import read_id
        licenses["product"] = product
        licenses["supply"] = dict(**read_id(ROOT), policy="distribution/supply-rights.json",
                                  notice="docs/许可.md", scope="RELEASE_CANDIDATE")
    subject = product if runtime else lock
    spdx = dict(spdxVersion="SPDX-2.3", dataLicense="CC0-1.0", SPDXID="SPDXRef-DOCUMENT",
                name="Engineering-Workflow-" + subject["version"], packages=packages, relationships=relations,
                documentNamespace="https://spdx.org/spdxdocs/ew-" + ("d01-" if runtime else "a1-")
                                  + digest([index, subject, created]),
                creationInfo=dict(creators=["Tool: EW-D01" if runtime else "Tool: EW-A1"], created=created))
    return {INDEX: canonical(index), "licenses.json": canonical(licenses),
            "sbom.spdx.json": canonical(spdx)}


def _guard(authorize, query, *, runtime=None):
    """安装控制器每次从受信原件重核本次操作、权限、许可证、路径、设备、期限与停止状态。

    只接受控制器解析后的授权。evidence 是其原件引用，不能让项目文件提供回调或代填授权。
    控制器持有排他锁和写前日志，核私有暂存根、当前版本与独立来源。这里不签发权限。
    """
    from bridge.registry import validateRef

    require(callable(authorize), "SCOPE")
    if runtime is not None:
        query = dict(query, rid=runtime.rid, supply=digest(runtime.binding), targetMachine=runtime.binding["device"])

    def check():
        grant = authorize(strict_loads(canonical(query)))
        require(type(grant) is dict and grant.keys() == {"query", "originMachine", "targetMachine", "evidence"}
                and canonical(grant["query"]) == canonical(query), "SCOPE")
        machine = grant["targetMachine"]
        require(type(machine) is str and re.fullmatch("[0-9a-f]{64}", machine) and machine != "0" * 64, "SCOPE")
        if runtime is not None:
            require(machine == query["targetMachine"] == runtime.binding["device"]
                    and query["rid"] == runtime.rid == runtime.binding["rid"]
                    and query["supply"] == digest(runtime.binding), "SCOPE")
            runtime.recheck()
        if query["target"] == "origin-machine":
            require(grant["originMachine"] == machine, "SCOPE")
        validateRef(grant["evidence"], "Evidence")
        return strict_loads(canonical(grant))

    original = check()
    def recheck():
        require(check() == original, "STALE")
        return original["evidence"]
    return recheck


def read_base_media(archive, *, authorize):
    """按已批准的 1.1 整包和物料锁，只读出可复用的 media 成员。后续仍须核 C、许可和安装探针。"""
    catalogue = recovery_catalogue()
    entries = {"media/" + a["root"] + "/" + a["path"]: a for row in catalogue["components"].values()
               for a in row["artifacts"] if a["mode"] == "bundle"}
    guard = _guard(authorize, dict(action="READ_BASE_MEDIA", path=str(archive), source=catalogue["baseArchive"],
                                   target="private-build", catalogue=digest(catalogue), entries=entries))
    raw = plain_read(Path(archive), 200 << 20)
    require(sha(raw) == catalogue["baseArchive"], "STALE")
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        doc = strict_loads(src.read("release.json"))
        require(doc["lock"] == digest(release_lock())
                and {name for name in src.namelist() if name.startswith("media/")} == entries.keys(), "STALE")
        for row in catalogue["modules"].values():
            require(doc["entries"][row["path"]] == [row["size"], row["sha256"]], "STALE")
        result = {}
        for name, item in entries.items():
            data = src.read(name)
            require([len(data), sha(data)] == doc["entries"][name] == [item["size"], item["sha256"]], "STALE")
            result[name] = data
    guard()
    return result


def _supply(provider, root, path, *, runtime=None):
    catalogue = recovery_catalogue() if runtime is None else recovery_catalogue(runtime=runtime)
    rows = catalogue["components"]
    row = rows.get(provider) or catalogue["externalSkills"].get(provider)
    require(row is not None, "SCOPE")
    matches = [a for a in row["artifacts"] if (a["root"], a["path"]) == (root, path)]
    require(len(matches) == 1, "SCOPE")
    item, = matches
    if provider == "opa":
        core = plain_read(ROOT / "release/core.lock.json")
        require(sha(core) == rows["engineering-workflow"]["core"]["lockSHA256"], "STALE")
        _opa_pin(row, strict_loads(core))
    return row, item


def _request(row, item, action, slot, path):
    upstream = row.get("cli", row)
    if row["id"] == "bmad" and item["path"] == "bin/uv.exe":
        upstream = row["tools"]["uv"]
    elif row["id"] == "gstack-full" and item["path"] in ("bin/bun.cmd", "bin/node_modules/bun/bin/bun.exe"):
        upstream = row["tools"]["bun"]
    return dict(provider=row["id"], action=action, slot=slot, path=str(path), artifact=item,
                source=upstream["source"], version=upstream["version"], license=upstream["license"],
                target=row["target"], contract=digest(row))


def _local(row, item, slot, base, *, staged=False):
    require(slot in row["slots"] and slot != "https", "SCOPE")
    relative = row["destination"] if staged else item["path"]
    base = Path(base)
    require(base.is_absolute() and ".." not in base.parts and not base.drive.startswith("\\"), "SCOPE")
    path = base / relative
    return path, _request(row, item, "VERIFY", slot, path)


def _inspect(item, path, query, authorize):
    guard = _guard(authorize, query)
    # 只有真实缺项可继续查下一个槽。权限错误、重定向、损坏或不完整树必须原地停止。
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            guard()
            return None
        require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT, "SCOPE")
    directory(path.parent)
    if item["size"] is None:  # 原声明只有外置技能的字节摘要。
        data = plain_read(path)
        require(sha(data) == item["sha256"], "STALE")
        size = len(data)
    else:
        verify_artifact(path, item)
        size = item["size"]
    return dict(provider=query["provider"], path=str(path), slot=query["slot"], sha256=item["sha256"],
                size=size, evidence=guard(), written=0)


def verify_supply(provider, root, path, *, slot, base, authorize, runtime=None):
    """逐件复核逻辑根 base 下的锁定相对路径。成功只证明本次可读且材料匹配。"""
    if runtime is not None:
        catalogue = recovery_catalogue(runtime=runtime)
        row = catalogue["components"].get(provider) or catalogue["externalSkills"].get(provider)
        item = runtime.deployed(provider, root, path)
        require(row and item["mode"] == "external" and slot == "installed"
                and Path(base) == runtime.root / root, "SCOPE")
        location, request = _local(row, item, slot, base)
        guard = _guard(authorize, request, runtime=runtime)
        measured = runtime.check_group(item["sourceKey"])
        require(measured == item, "STALE")
        return dict(provider=provider, path=str(location), slot=slot, sha256=measured["sha256"],
                    sourceKey=item["sourceKey"], size=measured["size"], evidence=guard(), written=0)
    row, item = _supply(provider, root, path)
    location, request = _local(row, item, slot, base)
    result = _inspect(item, location, request, authorize)
    require(result is not None, "MISSING")
    return result


def recover_material(provider, root, path, *, sources, authorize, destination=None, online=False):
    """D104 在 I03 事务外按 installed/cache/offline 次序找原件。sources 指向各槽的逻辑根。

    外置程序及树就地验证和复用，不导出个人文件。唯一可下载项为双锁 OPA，须同时有显式
    online、独立 OPA_HTTPS 权限和受控的本版 EW_DEPS 根。不得传用户工具目录作为目标。
    结果留给安装账本，使用前还需 verifyMaterial / selectCompatible 与当前宿主探测。
    """
    row, item = _supply(provider, root, path)
    require(type(sources) is dict and sources.keys() <= set(row["slots"]) - {"https"}
            and type(online) is bool and (not online or "https" in row["slots"]), "SCOPE")
    if destination is not None:
        require(provider == "opa", "SCOPE")
        target, request = _local(row, item, "installed", destination, staged=True)
        require(all(target != Path(base) / path for base in sources.values()), "SCOPE")
        present = _inspect(item, target, request, authorize)
        if present is not None:
            return present
    result = None
    for slot in row["slots"]:
        if slot in sources:
            location, request = _local(row, item, slot, sources[slot])
            result = _inspect(item, location, request, authorize)
            if result is not None:
                break
    if destination is None:
        require(result is not None, "MISSING")
        return result
    require(result is not None or online, "MISSING")
    slot = result["slot"] if result else "https"
    stage = _request(row, item, "STAGE", slot, target)
    stage["input"] = result if result else row["source"]
    guard = _guard(authorize, stage)
    directory(destination)
    if result:
        source_guard = _guard(authorize, request)
        require(source_guard() == result["evidence"], "STALE")
        data = plain_read(location, item["size"])
    else:
        source_guard = _guard(authorize, _request(row, item, "OPA_HTTPS", slot, target))
        def before_fetch():
            guard()
            source_guard()
        data = _download(row, item, before_fetch)
    require(len(data) == item["size"] and sha(data) == item["sha256"], "STALE")
    evidence = source_guard()
    guard()
    directory(destination)
    if not os.path.lexists(target.parent):
        target.parent.mkdir()
    guard()
    source_guard()
    directory(target.parent)
    _atomic(target, data)
    verify_artifact(target, item)
    return dict(provider=provider, path=str(target), slot=slot, sha256=item["sha256"],
                size=len(data), written=len(data), evidence=guard(), sourceEvidence=evidence)


def _fetch(url, size, guard):
    # A fixed release asset can redirect to the GitHub asset CDN. No proxy credentials,
    # cookies, fallback hosts or user-provided URLs are accepted.
    for host in ("github.com", "release-assets.githubusercontent.com"):
        target = urlsplit(url)
        require(target.scheme == "https" and target.netloc == host and not target.fragment
                and target.path.startswith("/") and not target.path.startswith("//"), "SCOPE")
        guard()
        connection = HTTPSConnection(host, timeout=45)
        try:
            connection.request("GET", target.path + ("?" + target.query if target.query else ""))
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                url = response.getheader("Location")
                require(url, "MISSING")
                continue
            require(response.status == 200 and response.getheader("Content-Length") == str(size)
                    and response.getheader("Content-Encoding") is None, "MISSING")
            return response.read(size + 1)
        finally:
            connection.close()
    raise ValueError("SCOPE")


def _opa_pin(row, core):
    art, = row["artifacts"]
    original, = [a for a in core["artifacts"] if a["name"] == "opa"]
    require(art["root"] == "tools" and art["mode"] == "external" and
            original["redistribution"] == "external-only" and original["url"] == row["source"]
            and original["bytes"] == art["size"] and original["digest"] == art["sha256"]
            and art["path"] == "engineering-workflow-core/deps/opa/opa.exe", "STALE")
    require(original["version"] == row["version"] and original["license"] == row["license"]
            and original["licenseRef"]["digest"] == row["noticeSHA256"]
            and original["path"] == "opa/opa.exe", "STALE")
    return art


def _download(row, art, guard):
    try:
        data = _fetch(row["source"], art["size"], guard)
    except (OSError, HTTPException) as exc:
        raise ValueError("MISSING") from exc
    require(len(data) == art["size"] and sha(data) == art["sha256"], "STALE")
    return data


def acquire_opa(tools, authorized, guard):
    """External-only bootstrap, before OPA-dependent setup. Never replace a user file."""
    row = next(r for r in release_lock()["components"] if r["id"] == "opa")
    art = _opa_pin(row, strict_loads(plain_read(ROOT / "release/core.lock.json")))
    target = directory(tools) / art["path"]
    if os.path.lexists(target):
        directory(target.parent)
        return verify_artifact(target, art)
    require(authorized is True, "MISSING")
    data = _download(row, art, guard)
    parent = tools
    for name in Path(art["path"]).parts[:-1]:
        guard()
        parent = directory(parent) / name
        if not os.path.lexists(parent):
            parent.mkdir()
        directory(parent)
    guard()
    _atomic(target, data)
    return verify_artifact(target, art)
