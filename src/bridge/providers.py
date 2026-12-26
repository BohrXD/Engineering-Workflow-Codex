"""A04. Read-only resolution from a sealed release and trusted controller facts.

A15 maps authorized roots to the same relative paths on cache or offline media.
Only 'bundle' records are portable inputs. 'external' records describe existing,
separately installed software and local additions. Never copy account state.
The archive manifest independently binds the A1 source, including this module.
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import stat

from bridge import compat
from bridge.protocol import LOCK_PATH, make_ref, parse_envelope, validate_components, verify_ref
from core.decode import MAX_BYTES, canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, require


_LOCK = Path(__file__).resolve().parents[1] / LOCK_PATH
_LOCK_SHA256 = "ffddd1f5ee9806749859bb7ad94b574856be11cad29cd7776101e0a96a5c0305"


def release_lock(level="L2"):
    """The application pins the exact reviewed bytes, not a caller-supplied URL."""
    try:
        with _LOCK.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ValueError("MISSING") from exc
    require(hashlib.sha256(raw).hexdigest() == _LOCK_SHA256, "STALE")
    lock = strict_loads(raw)
    validate_components([row["id"] for row in lock["components"]], level)
    return lock


class _LocalRoots(Mapping):
    """Iterating media keys must not require a running desktop or any plugins."""
    def __init__(self, fixed, *, slot=None):
        self.fixed = fixed
        self.slot = slot

    def __iter__(self):
        yield from self.fixed
        yield "desktop"
        yield "plugin"

    def __len__(self):
        return len(self.fixed) + 2

    def __contains__(self, key):
        return key in self.fixed or key in ("desktop", "plugin")

    def __getitem__(self, key):
        if key == "desktop":
            return Path(observe_host(methods=["auto"])["components"]["codex"]["root"])
        if key == "plugin":
            return Path(observe_host()["components"]["superpowers"]["root"])
        return self.fixed[key]


def local_roots(*, skilling=None):
    """安装态只认本次活动或试用版本实际登记的供料，开发取材另走 source_roots。"""
    base = _LOCK.parents[1]
    if base.name == "base" and base.parent.parent.name in ("A1", "P1"):
        from bridge.supply import installed
        require(skilling is None, "SCOPE")
        return installed(base).roots()
    return source_roots(**({} if skilling is None else {"skilling": skilling}))


def source_roots(*, skilling=Path("D:/skilling")):
    """Explicit Windows x64 defaults. No PATH search or project discovery.

    The installer may supply equivalent, authorized media roots instead.
    'skills' only addresses individually named installed skill directories.
    """
    home = Path.home()
    local = home / "AppData/Local"
    programs = local / "Programs"
    system = Path("C:/Program Files")
    return _LocalRoots({
        "tools": programs / "CodexTools",
        "git": system / "Git",
        "python": programs / "Python/Python312",
        "psmux": local / "Microsoft/WinGet/Packages/marlocarlo.psmux_Microsoft.Winget.Source_8wekyb3d8bbwe",
        "bmad": programs / "BMadMethod",
        "spec": programs / "GitHubSpecKit",
        "skilling": Path(skilling),
        "skills": home / ".codex/skills",
    })


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _file(path, info):
    require(stat.S_ISREG(info.st_mode) and not _reparse(info), "SCOPE")
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "STALE")
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.lstat()
    require(os.path.samestat(info, after) and info.st_size == after.st_size
            and info.st_mtime_ns == after.st_mtime_ns, "STALE")
    return sha


def measure(path, *, exclude=(), pnpm=False):
    """Trees hash concatenated I02 rows [relative name, size, SHA256] in UTF-8
    order. Exclusions are literal names in the pinned recipe. Never traverse
    pnpm junctions. Bind each link to its in-tree target name, also inventoried.
    """
    path = Path(path)
    if os.name == "nt" and pnpm and path.is_absolute() and not path.drive.startswith("\\"):
        require(".." not in path.parts, "SCOPE")
        path = Path("\\\\?\\" + str(path))
    top = path.lstat()
    require(not _reparse(top), "SCOPE")
    if stat.S_ISREG(top.st_mode):
        return dict(kind="file", count=1, size=top.st_size, sha256=_file(path, top))
    require(stat.S_ISDIR(top.st_mode), "SCOPE")
    rows, links = [], []
    pending = [path]
    while pending:
        directory = pending.pop()
        for item in directory.iterdir():
            if (item.name in exclude or item.name in {".git", ".omx", ".cache", "__pycache__"}
                    or item.name.endswith((".pyc", ".pyo", ".log"))):
                continue
            name = safe_relative(item.relative_to(path).as_posix())
            info = item.lstat()
            if _reparse(info):
                require(pnpm and item.is_junction(), "SCOPE")
                target = Path(os.readlink(item).removeprefix("\\\\?\\"))
                base = Path(str(path).removeprefix("\\\\?\\"))
                require(target.is_relative_to(base) and ".." not in target.parts, "SCOPE")
                links.append((name, safe_relative(target.relative_to(base).as_posix())))
            elif stat.S_ISDIR(info.st_mode):
                pending.append(item)
            else:
                rows.append([name, info.st_size, _file(item, info)])
    require(rows, "MISSING")
    if links:
        names = {row[0] for row in rows}
        for name, target in links:
            require(target + "/package.json" in names, "MISSING")
            rows.append([name, 0, "junction:" + target])
    h = hashlib.sha256()
    for row in sorted(rows):
        h.update(canonical(row))
    return dict(kind="tree", count=len(rows), size=sum(r[1] for r in rows), sha256=h.hexdigest())


def verify_artifact(path, artifact):
    """Call again against staged bytes before use. Does not authorize a copy."""
    try:
        actual = measure(path, exclude=artifact.get("exclude", ()), pnpm=artifact.get("pnpm", False))
    except OSError as exc:
        raise ValueError("MISSING") from exc
    require(all(artifact.get(k) == v for k, v in actual.items()), "STALE")
    return actual["sha256"]


def _selection(methods):
    lock = release_lock()
    routes = lock["routes"]
    indexed = {row["id"]: row for row in lock["components"]}
    if methods is None:
        methods, selected = list(routes), indexed
    else:
        require(isinstance(methods, (list, tuple)) and all(type(m) is str for m in methods), "SCHEMA")
        require(all(m in routes for m in methods), "MISSING")
        pending = [routes[m]["selected"] for m in methods]
        selected = {}
        while pending:
            key = pending.pop()
            if key not in selected:
                selected[key] = indexed[key]
                pending.extend(indexed[key]["requires"])
    entries = {routes[m]["entry"] for m in methods if routes[m]["selected"] == "superpowers"}
    return selected, entries


def observe_host(*, methods=None):
    """Re-probe host-managed dependencies, without scanning offline media.

    The caller separately checks current session, native events and permissions.
    A changed fingerprint requires fresh checks before using prior observations.
    """
    return compat.observe(*_selection(methods))


def _artifact_hash(row):
    if "hostContract" not in row:
        return digest(row["artifacts"])
    # Bind fixed local additions AND the stable host contract, never observed
    # package versions, process IDs, skills directories or runtime hashes.
    return digest({key: row[key] for key in ("id", "version", "hostContract", "probes",
                                              "artifacts", "family", "publisher", "source") if key in row})


def _artifact_path(provider, item, roots, deps, bundle_roots):
    if item["mode"] == "bundle" and bundle_roots is not None:
        roots = bundle_roots
    relative = item["path"]
    if provider == "opa" and deps is not None:
        require(item["mode"] == "external" and item["root"] == "tools"
                and relative == "engineering-workflow-core/deps/opa/opa.exe", "STALE")
        base, relative = Path(deps), "opa/opa.exe"
    else:
        require(item["root"] in roots, "MISSING")
        base = Path(roots[item["root"]])
    require(base.is_absolute() and ".." not in base.parts and not base.drive.startswith("\\"), "SCOPE")
    for parent in reversed(base.parents):
        require(not _reparse(parent.lstat()), "SCOPE")
    for part in safe_relative(relative).split("/"):
        info = base.lstat()
        require(stat.S_ISDIR(info.st_mode) and not _reparse(info), "SCOPE")
        base /= part
    return base


def verify_artifacts(roots, *, bundle_roots=None, methods=None, observation=None, deps=None,
                     measurements=None):
    """Return ID -> aggregate hash only when all locked sources match.

    A15 may pass one trusted {root: directory} mapping for external tools and
    a separate bundle_roots mapping for extracted media. No fallback between
    the two. With bundle_roots omitted, verify the build machine's inputs.
    By default the entire release is checked. Pass a list of method names for
    just their transitive closure. A supplied empty observation dict receives
    live host evidence only after every check succeeds. With deps specified,
    only the private EW_DEPS/opa/opa.exe can satisfy the OPA requirement.
    """
    require(observation is None or type(observation) is dict and not observation, "SCHEMA")
    require(measurements is None or type(measurements) is dict and not measurements, "SCHEMA")
    components, entries = _selection(methods)
    slot = getattr(roots, "slot", None)
    jobs, checked = [], {}
    for name, row in components.items():
        if slot is not None:
            checked[name] = verifyMaterial(row, roots, deps=deps, bundle_roots=bundle_roots)
            continue
        require(row["artifactHash"] == _artifact_hash(row), "STALE")
        for item in row["artifacts"]:
            try:
                jobs.append((_artifact_path(row["id"], item, roots, deps, bundle_roots), item))
            except OSError as exc:
                raise ValueError("MISSING") from exc
    # Independent read-only roots. Bound parallel open handles and memory.
    with ThreadPoolExecutor(max_workers=5) as pool:
        jobs = [pool.submit(verify_artifact, *job) for job in jobs]
        for job in jobs:
            job.result()
    if slot is not None:
        slot.recheck()
    current = compat.observe(components, entries)
    if type(roots) is not _LocalRoots:
        for component, key in (("codex", "desktop"), ("superpowers", "plugin")):
            if component in components:
                require(key in roots, "MISSING")
                require(Path(roots[key]) == Path(current["components"][component]["root"]), "SCOPE")
    if observation is not None:
        observation.update(current)
    if measurements is not None:
        measurements.update(checked)
    # I07 原协议返回逻辑 ID，不能以其代替独立实测值。
    return {key: row["artifactHash"] for key, row in components.items()}


def resolveProvider(env, *, request, capability, emit):
    """Use a fresh operation. Inputs are Request(opId), Lock('release'),
    Capability(opId) in the envelope namespace. The controller authenticates
    current observations, ownership and read rights before supplying capability.
    No user preference, transport or assurance level can replace a named method.
    """
    env = parse_envelope(canonical(env))
    require(env["action"] == "resolveProvider", "SCOPE")
    require(type(request) is dict and request.keys() == {"requested", "acquisition", "level"}, "SCHEMA")
    require(type(capability) is dict and capability.keys() == {
        "requested", "selected", "entry", "state", "conflict", "artifacts"}, "SCHEMA")
    lock = release_lock(request["level"])
    project = env.get("projectRef")
    op = env["opId"]
    require(len(env["inputs"]) == 3, "SCHEMA")
    req, pinned, observed = env["inputs"]
    verify_ref(req, "Request", op, request, project_ref=project)
    verify_ref(pinned, "Lock", "release", lock, project_ref=project)
    verify_ref(observed, "Capability", op, capability, project_ref=project)
    name = request["requested"]
    require(type(name) is str and request["acquisition"] in ("cache", "offline", "https"), "SCHEMA")
    require(name in lock["routes"], "MISSING")
    route = lock["routes"][name]
    require(capability["conflict"] is False and name == capability["requested"]
            and all(capability[k] == v for k, v in route.items()), "CONFLICT")
    require(capability["state"] == "PROVED", "UNKNOWN")
    components = {c["id"]: c for c in lock["components"]}
    observed_hashes = capability["artifacts"]
    require(type(observed_hashes) is dict and observed_hashes.keys() <= components.keys(), "SCHEMA")
    pending = [route["selected"]]
    checked = set()
    while pending:
        key = pending.pop()
        if key in checked:
            continue
        require(key in observed_hashes, "MISSING")
        require(observed_hashes[key] == components[key]["artifactHash"], "STALE")
        checked.add(key)
        pending.extend(components[key]["requires"])
    choice = components[route["selected"]]
    body = dict(requested=name, selected=choice["id"], version=choice["version"],
                acquisition=request["acquisition"], artifactHash=choice["artifactHash"],
                lockRef=pinned, capability=observed, conflict=False)
    ref = make_ref("ProviderPlan", op, body, project_ref=project)
    emit(ref, body)
    return ref


# EW12/I07 extends the reviewed release by reference. No candidate can change
# the selected core, the standalone CLI, or an A1 route through this port.
_MATRIX_SHA256 = "c9931ccb08b623c79ad24f4f8f4dce13f8c89008bcd89a02f50bc286de1c9c47"


def compatibility():
    """Read the current immutable combination for I21/I32. No trial promotions."""
    raw = compat.checked_file(_LOCK.with_name("compatibility.json"), metadata=True)
    require(hashlib.sha256(raw).hexdigest() == _MATRIX_SHA256, "STALE")
    matrix = strict_loads(raw)
    lock = release_lock()
    rows = {row["id"]: row for row in lock["components"]}
    require(matrix["releaseLock"] == _LOCK_SHA256 and matrix["platform"] == lock["platform"]
            and matrix["exact"] == {k: r["version"] for k, r in rows.items() if "hostContract" not in r}
            and matrix["host"].keys() == {k for k, r in rows.items() if "hostContract" in r}
            and all(r["artifactHash"] == _artifact_hash(r) for r in rows.values()), "STALE")
    ew = rows["engineering-workflow"]
    require(matrix["core"] == dict(version=ew["core"]["version"], lock=ew["core"]["lockSHA256"],
                                    archive=ew["artifacts"][0]["sha256"]), "STALE")
    return matrix, rows


# 原版归档是独立读取的输入。只绑定已发布声明与外置技能指纹，禁止从运行树补读开发材料。
BASE_ARCHIVE = "1f08b37a9b0b1464f20b11ba40cb1049027d4e4d5a040fa9585d4c4c182d950c"


def _slots(matrix, name):
    # 宿主能力和本机补丁都不能从普通离线观测推断。
    return ["installed"] if name in matrix["host"] or name == matrix["patches"] else list(matrix["order"])


def recovery_catalogue(*, runtime=None):
    """I07 供料合同。槽位是可查来源，实际使用须另核本次权利、主机、字节和探针。"""
    matrix, rows = compatibility()
    for name, row in rows.items():
        restricted = name == matrix["patches"]
        row["slots"] = _slots(matrix, name)
        row["target"] = "origin-machine" if restricted else "authorized-win32-x64"
        row["cleanup"] = "preserve-source"
        if name == "opa":
            row["slots"].append("https")
            row["destination"] = "opa/opa.exe"
            row["cleanup"] = "preserve-source; installer retires only owned unreferenced dependency slots"
    # 两个原声明由 1.1 release.json 固定。外置技能既不在组件锁中，也不是内置模块文件。
    bro = dict(name="bro", sha256="b4500eb2edd06b649e54c919a7b507acdf73b026c48b3796a899857e4c5a870b")
    modules = {}
    for name, size, checksum in (
        ("ew.context", 1185, "ccd84555054ce87e4b95f3861e7c374bb2dab2d34c8b49b6a9df121b551e57f3"),
        ("local.bro", 562, "9382ee5aa3a091643f0d000a1dc16cd4f908bcff4a7f0a0cb94b88b5a0e4bef8"),
    ):
        modules[name] = dict(id=name, version="1.0.0", api="EW.Ext/1.0", source="local",
                             license="LicenseRef-Local", path="modules/" + name + "/module.json",
                             size=size, sha256=checksum, target="private-runtime", probes=["declaration", "handler"],
                             recovery="I19 verified runtime projection", cleanup="installer-owned projection")
    modules["local.bro"]["external"] = bro
    skill = dict(id="bro", source="app.skills/list", license=None, version=None, slots=["installed"],
                 requires=["codex"], target="origin-machine", cleanup="preserve-source",
                 probes=["enabled-user-entry", "path", "frontmatter", "digest"],
                 recovery="Verify the existing enabled user skill only. No transfer license or fetch source.",
                 artifacts=[dict(mode="external", root="skills", path="bro/SKILL.md", kind="file",
                                 count=1, size=None, sha256=bro["sha256"])])
    if runtime is not None:
        # 已核 EW.Supply/1 按本设备新授权使用。不改变旧版物料锁和旧机历史。
        from bridge.supply import Slot
        require(isinstance(runtime, Slot), "SCOPE")
        runtime.recheck()
        for row in (rows[matrix["patches"]], skill):
            row.update(target="authorized-win32-x64", supply=runtime.binding["rights"],
                       recovery="Use the signed supply index and verify current device rights.")
        for name, row in rows.items():
            row["deployment"] = runtime.deployment(name)
        rows[matrix["patches"]]["license"] = "MIT and EW authored changes"
        skill.update(license="LicenseRef-EW-Authored", version="sha256:" + bro["sha256"])
    return dict(components=rows, modules=modules, externalSkills={"bro": skill},
                acquisition=release_lock()["acquisition"], baseArchive=BASE_ARCHIVE)


def combination(version, source):
    """从受审版本和构建仓实测来源生成待核输入。此函数不签发版本或归档回执。"""
    require(type(version) is str and re.fullmatch(r"1\.2\.0-d01\.[1-9][0-9]*", version), "INCOMPATIBLE")
    require(type(source) is dict and source.keys() == {"commit", "changed", "created"}
            and source["changed"] == [] and type(source["commit"]) is str
            and re.fullmatch("[a-f0-9]{40}", source["commit"]) and source["commit"] != "0" * 40, "STALE")
    _instant(source["created"])
    require(len(source["created"]) == 20, "CLOCK")
    matrix, _ = compatibility()
    lock = release_lock()
    return dict(schema="EW12/I07", version=version, source=dict(source, changed=[]),
                platform=matrix["platform"], core=matrix["core"],
                basis=dict(version=lock["version"], releaseLock=matrix["releaseLock"],
                           lockObject=digest(lock), compatibility=_MATRIX_SHA256,
                           catalogue=digest(recovery_catalogue())))


def verifyCombination(product, *, expected):
    """expected 必须由控制器独立取得，绑定已核源码、批准版号和本轮构建。"""
    require(type(product) is dict and type(expected) is str and digest(product) == expected, "STALE")
    fresh = combination(product.get("version"), product.get("source"))
    require(canonical(product) == canonical(fresh), "STALE")
    return fresh


def verifyMaterial(row, roots, *, deps=None, bundle_roots=None):
    """Controller measurement for one pinned component on authorized local roots.

    Supply the row from compatibility(), never from a project. This is an
    integrity measurement only. Retain source/rights and probe evidence
    separately and remeasure the actual staging tree before use. When
    supplied, deps is the sole runtime dependency root for OPA and
    bundle_roots is the sole source of bundled artifacts.
    """
    require(row["artifactHash"] == _artifact_hash(row), "STALE")
    slot = getattr(roots, "slot", None)
    if slot is not None:
        from bridge.supply import Slot
        require(isinstance(slot, Slot) and type(roots) is _LocalRoots and
                roots.fixed == slot.roots().fixed and
                slot.logical_id(row["id"]) == row["artifactHash"], "SCOPE")
        result = slot.measure(row["id"], bundle_roots=bundle_roots, deps=deps)
        require("deployment" not in row or result == row["deployment"], "STALE")
        return result
    require("deployment" not in row, "SCOPE")
    try:
        for item in row["artifacts"]:
            verify_artifact(_artifact_path(row["id"], item, roots, deps, bundle_roots), item)
        if row.get("patches"):
            deployed = Path(roots["tools"]) / "bin/node_modules/oh-my-codex/dist"
            for path, images in row["patches"].items():
                require(compat.checked_file(deployed / safe_relative(path)) == images["accepted"], "STALE")
    except OSError as exc:
        raise ValueError("MISSING") from exc
    return row["artifactHash"]


def _instant(stamp):
    """Compare valid UTC seconds and canonical fractional digits without rounding."""
    require(type(stamp) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", stamp), "CLOCK")
    seconds, _, fraction = stamp[:-1].partition(".")
    try:
        return datetime.fromisoformat(seconds), fraction.rstrip("0")
    except ValueError:
        raise ValueError("CLOCK") from None


def _material(row, item, slot, previous):
    keys = {"source", "license", "version", "location", "authorized", "host", "patches", "artifactHash"}
    if slot != "installed":
        keys.add("independent")
        require(item.get("independent") is True and item["location"] != previous, "SCOPE")
    require(type(item) is dict and item.keys() == keys, "SCHEMA")
    require(item["authorized"] is True and item["source"] == row["source"]
            and item["license"] == row["license"], "SCOPE")
    for key in ("location", "artifactHash"):
        require(type(item[key]) is str and re.fullmatch("[a-f0-9]{64}", item[key]), "SCHEMA")
    version = item["version"]
    require(type(version) is str and version.strip(), "SCHEMA")
    compat.check_host(row, version, item["host"])
    if "hostContract" not in row and version != row["version"]:
        # An incompatible personal installation is never a candidate. Only
        # independent, explicitly authorized media may supply the exact tool.
        require(slot == "installed", "INCOMPATIBLE")
        return False
    require(item["artifactHash"] == row["artifactHash"]
            and item["patches"] == row.get("patches", {}), "STALE")
    return True


def _original(tx, history, ref):
    data = history.resolve(tx, ref.copy())
    require(data is not None, "UNKNOWN")
    raw = canonical(data)
    require(hashlib.sha256(raw).hexdigest() == ref["digest"], "STALE")
    return strict_loads(raw)


def _choose(tx, provider, history, token, inspect, view, runtime):
    from bridge.registry import validatePayload, validateRef

    matrix, rows = compatibility()
    if runtime is not None:
        rows = recovery_catalogue(runtime=runtime)["components"]
    require(type(provider) is str and provider in rows, "SCOPE")
    values = validatePayload("Config", view["effective"])["values"]
    settings = {entry["key"]: entry["value"] for entry in values["entries"]}
    require(settings.get("provider", provider) == provider
            and provider in settings.get("providers", [provider]), "SCOPE")
    now = _instant(view["context"]["at"])
    deadlines = [view["nextChange"]] if "nextChange" in view else []
    refs, probes, chosen, seen = [], [], {}, {}

    def read(reference, query):
        require(type(reference) is dict and reference.get("version") == "1.0.0", "UNKNOWN")
        ref = validateRef(reference, "Evidence")
        require(seen.setdefault(ref["key"], ref["digest"]) == ref["digest"], "CONFLICT")
        body = _original(tx, history, ref)
        require(type(body) is dict and canonical(body["query"]) == canonical(query), "STALE")
        require(now < _instant(body["expires"]), "UNKNOWN")
        deadlines.append(body["expires"])
        refs.append(ref)
        return ref, body

    def select(name):
        if name in chosen:
            return chosen[name]["fingerprint"]
        row = rows[name]
        deps = {dep: select(dep) for dep in row["requires"]}
        slots = _slots(matrix, name)
        previous = None
        for slot in slots:
            query = dict(provider=name, slot=slot, dependencies=deps, config=token,
                         offline=settings.get("offline", False), lock=_MATRIX_SHA256)
            source, obs = read(inspect(tx, strict_loads(canonical(query))), query)
            if obs["state"] == "MISSING":
                require(obs.keys() == {"state", "query", "expires"}, "SCHEMA")
                continue
            require(obs["state"] == "PRESENT" and obs.keys() == {
                    "query", "state", "expires", "material", "probe"}, "UNKNOWN")
            item = obs["material"]
            require(type(item) is dict, "SCHEMA")
            compatible = _material(row, item, slot, previous)
            fingerprint = digest([query, item])
            ref, result = read(obs["probe"], query)
            require(result.keys() == {"query", "fingerprint", "expires", "checks"}
                    and result["fingerprint"] == fingerprint, "STALE")
            checks = result["checks"]
            require(type(checks) is dict and checks.keys() == set(row["probes"])
                    and all(type(v) is bool for v in checks.values()), "UNKNOWN")
            probes.append(ref)
            if not compatible or not all(checks.values()):
                require(slot == "installed" and name not in matrix["host"], "MISSING")
                previous = item["location"]
                continue
            chosen[name] = dict(provider=name, version=item["version"], source=source,
                                fingerprint=fingerprint)
            if slot != "installed":
                chosen[name]["fallback"] = source
            return fingerprint
        raise ValueError("MISSING")

    select(provider)
    verdict = dict(chosen[provider], probes=probes, status="PROVED", expires=min(deadlines, key=_instant))
    for ref in refs:
        _original(tx, history, ref)
    return validatePayload("Capability", dict(verdict=verdict)), refs


@dataclass(frozen=True)
class SupplyInspector:
    """把本次已核供应槽和读端作为同一个 I07 输入传给所有消费者。"""
    runtime: object
    reader: Callable

    def __call__(self, tx, query):
        return self.reader(tx, query, runtime=self.runtime)


def selectCompatible(tx, provider, *, history, expected, inspect, capture=None, runtime=None):
    """EW12/I07 read-only selection in the caller's I03 transaction.

    expected is I28's current token. Controller-only inspect(tx, query) returns
    an authorized Evidence ref per slot. It must freshly verify the local
    material (verifyMaterial), identity (observe for hosts), read scope,
    location identity, independent storage, license, and probe originals for
    this configuration and exact dependency fingerprints. No network or
    acquisition. The controller serializes invalidation with the I03 epoch.
    history.resolve retrieves these originals, including missing observations.
    An observation binds query, state (MISSING/PRESENT) and expires. PRESENT
    adds material and a probe ref. The probe binds query, expires, all checks
    and fingerprint=digest([query, material]). References follow dependency
    order. No observation or missing source means HOLD, never implicit absence.

    capture receives a detached Capability body on success. Recheck at use.
    This is neither a registry write nor permission to activate a tool.
    """
    from bridge.config_history import resolveAsOf
    from bridge.registry import validateRef
    try:
        if isinstance(inspect, SupplyInspector):
            require(inspect.runtime is not None and (runtime is None or runtime is inspect.runtime), "SCOPE")
            runtime = inspect.runtime
        else:
            require(runtime is None, "SCOPE")
        token = validateRef(expected, "EW12.CurrentConfig")
        views = []
        reply = resolveAsOf(tx, history=history, expected=token, capture=views.append)
        if (reply["result"], reply["reason"]) != ("OK", "CURRENT"):
            return reply
        seq = tx.seq
        body, refs = _choose(tx, provider, history, token, inspect, views[0], runtime)
        reply = resolveAsOf(tx, history=history, expected=token, capture=views.append)
        if (reply["result"], reply["reason"]) != ("OK", "CURRENT"):
            return reply
        last = views[-1]["context"]
        current = strict_loads(canonical(history.current(tx)))
        require(tx.seq == seq and canonical(current) == canonical(dict(last, at=current["at"])), "STALE")
        require(_instant(last["at"]) <= _instant(current["at"]) < _instant(body["verdict"]["expires"]), "UNKNOWN")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "UNKNOWN"
        if reason in ("UNKNOWN", "MISSING", "CLOCK"):
            result, reason = "HOLD", "MISSING" if reason == "MISSING" else "UNKNOWN"
        elif reason in ("STALE", "CONFLICT"):
            result = reason
        else:
            result = "DENY"
            if reason not in ("SCOPE", "INCOMPATIBLE", "REVOKED"):
                reason = "SCHEMA"
        return dict(result=result, reason=reason, refs=[], held=[],
                    next=["QUERY"] if result in ("HOLD", "STALE") else [])
    if capture is not None:
        capture(body)
    return dict(result="OK", reason="PROVED", refs=[token, *refs], held=[], next=[])
