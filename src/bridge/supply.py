"""EW.Supply/1 只读消费。发行签收由安装控制器提供，完整回读不授予工具执行权。"""
import ctypes
from ctypes import wintypes
from functools import lru_cache
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import stat

from adapters.isolation import _dir
from core.decode import canonical, strict_loads
from core.snapshot import _identity, safe_relative
from core.store import digest, require
from pack.host_lock import directory, plain_read


# 与 I21 Node 读端相同的固定目录合同。完整 rid 仍须由独立发行和实际安装绑定。
CATALOGUE = "08f19ef396a53f3d3efcb11d39b52e97224ee5aadc5fc6dd49bc6d11dd78cf86"
KEYS = ("bmad", "git", "python", "skills", "skilling", "spec", "tools")
OPA = "tools/engineering-workflow-core/deps/opa/opa.exe"
MAX_INDEX = 16 << 20


def _pin(value):
    require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value) and value != "0"*64, "SCHEMA")
    return value


def user_sid():
    """从当前进程令牌取得 Windows SID，不使用用户名、命令行或环境变量。"""
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    require(adv.OpenProcessToken(wintypes.HANDLE(kernel.GetCurrentProcess()), 8, ctypes.byref(token)), "IDENTITY")
    try:
        needed = wintypes.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        require(0 < needed.value <= 65536, "IDENTITY")
        buf = ctypes.create_string_buffer(needed.value)
        require(adv.GetTokenInformation(token, 1, buf, len(buf), ctypes.byref(needed)), "IDENTITY")
        ptr = ctypes.c_void_p.from_buffer(buf)
        sid = wintypes.LPWSTR()
        require(adv.ConvertSidToStringSidW(ptr, ctypes.byref(sid)), "IDENTITY")
        try:
            return sid.value
        finally:
            kernel.LocalFree(sid)
    finally:
        kernel.CloseHandle(token)


def read_id(base):
    root = directory(base) / "distribution"
    raw = plain_read(root / "supply-id.json")
    ident = strict_loads(raw)
    require(type(ident) is dict and canonical(ident) == raw and set(ident) == {"schema", "rid", "rights"}
            and ident["schema"] == "EW.SupplyId/1" and _pin(ident["rid"])
            and ident["rights"] == sha256(plain_read(root / "supply-rights.json")).hexdigest(), "STALE")
    return ident


def _extended(path):
    """只对已核目录使用 Win32 扩展路径，不将其作为可接受的外部输入。"""
    return Path("\\\\?\\" + str(path)) if os.name == "nt" else path


def _regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not _reparse(info), "IDENTITY")
    return _identity(info)


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _file(path, n, h):
    before = _regular(path)
    require(before[2] == n, "STALE")
    with path.open("rb") as handle:
        require(before == _identity(os.fstat(handle.fileno())) and
                file_digest(handle, "sha256").hexdigest() == h and
                before == _identity(os.fstat(handle.fileno())), "STALE")
    require(before == _regular(path), "STALE")


def verify_tree(root, files, dirs, links, *, child=None):
    """逐级枚举实际目录。不跟随任何重解析点，只有登记过的本树 junction 可以存在。"""
    root = directory(root)
    todo = [(_extended(root), "")]
    seen = 0
    child_seen = False
    while todo:
        folder, prefix = todo.pop()
        before = folder.lstat()
        require(stat.S_ISDIR(before.st_mode) and not _reparse(before), "IDENTITY")
        for path in folder.iterdir():
            key = prefix + path.name
            if child is not None and not prefix and key == child:
                require(child == "node_modules" and not _reparse(path.lstat()) and path.is_dir(), "SCOPE")
                child_seen = True
                continue
            if key in dirs:
                todo.append((path, key + "/"))
            elif key in links:
                require(path.is_junction() and os.readlink(path).removeprefix("\\\\?\\") ==
                        str(root / links[key]), "SCOPE")
            else:
                require(key in files, "CONFLICT")
                _file(path, *files[key])
            seen += 1
        require(_identity(before) == _identity(folder.lstat()), "STALE")
    require(seen == len(files) + len(dirs) + len(links) and (child is None or child_seen), "MISSING")


def check_marker(marker, rid, rights, streams, device, user, owner):
    require(type(marker) is dict and type(marker.get("operation")) is str and marker["operation"].strip()
            and _pin(marker.get("release")) and type(user) is str and re.fullmatch(r"S-1-\d+(?:-\d+)+", user)
            and marker == dict(schema="EW.Slot/1", rid=_pin(rid), rights=_pin(rights),
                               streams=streams, bin=streams["public"]["sha256"],
                               release=marker["release"], operation=marker["operation"],
                               device=_pin(device), user=user, owner=_pin(owner)), "SCOPE")


def _group_index(doc, files, dirs, links):
    """反算部署树。唯一嵌套组是 gstack 根下的 node_modules，严格按最长祖先。"""
    groups, targets, members = {}, {}, {}
    for group in doc["groups"]:
        source = safe_relative(group["sourceKey"])
        key = safe_relative(group["root"] + "/" + group["path"])
        require(source not in groups and key not in targets, "CONFLICT")
        groups[source] = group
        targets[key] = source
        if group["mode"] == "external":
            members[key] = []
    for key in targets:
        for i, c in enumerate(key):
            if c == "/" and key[:i] in targets:
                require((key[:i], key) == ("skills/gstack", "skills/gstack/node_modules"), "CONFLICT")
    seen_dirs = set()
    for key, (n, checksum) in files.items():
        require(type(n) is int and n >= 0, "SCHEMA")
        target = key
        while target not in members:
            require("/" in target, "SCOPE")
            target = target.rsplit("/", 1)[0]
        members[target].append([key[len(target)+1:], n, checksum])
    for key in [*files, *links]:
        seen_dirs.update(key[:i] for i, c in enumerate(key) if c == "/")
    require(dirs == seen_dirs, "STALE")
    extra = doc["policy"]["supplement"]
    require(links.get(extra["path"]) == extra["target"], "MISSING")
    parent = "bmad/node_modules/.pnpm/"
    for name, target in links.items():
        if name == extra["path"]:
            continue
        require(name.startswith(parent) and target.startswith(parent), "SCOPE")
        members[parent[:-1]].append([name[len(parent):], 0, "junction:" + target[len(parent):]])
    views = {}
    for key, rows in members.items():
        group = groups[targets[key]]
        require(rows and len(rows) == group["count"] and sum(r[1] for r in rows) == group["size"], "STALE")
        if group["kind"] == "file":
            require(rows == [["", group["size"], group["sha256"]]], "STALE")
        else:
            state = sha256()
            leaf, folders, junctions = {}, set(), {}
            for row in sorted(rows):
                state.update(canonical(row))
                k, size, checksum = row
                folders.update(k[:i] for i, c in enumerate(k) if c == "/")
                if checksum.startswith("junction:"):
                    junctions[k] = checksum[9:]
                else:
                    leaf[k] = (size, checksum)
            require(group["kind"] == "tree" and state.hexdigest() == group["sha256"], "STALE")
            views[key] = (leaf, folders, junctions)
    return groups, views


@lru_cache(maxsize=1)
def _index(raw, rid, rights):
    # 只缓存已经完全一致的只读输入字节，现场权限、标记和所选程序每次独立核对。
    require(sha256(raw).hexdigest() == _pin(rid), "STALE")
    doc = json.loads(raw.decode("utf-8"))
    require(canonical(doc) == raw and digest({k: v for k, v in doc.items()
            if k not in ("files", "dirs", "links", "relocations", "streams")}) == CATALOGUE
            and doc["rights"] == rights, "STALE")
    files = {safe_relative(k): (n, _pin(h)) for k, n, h, _, _ in doc["files"]}
    links = {safe_relative(k): safe_relative(t) for k, t in doc["links"]}
    dirs = {safe_relative(k) for k in doc["dirs"]}
    require(len({k.casefold() for k in [*files, *links, *dirs, "supply.json", ".complete.json"]}) ==
            len(doc["files"]) + len(doc["links"]) + len(doc["dirs"]) + 2
            and all(t + "/package.json" in files for t in links.values()), "CONFLICT")
    require(doc["portable"]["schema"] == "EW.Portable/1", "INCOMPATIBLE")
    groups, views = _group_index(doc, files, dirs, links)
    return doc, files, dirs, links, groups, views


class Slot:
    """已核的宿主事实和供应实物只在当前调用内使用。首建制品不代替本次授权。"""
    def __init__(self, home, rid, rights, device, user, owner):
        self.rid = _pin(rid)
        self.root = directory(directory(home) / "AppData/Local/EngineeringWorkflow/R" / rid[:16])
        self._identity = _dir(self.root)
        index = self.root / "supply.json"
        receipt = self.root / ".complete.json"
        self._pins = {f: _regular(f) for f in (index, receipt)}
        raw = plain_read(index, MAX_INDEX)
        self._base = None
        self._doc, files, self._dirs, self._links, self._groups, self._views = _index(raw, rid, rights)
        data = plain_read(receipt)
        marker = strict_loads(data)
        check_marker(marker, rid, rights, self._doc["streams"], device, user, owner)
        self._files = dict(files)
        self._files["supply.json"] = (len(raw), rid)
        self._files[".complete.json"] = (len(data), sha256(data).hexdigest())
        self.binding = dict(schema="EW.SupplyBinding/1", rid=rid, rights=rights, device=device,
                            user=user, owner=owner, root=digest(self._identity), receipt=sha256(data).hexdigest())
        self.recheck()

    def recheck(self):
        require(self._identity == _dir(self.root) and all(_regular(p) == stamp for p, stamp in self._pins.items()),
                "STALE")
        _file(self.root / ".complete.json", *self._files[".complete.json"])
        prefix = self.root.parent / ("." + self.rid[:16])
        require(not any(os.path.lexists(str(prefix) + suffix) for suffix in
                        (".retired.pending", ".work", ".json")), "PENDING")

    def verify(self):
        self.recheck()
        verify_tree(self.root, self._files, self._dirs, self._links)
        self.recheck()

    def roots(self):
        from bridge.providers import _LocalRoots
        self.recheck()
        # psmux 是纯 bundle，一并提供逻辑键供原 media 映射使用。
        return _LocalRoots({k: self.root / k for k in (*KEYS, "psmux")}, slot=self)

    def file(self, key):
        self.recheck()
        require(key in self._files, "SCOPE")
        path = self.root / key
        directory(path.parent)
        _file(_extended(path), *self._files[key])
        return path

    def for_base(self, base):
        """只由受信控制器交入已审的版本/准备目录。调用者不能在工具参数中另换节点。"""
        from copy import copy
        base = directory(base)
        require(base.name == "base" and read_id(base) == dict(schema="EW.SupplyId/1", rid=self.rid,
                rights=self.binding["rights"]), "SCOPE")
        if self._base is not None:
            require(self._base == base and self._base_identity == _dir(base), "IDENTITY")
            self.media(base, "tools/bin/node.exe")
            return self
        result = copy(self)
        result._base = base
        result._base_identity = _dir(base)
        result.media(base, "tools/bin/node.exe")
        return result

    def media(self, base, key):
        self.recheck()
        require(self._base is not None and Path(base) == self._base and _dir(base) == self._base_identity
                and read_id(base) == dict(schema="EW.SupplyId/1", rid=self.rid,
                                          rights=self.binding["rights"]), "IDENTITY")
        group = self.group(key)
        require(group["mode"] == "bundle" and group["kind"] == "file", "SCOPE")
        path = self._base / "media" / safe_relative(key)
        directory(path.parent)
        _file(path, group["size"], group["sha256"])
        return path

    def group(self, source_key):
        require(source_key in self._groups, "MISSING")
        return dict(self._groups[source_key])

    def logical_id(self, provider):
        return self._doc["components"][provider]["artifactHash"]

    def deployed(self, provider, root, path):
        """只接受本版实物名，历史键仅用于受审映射的交叉引用。"""
        found = [v for v in self._groups.values() if (v["id"], v["root"], v["path"]) == (provider, root, path)]
        require(len(found) == 1, "SCOPE")
        return dict(found[0])

    def deployment(self, provider):
        """供比较的本版物料身份。实际证明只由 measure 在读取全部组成件后产生。"""
        require(provider in self._doc["components"] or provider == "bro", "MISSING")
        entries = [g for g in self._groups.values() if g["id"] == provider]
        return digest(dict(rid=self.rid, provider=provider, groups=entries))

    def check_group(self, source_key, *, bundle_roots=None, deps=None):
        self.recheck()
        group = self.group(source_key)
        key = group["root"] + "/" + group["path"]
        if group["mode"] == "bundle":
            require(self._base is not None and bundle_roots is not None and
                    Path(bundle_roots[group["root"]]) == self._base / "media" / group["root"], "SCOPE")
            self.media(self._base, key)
        elif group["kind"] == "file":
            self.file(key)
            if key == OPA and deps is not None:
                folder = directory(deps)
                require(self._base is not None and folder == self._base.parent / "deps", "SCOPE")
                _file(directory(folder / "opa") / "opa.exe", group["size"], group["sha256"])
        else:
            verify_tree(self.root / key, *self._views[key],
                        child="node_modules" if key == "skills/gstack" else None)
            if key == "bmad/node_modules/.pnpm":
                aux = self._doc["policy"]["supplement"]
                path = self.root / aux["path"]
                directory(path.parent)
                require(path.is_junction() and os.readlink(path).removeprefix("\\\\?\\") ==
                        str(self.root / aux["target"]), "STALE")
        self.recheck()
        return group

    def measure(self, provider, *, bundle_roots=None, deps=None):
        """来源、许可和动作资格另核。拒绝只选取同名旧物料或跳过嵌套组。"""
        self.recheck()
        _file(self.root / "supply.json", *self._files["supply.json"])
        checked = [self.check_group(k, bundle_roots=bundle_roots, deps=deps)
                   for k, g in self._groups.items() if g["id"] == provider]
        result = digest(dict(rid=self.rid, provider=provider, groups=checked))
        require(result == self.deployment(provider), "STALE")
        return result

    def wrapper(self, base, key):
        """返回已复核的实际包装文件，调用者仍按当前受信命令、参数与执行权限发起。"""
        commands = {"spec/bin/specify.cmd": "spec-kit", "spec/venv/Scripts/specify.cmd": "spec-kit",
                    "spec/venv/Scripts/python.cmd": "spec-kit", "tools/bin/bun.cmd": "bun",
                    "bmad/bin/bmad-method.cmd": "bmad", "tools/bin/omx.cmd": "oh-my-codex",
                    "tools/bin/codex.cmd": "codex"}
        if key in commands:
            self.command(base, commands[key])
            return self.file(key)
        require(key.startswith(("bmad/node_modules/.pnpm/", "tools/bin/node_modules/oh-my-codex/"))
                and "/.bin/" in key and key.lower().endswith(".cmd"), "SCOPE")
        self.media(base, "tools/bin/node.exe")
        wrapper = self.file(key)
        launch = wrapper.read_text(encoding="utf8").splitlines()[-2]
        match = re.fullmatch(r'"%_ew_node%" "%~dp0([^"]+)" %\*', launch)
        require(match is not None, "STALE")
        target = Path(os.path.normpath(wrapper.parent / match[1]))
        require(target.is_relative_to(self.root), "SCOPE")
        self.file(target.relative_to(self.root).as_posix())
        return wrapper

    def command(self, base, name):
        """返回确定的程序与必要固定参数，执行者仍须独立核业务授权。"""
        self.recheck()
        require(self._base is not None and Path(base) == self._base and _dir(base) == self._base_identity,
                "IDENTITY")
        if name in ("browse", "browse-server"):
            folder = "skills/gstack/browse/dist/"
            self.file("skills/gstack/node_modules/playwright/package.json")
            self.file("skills/gstack/node_modules/playwright-core/lib/coreBundle.js")
            self.file("skills/gstack/node_modules/cross-spawn/package.json")
            self.file(folder + ".version")
            self.file(folder + "bun-polyfill.cjs")
            if name == "browse":
                return [str(self.file(folder + "browse.exe"))]
            return [str(self.media(base, "tools/bin/node.exe")), str(self.file(folder + "server-node.mjs"))]
        if name in ("python", "spec-kit"):
            command = [str(self.file("python/python.exe")), "-I", "-B", "-S"]
            if name == "spec-kit":
                packages = self.root / "spec/venv/Lib/site-packages"
                self.file("spec/venv/Lib/site-packages/specify_cli/__init__.py")
                command.extend(["-c", "import sys;sys.path.insert(0,sys.argv.pop(1));"
                                "from specify_cli import main;sys.exit(main())", str(packages)])
            return command
        if name in ("git", "opa", "bun"):
            key = {"git": "git/cmd/git.exe", "opa": OPA, "bun": "tools/bin/node_modules/bun/bin/bun.exe"}[name]
            return [str(self.file(key))]
        if name in ("bash", "gstack-full"):
            command = [str(self.file("git/bin/bash.exe")), "--noprofile", "--norc"]
            if name == "gstack-full":
                command.append(self.file("skills/gstack/bin/gstack-config").as_posix())
            return command
        if name == "psmux":
            return [str(self.media(base, "psmux/psmux.exe"))]
        scripts = {"bmad": self._doc["policy"]["supplement"]["target"] + "/tools/installer/bmad-cli.js",
                   "codex": "tools/bin/node_modules/@openai/codex/bin/codex.js",
                   "oh-my-codex": "tools/bin/node_modules/oh-my-codex/dist/cli/omx.js"}
        require(name == "node" or name in scripts, "MISSING")
        return [str(self.media(base, "tools/bin/node.exe"))] + (
            [] if name == "node" else [str(self.file(scripts[name]))])

    def environment(self, base, work, *, temp=None):
        """隔离子进程所需最小环境。调用方持有本次工作目录，不采用任何全局工具设置。"""
        self.recheck()
        work = directory(work)
        base = directory(base)
        temp = directory(temp) if temp is not None else work
        require(all(not d.is_relative_to(p) and not p.is_relative_to(d)
                    for p in (self.root, base) for d in (work, temp)), "SCOPE")
        system = Path(os.environ["SystemRoot"])
        node = self.media(base, "tools/bin/node.exe")
        paths = [node.parent, *(self.root / k for k in ("git/cmd", "git/usr/bin", "git/ucrt64/bin",
                 "python", "tools/bin/node_modules/bun/bin", "bmad/bin")),
                 base / "media/psmux", system / "System32"]
        env = dict.fromkeys(("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"), str(work))
        env.update(PATH=os.pathsep.join(map(str, paths)), SystemRoot=str(system), WINDIR=str(system),
                   COMSPEC=str(system / "System32/cmd.exe"), PATHEXT=".EXE;.CMD",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
                   CODEX_HOME=str(work), GSTACK_HOME=str(work / "gstack"),
                   EW_NODE=str(node), GSTACK_ROOT=str(self.root / "skills/gstack"),
                   TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp),
                   NODE_DISABLE_COMPILE_CACHE="1", npm_config_offline="true", NO_COLOR="1",
                   UV_OFFLINE="1", PYTHONDONTWRITEBYTECODE="1", NoDefaultCurrentDirectoryInExePath="1")
        return env

    def browser_environment(self, base, work, *, temp, edge, authorize, reject_port=None):
        """仅供控制器先启动服务、再以 CLI 连接同一实例的受管会话。每次操作另核权限。
        本地策略传入已持有的回环拒绝端口。网络策略必须另有明确的逐次授权。
        """
        require(callable(authorize), "SCOPE")
        require(reject_port is None or type(reject_port) is int and 0 < reject_port < 65536, "SCOPE")
        work, temp, edge = directory(work), directory(temp), Path(edge)
        require(not work.is_relative_to(temp) and not temp.is_relative_to(work) and
                edge.name.casefold() == "msedge.exe" and not edge.is_relative_to(work)
                and not edge.is_relative_to(temp), "SCOPE")
        directory(edge.parent)
        env = self.environment(base, work, temp=temp)
        local, roaming = work / "AppData/Local", work / "AppData/Roaming"
        state, project = work / "state", work / "page"
        folders = [work, work / "AppData", local, roaming, temp, state, project]
        def snapshot():
            identities = [_dir(p) for p in folders]
            require({p.name for p in work.iterdir()} == {"AppData", "state", "page"}
                    and {p.name for p in (work / "AppData").iterdir()} == {"Local", "Roaming"}
                    and all(not any(p.iterdir()) for p in folders[2:]), "CONFLICT")
            return identities
        initial = snapshot()
        checksum = _edge_digest(edge)
        request = dict(action="LOCAL_BROWSER" if reject_port else "NETWORK_BROWSER", supply=digest(self.binding),
                       base=str(base), edge=str(edge), sha256=checksum, work=str(work), temp=str(temp),
                       identity=digest(initial), rejectPort=reject_port)
        def permit():
            from datetime import datetime, timezone
            from bridge.host import _time
            grant = authorize(request.copy())
            require(type(grant) is dict and set(grant) == {"source", "request", "evidence", "expires", "allowed"}
                    and grant["source"] == "app.controller" and grant["request"] == digest(request)
                    and grant["allowed"] is True and _pin(grant["evidence"]) and
                    _time(grant["expires"]) > datetime.now(timezone.utc), "SCOPE")
            return canonical(grant)
        signed = permit()
        _microsoft_edge(edge, checksum)
        require(initial == snapshot() and checksum == _edge_digest(edge) and signed == permit(), "REVOKED")
        self.recheck()
        env.update(LOCALAPPDATA=str(local), APPDATA=str(roaming), HOMEDRIVE=work.drive,
                   HOMEPATH=str(work)[len(work.drive):], GSTACK_CHROMIUM_PATH=str(edge),
                   BROWSE_PROJECT_DIR=str(project), BROWSE_STATE_FILE=str(state / "browse.json"),
                   GSTACK_STATE_ROOT=env["GSTACK_HOME"], BROWSE_PORT="0", BROWSE_PARENT_PID=str(os.getpid()),
                   BROWSE_NO_AUTOSTART="1", NO_PROXY="127.0.0.1,localhost")
        if reject_port:
            env["BROWSE_PROXY_URL"] = "http://127.0.0.1:" + str(reject_port)
        # gstack proxy-config.ts computeConfigHash。此处仅有默认直连或回环 HTTP，
        # 无头且 NO_PROXY 仅含上游本就单独处理的回环地址。服务和 CLI 必须用同一配置。
        proxy = "http://127.0.0.1" if reject_port == 80 else env.get("BROWSE_PROXY_URL")
        config = json.dumps(dict(proxy=proxy, headed=False), separators=(",", ":"))
        env["BROWSE_CONFIG_HASH"] = sha256(config.encode("ascii")).hexdigest()[:16]
        return env


def _edge_digest(edge):
    before = _regular(edge)
    with edge.open("rb") as f:
        require(before == _identity(os.fstat(f.fileno())), "STALE")
        result = file_digest(f, "sha256").hexdigest()
        require(before == _identity(os.fstat(f.fileno())), "STALE")
    require(before == _regular(edge), "STALE")
    return result


def _microsoft_edge(edge, checksum):
    """不从 PATH 或工作区查找签名校验程序。"""
    import subprocess
    buf = ctypes.create_unicode_buffer(32768)
    require(0 < ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf)) < len(buf), "IDENTITY")
    system = directory(Path(buf.value))
    ps = system / "WindowsPowerShell/v1.0/powershell.exe"
    directory(ps.parent)
    command = r"""
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $env:EW_BROWSER
if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {exit 2}
if ((Get-FileHash -LiteralPath $env:EW_BROWSER -Algorithm SHA256).Hash -ne $env:EW_DIGEST) {exit 2}
if ((Get-Item -LiteralPath $env:EW_BROWSER).VersionInfo.OriginalFilename -ne 'msedge.exe') {exit 2}
"""
    env = dict(SystemRoot=str(system.parent), WINDIR=str(system.parent), PATH=str(system),
               PSModulePath=str(ps.parent / "Modules"), EW_BROWSER=str(edge), EW_DIGEST=checksum)
    proc = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", command],
                          cwd=system, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
    require(proc.returncode == 0 and not proc.stderr, "IDENTITY")


def open_slot(home, rid, *, rights, device, user, account, base=None):
    """由已核安装控制器在写入、签收和维护前显式调用。"""
    require(type(account) is str and account.strip(), "SCOPE")
    slot = Slot(home, rid, rights, device, user, digest(account))
    slot.verify()
    return slot if base is None else slot.for_base(base)


def installed(base, *, account=None):
    """仅从本版正式登记或同版受信试用绑定读取，不查找其他供应槽。"""
    from desktop import bridge_entry
    ident = read_id(base)
    item, _ = bridge_entry.installation(base)
    proof = item.get("supply")
    require(type(proof) is dict and (account is None or digest(account) == proof.get("owner")), "SCOPE")
    slot = Slot(bridge_entry.home(), ident["rid"], ident["rights"], bridge_entry.device_id(),
                user_sid(), proof.get("owner"))
    require(slot.binding == proof, "STALE")
    return slot.for_base(base)


def flow_bytes(rid):
    """相对位置在 A1/P1 相同。引导只校验解释器，不授予项目、试用或安装权限。"""
    from bridge.providers import release_lock
    row = next(c for c in release_lock()["components"] if c["id"] == "node")
    node = next(a for a in row["artifacts"] if a["path"] == "bin/node.exe")["sha256"]
    # 已签脚本固定 Node 摘要。执行解释器前逐件检查 Lib、DLLs 和启动文件，
    # 包括未登记的 python312._pth、用户包、重解析点、旁置 DLL 或硬链接。
    check = (
        "const f=require('fs'),p=require('path'),c=require('crypto'),r=process.env.EW_SUPPLY;"
        "const die=()=>process.exit(2),hash=b=>c.createHash('sha256').update(b).digest('hex');"
        "const read=k=>{const q=p.join(r,k),s=f.lstatSync(q);"
        "if(!s.isFile()||s.nlink!==1)die();return f.readFileSync(q)};"
        "const b=read('supply.json');if(hash(b)!=='" + _pin(rid) + "')die();"
        "const a=JSON.parse(b).files.filter(([k])=>k.startsWith('python/'));"
        "const m=new Map(a.map(([k,n,h])=>[k,h]));"
        "function walk(d){const t=p.join(r,d);if(!f.lstatSync(t).isDirectory())die();"
        "for(const e of f.readdirSync(t,{withFileTypes:true})){const k=d+'/'+e.name;"
        "if(e.isDirectory())walk(k);else if(!m.has(k)||hash(read(k))!==m.get(k))die();else m.delete(k)}}"
        "walk('python');if(m.size)die();"
    )
    lines = [
        "@echo off", "setlocal DisableDelayedExpansion",
        r'if exist "%~dp0..\..\transaction.json" exit /b 2',
        r'if exist "%~dp0..\..\checking.json" if /I not "%~1"=="route" if /I not "%~1"=="modules" exit /b 2',
        rf'set "EW_SUPPLY=%~dp0..\..\..\R\{rid[:16]}"',
        r'set "EW_NODE=%~dp0media\tools\bin\node.exe"',
        'set "NODE_OPTIONS="', 'set "NODE_PATH="', 'set "NODE_COMPILE_CACHE="',
        r'"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive '
        + f"""-Command "if ((Get-FileHash -LiteralPath $env:EW_NODE).Hash -ne '{node}') {{exit 2}}" """,
        'if not "%errorlevel%"=="0" exit /b 2',
        '"%EW_NODE%" -e "' + check + '"', 'if not "%errorlevel%"=="0" exit /b 2',
        r'"%EW_SUPPLY%\python\python.exe" -I -B -S "%~dp0desktop\flow.py" %*',
        "exit /b %errorlevel%", "",
    ]
    return "\r\n".join(lines).encode("ascii")
