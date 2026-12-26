"""D01 构建输入与运行投影。构建授权、原始测试证明与现场回执不入包。"""
from datetime import datetime, timezone
import hashlib
import os
import re
import stat
import subprocess
import tomllib

from bridge import providers
from core.snapshot import _probe, safe_relative
from core.store import digest, require
from distribution.materials import DOCS
from pack.build import RUNTIME, sha
from pack.host_lock import directory, plain_read

ANCESTOR = "0abf7aae4bbf3e9b3233ead3e303bcc294721fdf"
FILES = RUNTIME | frozenset("""
adapters/documents.py core/rules.py core/settings.py
bridge/asset_view.py bridge/assets.py bridge/assign.py bridge/assurance.py bridge/budget.py
bridge/compat.py bridge/config_history.py bridge/core_registry.py bridge/coverage.py bridge/gates.py
bridge/grants.py bridge/host.py bridge/incident.py bridge/intent.py bridge/intent_view.py
bridge/journal.py bridge/obligations.py bridge/office.py bridge/origin.py bridge/patch_lifecycle.py
bridge/project.py bridge/proofs.py bridge/protocol.py bridge/providers.py bridge/recovery.py
bridge/registry.py bridge/rootmap.py bridge/round_cost.py bridge/prerequisites.py bridge/supply.py
contracts/config-history.schema.json contracts/core-release.schema.json contracts/ew12.schema.json
contracts/origin.schema.json contracts/patch.schema.json contracts/round-cost.schema.json
contracts/rules.schema.json contracts/settings.schema.json
desktop/extensions.py desktop/flow.py desktop/WORKFLOW.md desktop/routing.md
desktop/bridge_entry.py desktop/managed.py
distribution/budget.ps1 distribution/build.py distribution/compatibility.json distribution/core_channel.py
distribution/defaults.toml distribution/install.py distribution/manifest.py distribution/materials.py
distribution/preview.py distribution/release.lock.json distribution/transaction.py
distribution/supply.mjs distribution/portable.mjs distribution/supply-id.json distribution/supply-rights.json
distribution/bootstrap.ps1 distribution/bindings.py
extension_api/catalog.py extension_api/public.py extension_api/events.py
extension_api/runtime.py extension_api/contract.md extension_api/manifest.schema.json
pack/build.py pack/host_lock.py pack/restore.py
policy/action.rego policy/managed.rego protocol/v1.json
""".split())


def tree_hash(files):
    return digest([[key, files[key]] for key in sorted(files)])


def approved(approval, expected):
    require(type(approval) is dict and digest(approval) == expected, "STALE")
    require(approval.keys() == {"version", "source", "tree", "files", "productPin", "development",
                                "runtime", "proof", "previous"} and approval["previous"] == "1.1.0"
            and re.fullmatch("[a-f0-9]{40}", approval["tree"]), "SCHEMA")
    product = providers.combination(approval["version"], approval["source"])
    providers.verifyCombination(product, expected=approval["productPin"])
    dev = approval["proof"]["index"]
    require(digest(dev) == approval["development"] and dev["files"] and
            approval["files"].keys() == FILES | DOCS | dev["files"].keys()
            and all(approval["files"][k] == v for k, v in dev["files"].items()), "STALE")
    return product


def paths(root, *, git=False):
    """逐目录核实文件系统，拒绝隐藏的未跟踪项、别名和空占位目录。"""
    todo, names, folded = [directory(root)], set(), set()
    while todo:
        folder = todo.pop()
        items = list(folder.iterdir())
        require(items and len(items) + len(folded) < 6000, "SCOPE")
        for path in items:
            name = safe_relative(path.relative_to(root).as_posix())
            info = _probe(path, lambda _: True)
            require(name.casefold() not in folded, "CONFLICT")
            folded.add(name.casefold())
            if stat.S_ISDIR(info.st_mode):
                if not (git and name == ".git"):
                    todo.append(path)
            else:
                names.add(name)
    return names


def source(root, approval):
    """受信构建端已先核 Git 和构建器。这里复核独立仓、原生对象和磁盘字节。"""
    repository = directory(root / ".git")
    require(not any(os.path.lexists(repository / k) for k in (
        "objects/info/alternates", "objects/info/http-alternates", "commondir", "info/grafts", "shallow")),
        "SCOPE")
    for parent in (repository / "objects", repository / "hooks"):
        if parent.exists():
            todo = [directory(parent)]
            while todo:
                for path in todo.pop().iterdir():
                    info = _probe(path, lambda _: True)
                    if stat.S_ISDIR(info.st_mode):
                        todo.append(path)
                    elif parent.name == "hooks":
                        require(path.name.endswith(".sample"), "SCOPE")
    git = providers.source_roots()["git"] / "cmd/git.exe"
    row = next(c for c in providers.release_lock()["components"] if c["id"] == "git")
    providers.verify_artifact(git, next(a for a in row["artifacts"] if a["path"] == "cmd/git.exe"))

    def query(*args):
        return subprocess.run([str(git), "--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks",
                               "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", *args],
                              cwd=root, capture_output=True, check=True, timeout=30,
                              env={"SystemRoot": os.environ["SystemRoot"], "GIT_CONFIG_NOSYSTEM": "1",
                                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}).stdout

    settings = query("config", "--local", "--no-includes", "--name-only", "--list").decode().splitlines()
    require(set(settings) <= {"core." + k for k in ("repositoryformatversion", "filemode", "bare",
            "logallrefupdates", "symlinks", "ignorecase", "autocrlf", "longpaths", "precomposeunicode")}
            | {"user.name", "user.email"} and not query("remote"), "SCOPE")
    head, tree, epoch, parent = query("show", "-s", "--format=%H %T %ct %P", "HEAD").decode().strip().split()
    source = dict(commit=head, changed=[], created=datetime.fromtimestamp(int(epoch), timezone.utc)
                  .strftime("%Y-%m-%dT%H:%M:%SZ"))
    require(parent == ANCESTOR and tree == approval["tree"] and source == approval["source"], "STALE")
    require(not query("status", "--porcelain=v1", "--untracked-files=all") and
            paths(root, git=True) == approval["files"].keys(), "STALE")
    files = {}
    for line in query("ls-tree", "-rz", head).split(b"\0"):
        if not line:
            continue
        meta, raw = line.split(b"\t", 1)
        name = safe_relative(raw.decode())
        data = plain_read(root / name)
        oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        require(meta.split() == [b"100644", b"blob", oid.encode()] and
                approval["files"].get(name) == sha(data), "STALE")
        files[name] = data
    require(files.keys() == approval["files"].keys() and
            query("rev-parse", "HEAD").decode().strip() == head, "STALE")
    return files


def check_runtime(files, index, approval):
    names = FILES | DOCS | index["files"].keys()
    require(files.keys() == names and
            all(sha(files[k]) == approval["files"][k] for k in files) and
            all(approval["files"][k] == v for k, v in index["files"].items()), "STALE")
    for k in DOCS | index["files"].keys():
        require(not re.search(rb"(?i)(?:(?<![a-z])[a-z]:[\\/]|[\\/]{2}[^\\/\s]+[\\/]Users[\\/])",
                              files[k]), "SCOPE")
    require(tomllib.loads(files["distribution/defaults.toml"].decode())["version"]
            == approval["version"], "INCOMPATIBLE")
    return tree_hash({k: sha(v) for k, v in files.items()})
