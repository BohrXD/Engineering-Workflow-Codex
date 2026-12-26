"""User-owned EW fragments. Write-ahead journal, idempotent compare and restore."""
import ast
from contextlib import closing, contextmanager, ExitStack
import sqlite3
from types import SimpleNamespace
import base64
import os
from pathlib import Path
import re
import stat
import tomllib

from adapters.isolation import _dir
from core.decode import canonical, strict_loads
from core.snapshot import _probe, _read, safe_relative
from core.store import DDL, Store, Transaction, digest, require
from bridge import providers, rootmap
from desktop import bridge_entry, extensions
from bridge.registry import readRecord
from distribution import core_channel
from pack.build import sha
from pack.host_lock import directory, plain_read
from pack.restore import _atomic
from extension_api.catalog import validate_index

DEFAULTS = tomllib.loads(plain_read(Path(__file__).with_name("defaults.toml")).decode())
ALIASES = DEFAULTS["aliases"]
AGENTS = "AGENTS.md"
BEGIN, END = "<!-- EW:C1 BEGIN -->", "<!-- EW:C1 END -->"
SKILLS = ["skills/" + a + "/SKILL.md" for a in ALIASES]


def _present(path):
    return os.path.lexists(path)


def _read_optional(path):
    if not _present(path):
        return None
    return plain_read(path)


def _encode(data):
    return None if data is None else base64.b64encode(data).decode("ascii")


def _decode(value):
    return None if value is None else base64.b64decode(value, validate=True)


def _set(path, before, after):
    require(_read_optional(path) == before, "CONFLICT")
    if before != after:
        if after is None:
            directory(path.parent)
            path.unlink()
        else:
            _atomic(path, after, replace=before is not None)
    require(_read_optional(path) == after, "STALE")


def ensure(path, guard):
    if not _present(path):
        ensure(path.parent, guard)
        guard()
        path.mkdir()
    return directory(path)


def inventory(root):
    """Fingerprint all nodes, including unlisted files, aliases and identities."""
    rows = {"/": _dir(root)}
    todo = [root]
    while todo:
        for path in todo.pop().iterdir():
            name = safe_relative(path.relative_to(root).as_posix())
            info = _probe(path, lambda _: True)
            row = [str(info.st_dev), str(info.st_ino), str(info.st_birthtime_ns)]
            require(len(rows) < 6000 and info.st_size <= 100 << 20, "SCOPE")
            if stat.S_ISDIR(info.st_mode):
                todo.append(path)
                name += "/"
            else:
                row.append(_read(path, lambda _: True)[0])
            rows[name] = row
    return rows


def local_policy(home, migrating):
    legacy = home / "AppData/Local/EngineeringWorkflow/desktop-v3/flow.py"
    names, roots = [], []
    if _present(legacy):
        data = plain_read(legacy)
        require(sha(data) == DEFAULTS["previous"]["policySource"], "STALE")
        functions = [node for node in ast.parse(data.decode("utf-8-sig")).body
                     if isinstance(node, ast.FunctionDef) and node.name == "rootcheck"]
        require(len(functions) == 1, "MISSING")
        rules = [stmt for stmt in functions[0].body if any(
            isinstance(node, ast.Constant) and node.value == "EXCLUDED" for node in ast.walk(stmt))]
        require(len(rules) == 1, "MISSING")
        tuples = [node for node in ast.walk(rules[0]) if isinstance(node, ast.Tuple)]
        require(len(tuples) == 1 and len(tuples[0].elts) == 2, "SCHEMA")
        for node in tuples[0].elts:
            require(isinstance(node, ast.Constant) and type(node.value) is str and node.value
                    and node.value == node.value.casefold() == Path(node.value).name, "SCHEMA")
            names.append(safe_relative(node.value))
            node.value = ""  # Compare all AST nodes except the two verified literal names.
        expected = ast.parse("check(not any(n.casefold() in ('','') for n in ROOT.parts),'EXCLUDED')").body[0]
        require(len(set(names)) == 2 and ast.dump(rules[0]) == ast.dump(expected), "SCHEMA")
    else:
        require(not migrating and not _present(legacy.parent), "MISSING")
    return dict(schema="EW/A1-policy", excludedNames=names, excludedRoots=roots,
                requiredApproval=DEFAULTS["requiredApproval"], minimumLevel=DEFAULTS["minimumLevel"])


def _split(raw):
    text = (raw or b"").decode("utf-8")
    if BEGIN not in text and END not in text:
        return "", None, text
    require(text.count(BEGIN) == text.count(END) == 1 and text.index(BEGIN) < text.index(END), "CONFLICT")
    first, last = text.index(BEGIN), text.index(END) + len(END)
    return text[:first], text[first:last], text[last:]


def _entries(names):
    require(type(names) is list and names and names[0] == "engineering-workflow"
            and all(type(n) is str and re.fullmatch(r"[a-z][a-z0-9_.-]*", n)
                    and safe_relative(n) == n for n in names)
            and len(set(names)) == len(names), "CONFLICT")
    return [AGENTS, *("skills/" + name + "/SKILL.md" for name in names)]


def aliases(base, index):
    defaults = tomllib.loads(plain_read(base / "distribution/defaults.toml").decode())
    lock = strict_loads(plain_read(base / "distribution/release.lock.json"))
    names = defaults["aliases"].copy()
    version = defaults["version"]
    require((version == lock["version"] or version == DEFAULTS["version"]) and all("$" + n in lock["routes"] for n in names)
            and lock["routes"].keys().isdisjoint(index["aliases"].keys() | index["modules"].keys()),
            "CONFLICT")
    reserved = {m["external"]["name"] for m in index["modules"].values() if "external" in m}
    for alias, mid in sorted(index["aliases"].items()):
        if alias.startswith("$") and "external" not in index["modules"][mid]:
            names.append(alias[1:])
    require(not reserved.intersection(names), "CONFLICT")
    _entries(names)
    return names


def installed_index(base, *, expected=None):
    raw = plain_read(base / "modules/index.json")
    if expected is None:
        require(plain_read(base.parent / "modules.sha256") == sha(raw).encode("ascii"), "STALE")
    index = validate_index(base, strict_loads(raw), expected=expected)
    require(canonical(index) == raw, "STALE")
    return index


def fragments(base, names=None):
    if names is None:
        names = aliases(base, installed_index(base))
    skills = _entries(names)[1:]
    require(not any(ch in str(base) for ch in "\r\n" + chr(96)), "SCOPE")
    doc = str(base / "desktop/WORKFLOW.md")
    command = str(base / "flow.cmd")
    text = f"""普通会话的多模块软件工程目标与 $engineering-workflow 只由当前 App 会话主控。
已派发的工作者与独立审查者只做本单。明确只读、审批点、停止及受保护范围始终优先。
先用 Get-Content -Raw -Encoding utf8 读取 {doc}，按该版操作。
使用 {command} 启动，仅用 Codex 原生 GPT。普通工程禁止另开 CLI、外部模型、自动授信或重复派发。
已有受管通道须先核原受信宿主，不得迁入普通执行。单项方法按同版 desktop/routing.md 调用。"""
    values = {AGENTS: (BEGIN + "\n" + text + "\n" + END).encode()}
    for name, path in zip(names, skills, strict=True):
        purpose = ("Use in the current Codex App session for multi-module engineering, integration and recovery."
                   if name == "engineering-workflow" else "Use when explicitly asked for $" + name + ".")
        values[path] = (f"---\nname: {name}\ndescription: {purpose}\n---\n\n"
                        + text + "\n读取 " + str(base / "skill/SKILL.md")
                        + "。先核实同版路由，用 route --method '$" + name
                        + "'，按返回的真实提供者执行。不得重复启动主控。\n").encode()
    return values


def _validate_version(item):
    key = item["artifactDigest"]
    require(type(key) is str and len(key) == 64 and all(c in "0123456789abcdef" for c in key), "SCOPE")
    return "v-" + key[:24]


class Registration:
    def __init__(self, home, guard):
        self.home = directory(home)
        self.config = home / ".codex"
        self.root = home / "AppData/Local/EngineeringWorkflow/A1"
        self.active = self.root / "active.json"
        self.log = self.root / "transaction.json"
        self.guard = guard
        # Setup binds this port to the current A06 operation. Write its result
        # before dropping the undo journal, including the retirement boundary.
        self.committed = None
        self.operation = None

    def version(self, item):
        return self.root / _validate_version(item)

    def _index(self, item):
        base = self.version(item) / "base"
        return installed_index(base, expected=item["index"] if "product" in item else None)

    def inspect(self, item):
        root = self.version(item)
        require(digest(inventory(root)) == item["tree"], "STALE")
        base = root / "base"
        index = self._index(item)
        if "product" in item:
            product = providers.verifyCombination(item["product"], expected=item["productPin"])
            defaults = tomllib.loads(plain_read(base / "distribution/defaults.toml").decode())
            require(product["version"] == defaults["version"] and
                    item["policy"] == digest(strict_loads(plain_read(root / "policy.json"))) and
                    not _present(base / "deps") and not _present(root / "modules.sha256"), "STALE")
            directory(root / "deps")
            if "supply" in item or _present(base / "distribution/supply-id.json") or _present(base / "bridge/supply.py"):
                from bridge.supply import read_id, flow_bytes
                declaration = read_id(base)
                require("supply" in item and all(item["supply"].get(k) == declaration[k] for k in
                        ("rid", "rights")) and plain_read(base / "flow.cmd") == flow_bytes(declaration["rid"]),
                        "STALE")
        require(aliases(base, index) == item["aliases"]
                and digest(index) == item["index"]
                and digest(strict_loads(plain_read(base / "distribution/release.lock.json"))) == item["lock"], "STALE")
        return base

    def preview(self, item):
        # Read the preceding version's original bytes. Never regenerate the old
        # registration from a newer template or a newer set of aliases.
        folder = self.version(item) / "preview"
        return {key: plain_read(folder / key) for key in _entries(item["aliases"])}

    def compatible(self, base, old, *, expected=None):
        index = installed_index(base, expected=expected)
        modules = index["modules"]
        if old:
            previous = old["versions"][-1]
            self.inspect(previous)
            past = self._index(previous)["modules"]
            require(all(modules[m]["stateVersion"] == past[m]["stateVersion"]
                        for m in modules.keys() & past.keys()), "INCOMPATIBLE")
        raw = _read_optional(self.root / "extensions.json")
        if raw is not None:
            values = strict_loads(raw)
            require(type(values) is dict and values.keys() <= modules.keys(), "INCOMPATIBLE")
            for mid, fields in values.items():
                config = modules[mid]["config"]
                require(type(fields) is dict and all(k in config and type(v) is type(config[k])
                        for k, v in fields.items()), "INCOMPATIBLE")
        return None if raw is None else sha(raw)

    def state(self):
        data = _read_optional(self.active)
        if data is None:
            return None
        value = strict_loads(data)
        require(data == canonical(value) and value["home"] == _dir(self.home) and value["versions"]
                and value["origin"].keys() == set(_entries(value["versions"][-1]["aliases"])), "STALE")
        modern = "product" in value["versions"][-1]
        require(set(value) == {"home", "versions", "origin", "originalAbsent"} |
                ({"registryId"} if modern else set()) and type(value["originalAbsent"]) is bool
                and len({_validate_version(v) for v in value["versions"]}) == len(value["versions"]), "STALE")
        return value

    def bindings(self, names):
        entries = _entries(names)
        if _present(self.config):
            directory(self.config)
        for name in names:
            require(not _present(self.home / ".agents/skills" / name), "CONFLICT")
        for key in entries[1:]:
            parent = (self.config / key).parent
            if _present(parent.parent):
                directory(parent.parent)
            if _present(parent):
                require({p.name for p in directory(parent).iterdir()} <= {"SKILL.md"}, "CONFLICT")
        return {key: _read_optional(self.config / key) for key in entries}

    def before(self):
        state = self.state()
        current = self.bindings(state["versions"][-1]["aliases"] if state else ALIASES)
        _, section, _ = _split(current[AGENTS])
        own = {**current, AGENTS: None if section is None else section.encode()}
        if state:
            if "registryId" in state and not _present(self.log):
                with bridge_entry.route_view(self.root, state["registryId"]) as routes:
                    require(routes.get("control", ANCHOR) == self._anchor(state), "STALE")
            self.inspect(state["versions"][-1])
            require(own == self.preview(state["versions"][-1]), "CONFLICT")
        else:
            old = DEFAULTS["previous"]
            require(all(current[key] is None for key in SKILLS[1:]), "CONFLICT")
            if section is not None or current[SKILLS[0]] is not None:
                require(section is not None and sha(section.encode()) == old["section"]
                        and current[SKILLS[0]] is not None and sha(current[SKILLS[0]]) == old["skill"],
                        "CONFLICT")
        return state, current, own

    def surface(self):
        """The recovery image can also describe partially written registration."""
        state = self.state()
        files = self.bindings(state["versions"][-1]["aliases"] if state else ALIASES)
        return dict(home=_dir(self.home), state=digest(state),
                    files={k: None if v is None else sha(v) for k, v in files.items()})

    def _commit(self, raw):
        self.guard()
        if self.committed is not None:
            self.committed(raw)
        _set(self.log, raw, None)

    def preimage(self):
        state, files, own = self.before()
        overrides = _read_optional(self.root / "extensions.json")
        return dict(home=_dir(self.home), state=digest(state),
                    overrides=sha(overrides) if overrides is not None else None,
                    data=paused(self.root), files={
            k: None if v is None else sha(v) for k, v in files.items()},
            migrated=bool(_split(_decode(state["origin"][AGENTS]) if state else own[AGENTS])[1]))

    def _routes(self, expected=None):
        path = self.root / "routes.db"
        if expected is None:
            self.guard()
            ensure(self.root / "controls", self.guard)
            if not _present(path):
                self.guard()
                path.touch(exist_ok=False)
        else:
            require(_present(path) and registry_id(path) == expected, "IDENTITY")
        store = Store(path, "EW12.Roots")
        require(expected is None or rootmap.registryId(store) == expected, "IDENTITY")
        store.verify()
        return store

    def _anchor(self, state):
        if not state or "registryId" not in state:
            return None
        slot = self.version(state["versions"][-1])
        return dict(active=digest(state), root=_dir(self.root), slot=_dir(slot),
                    base=_dir(slot / "base"), deps=_dir(slot / "deps"))

    def _move_anchor(self, pending, undo=False):
        if "routes" not in pending:
            return
        require("history" in pending, "EVIDENCE")
        store = self._routes(pending["routes"])
        before, after = pending["fromAnchor"], pending["toAnchor"]
        if undo:
            before, after = after, before
        request = dict(before=before, after=after, switch=pending["opId"], undo=undo)
        self.guard()
        with store._tx() as tx:
            require(all(r["state"] == "RELEASED" for r in
                        tx.get("control", ["EW12", "roots"], {}).values()), "PENDING")
            current = tx.get("control", ANCHOR)
            if undo and current == after:
                return
            require(current == before and rootmap.registryId(store) == pending["routes"], "STALE")
            self.guard()
            change = pending["history"]
            generation = change["body"]
            require(generation["operation"] == pending["opId"] and
                    plain_read(self.log) == canonical(pending), "STALE")
            active = pending["changes"][-1]
            require(active["key"] == "active" and self.root == bridge_entry.private_root(bridge_entry.home()),
                    "IDENTITY")
            left, right = (_decode(active[k]) for k in ("before", "after"))
            require(_read_optional(self.active) == left, "STALE")
            # 私有登记中含用户原片段，只存入控制区。日志和路由间只传摘要。
            for raw in (left, right):
                if raw is None:
                    continue
                self.guard()
                folder = self.root.parent / "Setup" / "proofs"
                proof = folder / sha(raw)
                if not _present(proof):
                    require(not undo, "MISSING")
                    ensure(folder, self.guard)
                    self.guard()
                    _set(proof, None, raw)
                require(plain_read(proof) == raw, "STALE")
            self.guard()
            request = extensions.history_request(tx, request, generation=generation,
                registry_id=pending["routes"], before_raw=left, after_raw=right)
            if not undo:
                tx.once("evidence", [*GENERATION, digest(generation)], generation)
            for key, field in ((HEAD, "head"), (TAIL, "tail")):
                old, new = change["before"][field], change["after"][field]
                require(tx.get("control", key) == (new if undo else old), "STALE")
                tx.put("control", key, old if undo else new)
            tx.put("control", ANCHOR, after)
            tx.record(digest(["installation", request]), request, tx.seq)

    def _change(self, state, files, dest, original_absent):
        left, section, right = _split(files[AGENTS])
        wanted = dest[AGENTS]
        if wanted is None:
            require(section is not None, "CONFLICT")
            merged = (left + right.removeprefix("\n")).encode()
            agents = None if original_absent and not merged else merged
        elif section is None:
            raw = files[AGENTS] or b""
            bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
            agents = bom + wanted + b"\n" + raw[len(bom):]
        else:
            agents = left.encode() + wanted + right.encode()
        dest = {**dest, AGENTS: agents}
        changes = []
        for key in [*sorted(files.keys() - {AGENTS}), AGENTS]:
            if files[key] != dest[key]:
                changes.append(dict(key=key, before=_encode(files[key]), after=_encode(dest[key])))
        changes.append(dict(key="active", before=_encode(_read_optional(self.active)),
                            after=_encode(canonical(state) if state else None)))
        return changes

    def _apply(self, change, undo=False):
        key = change["key"]
        require(key in (AGENTS, "active") or
                re.fullmatch("skills/[a-z][a-z0-9_.-]*/SKILL[.]md", safe_relative(key)), "SCOPE")
        path = self.active if key == "active" else self.config / key
        old, new = _decode(change["before"]), _decode(change["after"])
        if undo:
            old, new = new, old
            if _read_optional(path) == new:
                return
        if new is not None:
            ensure(path.parent, self.guard)
        self.guard()
        _set(path, old, new)

    def recover(self):
        check = self.root / "checking.json"
        if _present(check):
            note = strict_loads(plain_read(check))
            require(note["opId"] == self.operation and note["owner"] == _dir(self.home) and
                    note["root"] == _dir(self.root) and not _present(self.log), "UNKNOWN")
            self.guard()
            check.rename(self.log)
        data = _read_optional(self.log)
        if data is None:
            return
        pending = strict_loads(data)
        require(pending["owner"] == _dir(self.home) and pending["root"] == _dir(self.root)
                and pending["opId"] == self.operation, "SCOPE")
        if pending["phase"] == "retiring":
            self._retire(pending)
            return
        require(pending["phase"] == "switch", "SCHEMA")
        active = pending["changes"][-1]
        require(active["key"] == "active", "SCOPE")
        allowed = {"active"}
        for field in ("before", "after"):
            raw = _decode(active[field])
            if raw is not None:
                item = strict_loads(raw)["versions"][-1]
                self.inspect(item)
                allowed.update(_entries(item["aliases"]))
        require(all(change["key"] in allowed for change in pending["changes"]), "SCOPE")
        # Leave externally edited files in place and recover all other owned entries.
        conflicts = []
        for change in reversed(pending["changes"]):
            try:
                self._apply(change, True)
            except (ValueError, OSError):
                conflicts.append(change["key"])
        require(not conflicts, "CONFLICT")
        self._move_anchor(pending, undo=True)
        self.guard()
        _set(self.log, data, None)

    def switch(self, mode, check, item=None, *, expected=None, history=None, cold=None):
        require(not _present(self.log) and not _present(self.root / "checking.json"), "UNKNOWN")
        observed = self.preimage()
        require(expected is None or observed == expected, "STALE")
        old, files, own = self.before()
        retired = []
        if mode == "activate":
            base = self.inspect(item)
            if old and old["versions"][-1] == item:
                check(base)
                return
            state = old or dict(home=_dir(self.home), versions=[], originalAbsent=files[AGENTS] is None,
                                origin={k: _encode(v) for k, v in own.items()})
            require(not any(v["artifactDigest"] == item["artifactDigest"] for v in state["versions"]), "CONFLICT")
            state = dict(state, versions=state["versions"] + [item])
            dest = self.preview(state["versions"][-1])
        elif mode == "rollback":
            require(old and len(old["versions"]) > 1, "MISSING")
            state = dict(old, versions=old["versions"][:-1])
            base = self.inspect(state["versions"][-1])
            dest = self.preview(state["versions"][-1])
            retired = old["versions"][-1:]
        else:
            require(mode == "uninstall" and old, "MISSING")
            retired = old["versions"]
            for version in retired:
                self.inspect(version)
            dest = {k: _decode(v) for k, v in old["origin"].items()}
            state = None
        if state:
            selected = state["versions"][-1]
            if "product" in selected:
                require(self.operation and (not old or old["versions"][-1]["artifactDigest"]
                        == providers.BASE_ARCHIVE), "INCOMPATIBLE")
                state["registryId"] = rootmap.registryId(self._routes())
            else:
                state.pop("registryId", None)
            config = self.compatible(base, old, expected=selected["index"] if "product" in selected else None)
            names = state["versions"][-1]["aliases"]
            current = self.bindings(names)
            require(all(v == files.get(k) for k, v in current.items()), "CONFLICT")
            # The intersection stays owned. New names must be free. Dropped
            # names revert to their own original image and cease to be ours.
            origin = state["origin"]
            state = dict(state, origin={k: origin.get(k) for k in dest})
            dest.update({k: _decode(origin[k]) for k in files.keys() - dest.keys()})
            files.update(current)
        changes = self._change(state, files, dest, (state or old)["originalAbsent"])
        pending = dict(owner=_dir(self.home), root=_dir(self.root), opId=self.operation,
                       phase="switch", changes=changes)
        if (old and "registryId" in old) or (state and "registryId" in state):
            pending.update(routes=(state or {}).get("registryId") or old["registryId"],
                           fromAnchor=self._anchor(old), toAnchor=self._anchor(state))
            require(history is not None, "EVIDENCE")
            store = self._routes(pending["routes"])
            previous = dict(head=store.get("control", HEAD), tail=store.get("control", TAIL))
            require(previous["tail"] == history["previous"], "STALE")
            new = dict(generation=digest(history), active=digest(state), registryId=pending["routes"])
            pending["history"] = dict(before=previous, body=history,
                after=dict(head=new if state else None, tail=digest(history)))
        self.guard()
        require(self.preimage() == observed, "STALE")
        raw = canonical(pending)
        require(len(raw) <= 4 << 20, "SCOPE")
        _set(self.log, None, raw)
        try:
            self._move_anchor(pending)
            for change in changes:
                self._apply(change)
            if state:
                require(self.before()[0] == state, "STALE")
                check(base)
                require(self.compatible(base, old, expected=selected["index"]
                        if "product" in selected else None) == config, "STALE")
            self.guard()
            if "routes" in pending:
                require(self._routes(pending["routes"]).get("control", ANCHOR) == pending["toAnchor"], "STALE")
            require(paused(self.root) == observed["data"], "PENDING")
            for change in changes:
                path = self.active if change["key"] == "active" else self.config / change["key"]
                require(_read_optional(path) == _decode(change["after"]), "CONFLICT")
            if cold is not None:
                # 指针、路由和所有片段已提交。仍持用户锁，普通工程不能在冷查期间启动。
                self.guard()
                checking = self.root / "checking.json"
                self.log.rename(checking)
                cold(base)
                require(plain_read(checking) == raw and self.before()[0] == state, "STALE")
                checking.rename(self.log)
        except Exception:
            self.recover()
            raise
        if retired:
            todo = dict(owner=pending["owner"], root=pending["root"], opId=self.operation,
                        phase="retiring", versions=retired)
            _set(self.log, raw, canonical(todo))
            self._retire(todo)
        else:
            self._commit(raw)

    def _retire(self, pending):
        while pending["versions"]:
            version = pending["versions"][0]
            root = self.version(version)
            raw = canonical(pending)
            if "rows" not in pending:
                rows = inventory(root)
                require(digest(rows) == version["tree"], "STALE")
                pending["rows"] = rows
                self.guard()
                _set(self.log, raw, canonical(pending))
                raw = canonical(pending)
            rows = pending["rows"]
            require(digest(rows) == version["tree"], "STALE")
            if _present(root):
                remaining = inventory(root)
                require(all(rows.get(k) == v for k, v in remaining.items()), "CONFLICT")
                for name in sorted(remaining, reverse=True):
                    if name == "/":
                        continue
                    target = root / name
                    st = _probe(target, lambda _: True)
                    require([str(st.st_dev), str(st.st_ino), str(st.st_birthtime_ns)] == rows[name][:3], "STALE")
                    self.guard()
                    if name.endswith("/"):
                        target.rmdir()
                    else:
                        target.unlink()
                self.guard()
                root.rmdir()
            pending["versions"].pop(0)
            del pending["rows"]
            self.guard()
            _set(self.log, raw, canonical(pending))
        self.guard()
        self._commit(canonical(pending))


ANCHOR = ["EW12", "installation"]
HEAD = ["EW12", "history-head"]
TAIL = ["EW12", "history-tail"]
GENERATION = ["EW12", "history-generation"]


def registry_id(path):
    return rootmap.registryId(SimpleNamespace(path=path, project="EW12.Roots"))


def database_status(path):
    """I32 的精确表、日志、账务及租约检查。D01 使用原 C 的数据代。"""
    with closing(sqlite3.connect(":memory:")) as model:
        model.executescript(DDL)
        expected = dict(schema=core_channel._schema(model), dataVersion=1)
    physical = rootmap._file(path)
    raw = core_channel._read(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        status = core_channel._status(db, expected)
    require(core_channel._read(path) == raw and physical == rootmap._file(path), "STALE")
    return dict(file=physical, sha256=raw, status=status)


def _root_rows(root):
    path = root / "routes.db"
    if not _present(path):
        return {}
    database_status(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        return Transaction(db, "EW12.Roots").get("control", ["EW12", "roots"], {})


def _released(project, row, folder):
    ledger = folder / "ledger.db"
    require(str(folder) == row["controlPath"] and digest(_dir(folder)) == row["control"]
            and row["book"] == rootmap._file(ledger) and digest(_dir(Path(row["path"]))) == project, "IDENTITY")
    start = strict_loads(plain_read(folder / "startup.json"))
    body = start["body"]
    require(digest(body) == start["digest"] and body["closing"] and body["run"] == row["run"]
            and body["operation"] == row["opId"] and body["project"] == project, "PENDING")
    state = database_status(ledger)
    with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        tx = Transaction(db, project)
        head = tx.get("control", ["EW12", "root"])
        record = readRecord(tx, head, kind="Root", run=row["run"])
        anchor = record["body"]["anchor"]
        require(anchor["state"] == "RELEASED" and anchor["registryGen"] == row["generation"]
                and anchor["accountScope"] == row["accountScope"] and record["opId"] == row["opId"]
                and record["expectedSeq"] == body["closing"]["before"] == tx.seq - 1, "PENDING")
        # 多次启动共用同一项目账本。历史运行必须也能还原已提交的释放原件。
        runs = set()
        for payload, in db.execute("SELECT payload FROM event WHERE project=?", (project,)):
            request = strict_loads(payload)["request"]
            ref = request.get("after") if type(request) is dict else None
            if type(ref) is not dict or ref.get("kind") != "Root":
                continue
            run = tx.get("evidence", ["EW12", ref["key"]])["run"]
            old = readRecord(tx, ref, run=run, kind="Root")
            if old["body"]["anchor"]["state"] == "RELEASED":
                require(old["body"]["anchor"]["accountScope"] == row["accountScope"], "SCOPE")
                runs.add(run)
    require(row["run"] in runs, "PENDING")
    return dict(route=digest(row), start=start["digest"], ledger=state), runs


def paused(root):
    """按实物合并工程和只读登记。NOT_STARTED 可持有上次已核关闭的同一库。"""
    rows = _root_rows(root)
    require(all(row["state"] == "RELEASED" and row["target"] == "RELEASED"
                for row in rows.values()), "PENDING")
    reads = bridge_entry.read_inventory(root, include_unstarted=True)
    projects = rows.keys() | reads.keys()
    controls = root / "controls"
    names = {p.name for p in directory(controls).iterdir()} if _present(controls) else set()
    require(names == {p[:16] for p in projects} and len(names) == len(projects), "PENDING")
    result = {}
    for project in sorted(projects):
        require(re.fullmatch("[0-9a-f]{64}", project), "IDENTITY")
        folder = directory(controls / project[:16])
        expected = {"controller.lock", "runs", "current.json"}
        item, engineering = {}, set()
        if project in rows:
            expected.update(("startup.json", "ledger.db"))
            item, engineering = _released(project, rows[project], folder)
        require({p.name for p in folder.iterdir()} == expected, "PENDING")
        current = strict_loads(plain_read(folder / "current.json"))
        granted = reads.get(project, {})
        all_runs = engineering | granted.keys()
        runs = directory(folder / "runs")
        require(not engineering.intersection(granted) and current["project"] == project and
                current["run"] in all_runs and len({r[:16] for r in all_runs}) == len(all_runs) and
                {p.name for p in runs.iterdir()} == {r[:16] for r in all_runs}, "PENDING")
        books, observations = {}, {}
        for run in sorted(all_runs):
            ctl = directory(runs / run[:16])
            if run in granted:
                read = granted[run]
                book, account, path = read["book"], read["accountScope"], read["path"]
                if current["run"] == run:
                    require(read["current"] == digest(current), "STALE")
            else:
                owner = strict_loads(plain_read(ctl / "owner.json"))
                account, path = digest(owner["account"]), owner["root"]
                require(digest([owner["session"], owner["turn"]]) == run and
                        account == rows[project]["accountScope"] and path == rows[project]["path"], "SCOPE")
                book = bridge_entry.book_snapshot(ctl, project, run)
                if _present(ctl / "checkpoint.db"):
                    books[ctl.name + "/checkpoint.db"] = database_status(ctl / "checkpoint.db")
            if book:
                name = ctl.name + "/observations.sqlite3"
                books[name] = database_status(ctl / "observations.sqlite3")
                observations[run] = dict(root=path, accountScope=account, path=str(ctl),
                                         project=project, run=run, sha256=book["db"]["sha256"])
        result[project] = dict(item, books=books, observations=observations,
                               current=digest(current), reads=digest(granted),
                               lock=rootmap._file(folder / "controller.lock"))
    return result


@contextmanager
def paused_locks(root):
    """与桌面同用每项目独占锁。切换期间 transaction.json 还会阻止新的桌面入口。"""
    import msvcrt
    with ExitStack() as stack:
        folder = root / "controls"
        for project in sorted(directory(folder).iterdir()) if _present(folder) else ():
            path = directory(project) / "controller.lock"
            rootmap._file(path)
            stream = stack.enter_context(path.open("r+b"))
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        yield
