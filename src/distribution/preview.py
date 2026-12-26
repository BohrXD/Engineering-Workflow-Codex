"""独立槽只写一次。旧版与配置保留原位，观察数据使用新副本和原号迁移。"""
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import tempfile

from adapters.isolation import _dir
from bridge import rootmap
from bridge.supply import flow_bytes, read_id
from bridge.host import _time
from bridge.registry import validatePayload
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, ident, natural, require
from desktop import bridge_entry as be
from distribution import transaction as tr
from distribution.transaction import database_status, ensure, inventory
from extension_api.public import migrate_state
from pack.build import sha
from pack.host_lock import directory, plain_read

_BASE = Path(__file__).resolve().parents[1]
FLOW = flow_bytes(read_id(_BASE)["rid"])


def _files(rows):
    return {k: row for k, row in rows.items() if not k.endswith("/")}


def project(target, payload, guard, *, previous=None, expected=None):
    """每件从已签清单或已核上一槽读取。两槽物理独立，以便中断后单独恢复。"""
    guard()
    ident_target = _dir(target)
    require(not any(directory(target).iterdir()) and (previous is None) == (expected is None), "SCOPE")
    original = {}
    if previous is not None:
        require(not target.is_relative_to(previous) and not previous.is_relative_to(target), "SCOPE")
        original = inventory(previous)
        require(digest(original) == expected, "STALE")
    old = _files(original)
    names = {safe_relative(name).casefold() for name in payload}
    require(len(names) == len(payload), "CONFLICT")
    rows, used, copied, written = {}, set(), 0, 0
    parents = {}
    for name, content in sorted(payload.items()):
        checksum = sha(content)
        source = name
        if name.startswith("deps/") and name not in old:
            source = "base/" + name
        old_row = old.get(source)
        action = "ADD"
        if old_row is not None:
            used.add(source)
            action = "REPLACE"
            if old_row[-1] == checksum:
                guard()
                content = plain_read(previous / source, len(content))
                require(sha(content) == checksum, "STALE")
                action = "COPY_LOCAL"
                copied += len(content)
        file = target / name
        if file.parent not in parents:
            ensure(file.parent, guard)
            parents[file.parent] = _dir(file.parent)
        guard()
        require(_dir(target) == ident_target and _dir(file.parent) == parents[file.parent], "IDENTITY")
        with file.open("xb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        written += len(content)
        rows[name] = dict(action=action, source=source if old_row else None, before=old_row,
                          sha256=checksum, written=len(content))
    guard()
    result = _files(inventory(target))
    require(result.keys() == rows.keys() and all(v[-1] == rows[k]["sha256"] for k, v in result.items()),
            "STALE")
    if previous is not None:
        require(digest(inventory(previous)) == expected, "STALE")
    for name, row in rows.items():
        row["after"] = result[name]
        require(not row["before"] or row["before"][:3] != row["after"][:3], "IDENTITY")
    return dict(files=rows, removed=sorted(old.keys() - used), copied=copied, written=written,
                downloaded=0, reason="independent rollback slot", previous=expected)


def image(doc, before, slot):
    """Preview.image 只取闭合字段。单机身份与跨机可比的内容摘要分开。"""
    rows = _files(inventory(slot))
    content = [[k, (slot / k).stat().st_size, v[-1]] for k, v in sorted(rows.items())]
    return validatePayload("Preview", dict(image=dict(
        tree=doc["tree"], runtime=doc["runtime"], lock=doc["lock"], scripts=doc["scripts"],
        before=before, preview=digest(content))))


def _observations(path, project):
    directory(path)
    db = path / "observations.sqlite3"
    info = db.lstat()
    require(plain_read(path / "observations.owner") ==
            canonical(["EW.Ext", str(info.st_dev), str(info.st_ino)]), "IDENTITY")
    status = database_status(db)
    require(status["status"]["projects"].keys() == {ident(project)}, "INCOMPATIBLE")
    return status


def migrate_copy(source, destination, *, project, run, operation, base, index, proof,
                 previous, expected, config, authorize, guard, reverse=False):
    """原代只读。副本保留旧事件及新观察；只有 I19 的状态变换可改变观察库。"""
    guard()
    require(not destination.is_relative_to(source) and not source.is_relative_to(destination)
            and not os.path.lexists(destination), "SCOPE")
    original = _observations(source, project)
    data = plain_read(source / "observations.sqlite3", 256 << 20)
    require(sha(data) == original["sha256"], "STALE")
    guard()
    directory(destination.parent)
    destination.mkdir()
    target = destination / "observations.sqlite3"
    with target.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    info = target.lstat()
    guard()
    with (destination / "observations.owner").open("xb") as owner:
        owner.write(canonical(["EW.Ext", str(info.st_dev), str(info.st_ino)]))
        owner.flush()
        os.fsync(owner.fileno())
    require(_observations(destination, project)["sha256"] == original["sha256"], "STALE")
    receipt = migrate_state(destination, project=project, run=run, operation=operation,
                            root=base, index=index, proof=proof, previous=previous, expected=expected,
                            config=config, authorize=authorize, reverse=reverse)
    guard()
    checked = _observations(destination, project)
    old = original["status"]["projects"][project]
    new = checked["status"]["projects"][project]
    require(new["seq"] == old["seq"] + 1 and new["epoch"] == old["epoch"]
            and receipt["receipt"]["prev"] == old["tip"] and digest(receipt["receipt"]) == new["tip"]
            and receipt["target"] == (previous if reverse else expected)
            and _observations(source, project) == original, "STALE")
    return dict(source=str(source), path=str(destination), project=project, run=run, operation=operation,
                before=original, after=checked, receipt=receipt)


# 唯一受信主控持用户锁和 P1 项目锁。临时复制先核后换，正式注册从不进入 P1。
class Trial(tr.Registration):
    ANCHOR = ["EW12", "trial"]
    HEAD = ["EW12", "trial-owner"]
    FILES = ("trial.json", "trial-session.json", "trial-live.json", "extensions.json")

    def __init__(self, setup):
        super().__init__(setup.home, setup.guard)
        self.setup = setup
        self.root = self.root.parent / "P1"
        self.active = self.root / "active.json"
        self.log = self.root / "transaction.json"
        self.operation = setup.run

    def _read_view(self, tx):
        require(not tr._present(self.active), "SCOPE")
        be.verify_projections(tx)
        require(tx.get("control", tr.ANCHOR) is None, "SCOPE")
        head = tx.get("control", self.HEAD)
        if head:
            require(tx.get("evidence", [*self.HEAD, head["operation"]]) == head
                    and tx.previous(digest([self.HEAD, head["operation"]]), head), "STALE")
        return head, tx.get("control", self.ANCHOR)

    def _view(self, store):
        with store._tx() as tx:
            return self._read_view(tx)

    def _files(self):
        return {k: tr._encode(tr._read_optional(self.root / k)) for k in self.FILES}

    def _store(self):
        path = self.root / "routes.db"
        return self._routes(tr.registry_id(path))

    def idle(self):
        if not tr._present(self.root):
            return None
        require(not tr._present(self.log) and not any(tr._present(self.root / key) for key in self.FILES),
                "PENDING")
        with be.route_view(self.root) as tx:
            head, anchor = self._read_view(tx)
        require(anchor is None and (not head or head["state"] in ("CLOSED", "CANCELLED")), "PENDING")
        require(not any(p.name.startswith("v-") for p in self.root.iterdir()), "PENDING")
        return head

    def closed(self, stage, links, *, activating):
        head = self.idle()
        setup = self.setup
        port = setup.authorization["port"]
        require(head and head["state"] == "CLOSED" and head["stage"] == digest(stage)
                and head["account"] == digest(setup.account) and head["device"] == be.device_id()
                and head["fingerprint"] == stage["checks"]["fingerprint"]
                and port.get("closed") == digest(head), "STALE")
        # 原试用关闭不可改。只有已激活的同一 stage 才可另核兼容宿主的独立新回执。
        initial = strict_loads(setup.proof(head["connections"]))
        require(initial["session"] == head["session"] and initial["fingerprint"] == head["fingerprint"]
                and initial["stageDigest"] == digest(stage), "STALE")
        if activating:
            require(set(port) == {"closed"} and links == initial and head["parent"] == setup.actor
                    and datetime.now(timezone.utc) < _time(head["expires"]), "REVOKED")
        else:
            latest = strict_loads(plain_read(setup.control / ("connections-" + setup.artifact + ".json")))
            require(latest == strict_loads(setup.proof(digest(latest)))
                    and latest["stageDigest"] == digest(stage) and latest["account"] == setup.account, "STALE")
            if links == latest:
                require(set(port) == {"closed"}, "SCOPE")
            else:
                require(port == dict(closed=digest(head), previous=digest(latest), refresh=digest(links))
                        and links["session"] not in (initial["session"], latest["session"])
                        and not tr._present(setup.control / "proofs" / digest(links)), "STALE")
        # 在 A06 结算前，路线库的提交不能单独授予激活资格。
        settled = setup.effect_tx.get("evidence", ["setup.complete", head["operation"]])
        require(settled and settled["mode"] == "trial-close" and settled["artifact"] == setup.artifact
                and settled["account"] == setup.account and settled["state"] == "CONFIRMED", "PENDING")
        setup.proof(head["restored"])
        return head

    def _change(self, store, before, new, updates, *, incoming=None, retire=None):
        self.guard()
        old_files = self._files()
        new_files = dict(old_files)
        for key, value in updates.items():
            require(key in self.FILES, "SCOPE")
            new_files[key] = tr._encode(value)
        pending = dict(phase="trial", opId=self.operation, owner=_dir(self.home), root=_dir(self.root),
                       registry=rootmap.registryId(store), before=old_files, after=new_files,
                       head=new, retire=retire, incoming=new["slot"] if incoming is not None else None)
        raw = canonical(pending)
        require(len(raw) <= 4 << 20 and self._view(store) == before, "STALE")
        tr._set(self.log, None, raw)
        try:
            if incoming is not None:
                self.guard()
                incoming.rename(self.version(new["slot"]))
            for key in self.FILES:
                self.guard()
                tr._set(self.root / key, tr._decode(old_files[key]), tr._decode(new_files[key]))
            anchor = None
            if new["state"] in ("OPEN", "BOUND"):
                trial = be.load(self.root, "trial.json")
                session = be.load(self.root, "trial-session.json") if new["state"] == "BOUND" else None
                anchor = be.trial_anchor(self.version(new["slot"]) / "base", trial, session)
            with store._tx() as tx:
                require((tx.get("control", self.HEAD), tx.get("control", self.ANCHOR)) == before
                        and self._files() == new_files and rootmap.registryId(store) == pending["registry"], "STALE")
                self.guard()
                tx.put("control", self.ANCHOR, anchor)
                tx.put("control", self.HEAD, new)
                tx.once("evidence", [*self.HEAD, self.operation], new)
                tx.record(digest([self.HEAD, self.operation]), new, tx.seq)
        except Exception:
            self.reconcile(self.operation)
            raise
        require(self.reconcile(self.operation), "UNKNOWN")
        return new

    def reconcile(self, operation):
        self.operation = ident(operation)
        if not tr._present(self.root):
            return False
        store = self._store()
        head, _ = self._view(store)
        applied = bool(head and head["operation"] == operation)
        raw = tr._read_optional(self.log)
        if raw is None:
            return applied
        pending = strict_loads(raw)
        require(pending["opId"] == operation and pending["owner"] == _dir(self.home)
                and pending["root"] == _dir(self.root), "SCOPE")
        if pending["phase"] == "retiring":
            self.recover()
            return applied
        require(pending["phase"] == "trial" and pending["registry"] == rootmap.registryId(store)
                and (not applied or head == pending["head"]), "STALE")
        for key in self.FILES:
            old, new = (tr._decode(pending[k][key]) for k in ("before", "after"))
            current = tr._read_optional(self.root / key)
            require(current in (old, new), "CONFLICT")
            self.guard()
            tr._set(self.root / key, current, new if applied else old)
        retire = pending["retire"] if applied else pending["incoming"]
        self.guard()
        if retire and tr._present(self.version(retire)):
            todo = dict(owner=pending["owner"], root=pending["root"], opId=operation,
                        phase="retiring", versions=[retire])
            tr._set(self.log, raw, canonical(todo))
            self._retire(todo)
        else:
            self._commit(raw)
        return applied

    def open(self, stage):
        setup, port = self.setup, self.setup.authorization["port"]
        self.idle()
        require(not tr._present(self.root / "STOP"), "STOPPED")
        require(set(port) == {"stage", "permission", "target", "epoch", "expires"}
                and port["stage"] == digest(stage) and natural(port["epoch"]) >= 0
                and datetime.now(timezone.utc) < _time(port["expires"]) <= _time(setup.original["expires"]), "SCOPE")
        target = strict_loads(setup.proof(port["target"]))
        sample = directory(Path(target["path"]))
        require(not sample.is_relative_to(self.root.parent) and not self.root.parent.is_relative_to(sample)
                and not sample.is_relative_to(setup.reg.config) and not sample.is_relative_to(setup.kit)
                and not setup.kit.is_relative_to(sample), "SCOPE")
        project_id = digest(_dir(sample))
        grant = dict(source="app.userMessage", scope="TRIAL", accountScope=digest(setup.account),
                     parent=setup.actor, project=project_id, device=be.device_id(), stage=digest(stage),
                     epoch=port["epoch"], expires=port["expires"])
        require(strict_loads(setup.proof(port["permission"])) == grant and target == dict(
            source="app.controller", path=str(sample), project=project_id, permission=port["permission"],
            trusted=True, single=True, projectOnly=True, fresh=True), "SCOPE")
        ensure(self.root, self.guard)
        store = self._routes()
        before = self._view(store)
        require(not store.get("control", ["EW12", "roots"], {}).get(project_id)
                and not tr._present(be.project_folder(self.root, project_id)), "CONFLICT")
        old = setup.reg.version(stage)
        slot = self.version(stage)
        files = inventory(old)
        require(digest(files) == stage["tree"] and not tr._present(slot), "STALE")
        size = sum((old / k).stat().st_size for k in _files(files))
        require(shutil.disk_usage(self.root).free > size + (32 << 20), "CAPACITY")
        config = tr._read_optional(setup.reg.root / "extensions.json")
        payload = {k: plain_read(old / k, 100 << 20) for k in _files(files) if not k.startswith("preview/")}
        fragments = tr.fragments(slot / "base", stage["aliases"])
        payload.update({"preview/" + k: v for k, v in fragments.items()})
        with tempfile.TemporaryDirectory(prefix="open-", dir=self.root) as scratch:
            kit = Path(scratch) / "slot"
            kit.mkdir()
            writes = project(kit, payload, self.guard, previous=old, expected=stage["tree"])
            physical = be.slot_digest(kit)
            trial = dict(schema="EW12.Trial/1", operation=setup.run, home=_dir(setup.home),
                         accountScope=digest(setup.account), parent=setup.actor, device=be.device_id(),
                         project=project_id, path=str(sample), registryId=rootmap.registryId(store),
                         stage=stage, stageDigest=digest(stage), preimage=digest(stage["preimage"]),
                         fingerprint=stage["checks"]["fingerprint"], permission=port["permission"],
                         target=port["target"], expires=port["expires"], epoch=port["epoch"],
                         inventory=physical, config=sha(config) if config is not None else None)
            head = dict(operation=setup.run, state="OPEN", trial=digest(trial), stage=digest(stage),
                        slot=dict(artifactDigest=setup.artifact, tree=physical),
                        writes=setup.put("Observation", setup.run + ".trial", writes))
            require(setup.reg.preimage() == stage["preimage"], "STALE")
            return self._change(store, before, head, {"trial.json": canonical(trial),
                                "extensions.json": config}, incoming=kit)

    def advance(self, stage):
        setup, port = self.setup, self.setup.authorization["port"]
        store = self._store()
        head, anchor = self._view(store)
        trial = be.load(self.root, "trial.json")
        require(head and head["trial"] == port["trial"] == digest(trial)
                and trial["accountScope"] == digest(setup.account) and trial["parent"] == setup.actor
                and trial["stage"] == stage and trial["device"] == be.device_id()
                and trial["registryId"] == rootmap.registryId(store), "STALE")
        base = self.version(stage) / "base"
        session = be.load(self.root, "trial-session.json") if head["state"] == "BOUND" else None
        require(be.trial_anchor(base, trial, session) == anchor and
                be.slot_digest(base.parent) == trial["inventory"] == head["slot"]["tree"]
                and be.config_pin(self.root) == trial["config"], "STALE")
        if setup.operation == "trial-bind":
            require(head["state"] == "OPEN" and set(port) == {"trial", "session", "live"}, "SCOPE")
            session = port["session"]
            live = port["live"]
            require(session.keys() == set("source trial session turn accountScope project device fingerprint epoch "
                                        "expires trusted single evidence actions methods".split())
                    and type(session["actions"]) is list and type(session["methods"]) is list
                    and {"modules", "route", "start", "release"} <= set(session["actions"])
                    and "auto" in session["methods"], "SCOPE")
            proof = strict_loads(setup.proof(session["evidence"]))
            require(proof == {k: v for k, v in session.items() if k != "evidence"}
                    and session["source"] == "app.trial" and session["trusted"] is True
                    and session["single"] is True and ident(session["session"]) != setup.actor
                    and ident(session["turn"]) and session["trial"] == digest(trial)
                    and all(session[k] == trial[k] for k in ("accountScope", "device", "project", "fingerprint", "epoch"))
                    and datetime.now(timezone.utc) < _time(session["expires"]) <= _time(trial["expires"])
                    and live["binding"] == digest(session) and live["session"] == session["session"]
                    and live["account"] == setup.account and live["authorized"] is True
                    and live["trusted"] is True and live["single"] is True and live["epoch"] == trial["epoch"]
                    and live["source"] == "app.get_usage_limits" and be.limit(live) == "CONTINUE"
                    and 0 <= (datetime.now(timezone.utc) - _time(live["observedAt"])).total_seconds() <= 600,
                    "REVOKED")
            require(not tr._present(self.root / "trial-session.json") and
                    not tr._present(self.root / "trial-live.json"), "CONFLICT")
            return self._change(store, (head, anchor), dict(head, operation=setup.run, state="BOUND",
                binding=digest(session)), {"trial-session.json": canonical(session), "trial-live.json": canonical(live)})
        snapshot = tr.paused(self.root)
        result = dict(operation=setup.run, trial=digest(trial), stage=digest(stage), device=trial["device"],
                      account=trial["accountScope"], released=digest(snapshot), state="CANCELLED")
        if setup.operation == "trial-close":
            require(session and head["binding"] == digest(session) and set(port) == {
                    "trial", "session", "connections", "restored"} and port["session"] == digest(session), "SCOPE")
            be.trial_call(base, "modules", [])
            row = tr._root_rows(self.root).get(trial["project"])
            require(row and row["state"] == "RELEASED" and row["run"] == digest([session["session"], session["turn"]])
                    and row["accountScope"] == trial["accountScope"], "PENDING")
            links = setup.connections(stage)
            require(links["session"] == session["session"] and digest(links) == port["connections"], "STALE")
            restored = strict_loads(setup.proof(port["restored"]))
            require(restored == dict(source="app.controller", trial=digest(trial), session=digest(session),
                    project=trial["project"], release=row["opId"], connections=digest(links),
                    restored=True, single=True), "SCOPE")
            setup.preserve(canonical(links))
            result.update(state="CLOSED", parent=trial["parent"], session=links["session"], connections=digest(links),
                          fingerprint=links["fingerprint"], expires=session["expires"], restored=port["restored"])
        else:
            require(setup.operation == "trial-cancel" and set(port) == {"trial"}, "SCOPE")
        return self._change(store, (head, anchor), result, dict.fromkeys(self.FILES), retire=head["slot"])
