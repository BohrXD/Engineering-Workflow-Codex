"""Desktop entry and App-owned originals. No host or install authority on stdin.

The trusted parent checks native events and updates the private current
registration under the project lock. Sharing the Windows account is L2 only.
"""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import ctypes
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
from types import SimpleNamespace
from uuid import uuid4

from adapters.isolation import _dir, path_in
from bridge import providers, rootmap
from bridge.budget import quotaDecision
from bridge.host import _time
from bridge.registry import readRecord
from core.decode import canonical, strict_loads
from core.snapshot import _read, _probe, safe_relative
from core.store import Store, Transaction, digest, ident, natural, operation, require
from pack.host_lock import host_lock, plain_read


def home():
    # CSIDL_PROFILE, using the calling token, not USERPROFILE or a client path.
    buffer = ctypes.create_unicode_buffer(32768)
    require(ctypes.windll.shell32.SHGetFolderPathW(None, 40, None, 0, buffer) == 0, "IDENTITY")
    path = Path(buffer.value)
    require(path.is_absolute() and path == Path.home(), "IDENTITY")
    return path


def load(directory, name):
    path = path_in(directory, name)
    return strict_loads(_read(path, lambda p: p == path, metadata=True))


def private_root(user):
    return user / "AppData/Local/EngineeringWorkflow/A1"


def device_id():
    name = ctypes.create_unicode_buffer(257)
    size = ctypes.c_ulong(len(name))
    require(ctypes.windll.kernel32.GetComputerNameW(name, ctypes.byref(size)), "IDENTITY")
    return digest([name.value, _dir(home())[0]])


def config_pin(root):
    path = root / "extensions.json"
    return _read(path, lambda p: p == path)[0] if os.path.lexists(path) else None


def slot_digest(slot):
    """Same inventory contract as the installer. Never import its candidate code."""
    rows = {"/": _dir(slot)}
    pending = [slot]
    while pending:
        for path in pending.pop().iterdir():
            info = _probe(path, lambda _: True)
            key = safe_relative(path.relative_to(slot).as_posix())
            identity = [str(info.st_dev), str(info.st_ino), str(info.st_birthtime_ns)]
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
                key += "/"
            else:
                identity.append(_read(path, lambda p: p == path)[0])
            rows[key] = identity
    return digest(rows)


def _sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "SCHEMA")
    return value


def _slot(base):
    return dict(root=_dir(base.parent.parent), slot=_dir(base.parent), base=_dir(base),
                deps=_dir(base.parent / "deps"))


def trial_anchor(base, trial, session):
    """Compute a projection for a separately authorized R104 transaction."""
    return dict(trial=digest(trial), session=digest(session) if session is not None else None, **_slot(base))


def is_trial(base):
    return base.parent.parent == private_root(home()).parent / "P1"


def _trial(base, *, full, action=None, methods=(), project=None, owner=None):
    user = home()
    a1 = private_root(user)
    root = a1.parent / "P1"
    require(base.parent.parent == root and base.name == "base" and
            not any(os.path.lexists(root / name) for name in ("transaction.json", "active.json", "STOP")),
            "SCOPE")
    trial = load(root, "trial.json")
    session = load(root, "trial-session.json")
    live = load(root, "trial-live.json")
    require(trial.keys() == set("schema operation home accountScope parent device project path registryId stage "
                                "stageDigest preimage fingerprint permission target expires epoch inventory config".split())
            and session.keys() == set("source trial session turn accountScope project device fingerprint epoch "
                                      "expires trusted single evidence actions methods".split()), "SCHEMA")
    item = trial["stage"]
    target = Path(trial["path"])
    now = datetime.now(timezone.utc)
    require(trial["schema"] == "EW12.Trial/1" and trial["home"] == _dir(user)
            and ident(trial["operation"]) and trial["device"] == device_id()
            and target.is_absolute() and str(target) == trial["path"]
            and not target.is_relative_to(a1.parent) and not a1.parent.is_relative_to(target)
            and trial["project"] == digest(_dir(target)) and _sha(trial["permission"]) and _sha(trial["target"])
            and trial["stageDigest"] == digest(item) and trial["preimage"] == digest(item["preimage"])
            and trial["fingerprint"] == _sha(item["checks"]["fingerprint"])
            and trial["config"] == config_pin(root) and trial["epoch"] == natural(trial["epoch"])
            and base.parent.name == "v-" + _sha(item["artifactDigest"])[:24], "STALE")
    require(session["trial"] == digest(trial) and session["source"] == "app.trial"
            and session["trusted"] is True and session["single"] is True and _sha(session["evidence"])
            and ident(session["session"]) != ident(trial["parent"]) and ident(session["turn"])
            and all(session[k] == trial[k] for k in ("device", "project", "accountScope", "epoch", "fingerprint"))
            and natural(session["epoch"]) == trial["epoch"] and now < _time(session["expires"]) <= _time(trial["expires"])
            and type(session["actions"]) is list and type(session["methods"]) is list, "REVOKED")
    require(live["source"] == "app.get_usage_limits" and live["binding"] == digest(session)
            and live["session"] == session["session"] and natural(live["epoch"]) == trial["epoch"]
            and digest(ident(live["account"])) == trial["accountScope"]
            and live["trusted"] is True and live["single"] is True and live["authorized"] is True
            and live["stopped"] is False and 0 <= (now - _time(live["observedAt"])).total_seconds() <= 600
            and limit(live) == "CONTINUE", "REVOKED")
    if project is not None:
        require(project == target and owner["session"] == session["session"]
                and owner["account"] == live["account"] and owner["root"] == str(project), "SCOPE")
    if action is not None:
        require(action in session["actions"] and set(methods) <= set(session["methods"]), "SCOPE")
    with route_view(root, trial["registryId"]) as tx:
        require(tx.get("control", ["EW12", "installation"]) is None and
                tx.get("control", ["EW12", "trial"]) == trial_anchor(base, trial, session), "STALE")
    if full:
        active = load(a1, "active.json") if os.path.lexists(a1 / "active.json") else None
        require(not os.path.lexists(a1 / "transaction.json") and item["preimage"]["state"] == digest(active)
                and slot_digest(base.parent) == trial["inventory"], "STALE")
        launcher = plain_read(path_in(base, "flow.cmd"))
        require(b' -I -B -S "%~dp0desktop\\flow.py"' in launcher and b"python.exe" in launcher.lower()
                and plain_read(path_in(base, "desktop/flow.py")) and
                plain_read(path_in(base, "desktop/WORKFLOW.md")), "MISSING")
        preview = base.parent / "preview"
        for file in ["AGENTS.md", *["skills/" + ident(name) + "/SKILL.md" for name in item["aliases"]]]:
            raw = plain_read(path_in(preview, file))
            require(str(base / "flow.cmd").encode() in raw and str(a1).encode() not in raw and
                    str(base / "desktop/WORKFLOW.md").encode() in raw, "STALE")
        observed = providers.observe_host()
        require(observed["fingerprint"] == digest(observed["components"]) == session["fingerprint"], "STALE")
    return item, trial["registryId"]


@contextmanager
def route_view(root, expected=None):
    path = path_in(root, "routes.db")
    routes = SimpleNamespace(path=path, project="EW12.Roots")
    identity = rootmap.registryId(routes)
    require(expected is None or identity == expected, "IDENTITY")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        yield Transaction(db, routes.project)
        require(identity == rootmap.registryId(routes), "STALE")


def installation(base):
    user = home()
    root = private_root(user)
    slot = base.parent
    if is_trial(base):
        item, identity = _trial(base, full=False)
    else:
        require(slot.parent == root and base == slot / "base" and
                not os.path.lexists(root / "transaction.json") and not os.path.lexists(root / "trial.json"), "SCOPE")
        state = load(root, "active.json")
        require(state.keys() == {"home", "versions", "originalAbsent", "origin", "registryId"}
                and state["home"] == _dir(user) and type(state["versions"]) is list
                and state["versions"] and type(state["originalAbsent"]) is bool
                and type(state["origin"]) is dict, "STALE")
        item = state["versions"][-1]
        archive = _sha(item["artifactDigest"])
        require(slot.name == "v-" + archive[:24] and all(
                x["artifactDigest"] != archive for x in state["versions"][:-1]), "STALE")
        identity = state["registryId"]
        with route_view(root, identity) as tx:
            require(tx.get("control", ["EW12", "installation"]) == dict(active=digest(state), **_slot(base))
                    and tx.get("control", ["EW12", "trial"]) is None, "STALE")
    require(digest(load(slot, "policy.json")) == item["policy"]
            and item["lock"] == digest(providers.release_lock()), "STALE")
    providers.verifyCombination(item["product"], expected=item["productPin"])
    return item, identity


def trial_call(base, action, methods, project=None):
    if is_trial(base):
        root = base.parent.parent
        def snapshot():
            return digest([load(root, name) for name in ("trial.json", "trial-session.json", "trial-live.json")])
        before = snapshot()
        selected = _trial(base, full=True, action=action, methods=methods)
        if project is not None:
            require(str(project) == load(root, "trial.json")["path"], "SCOPE")
        require(snapshot() == before, "REVOKED")
        return selected, before


@contextmanager
def controller_lock(folder):
    import msvcrt
    with host_lock(home()):
        _dir(folder)
        with path_in(folder, "controller.lock").open("a+b") as stream:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            yield


def limit(live, controls=None):
    windows = live["windows"]
    pct = None
    if type(windows) is dict and windows and all(type(v) is int and 0 <= v <= 100
                                                for v in windows.values()):
        pct = min(windows.values())
    if controls is None:
        controls = dict(rule={"enabled": False}, pending=False, hardLimitReached=False)
    return quotaDecision(quota=pct, stopped=live["stopped"], sameAccount=True, **controls)


def project_folder(root, project):
    return root / "controls" / project[:16]


def check_length(control, paths=()):
    # The frozen A09 writes a 64-hex lease and real loose Git objects.
    root = control / "work" / ("w-" + "0" * 64)
    for rel in [".git/objects/00/" + "0" * 38, *paths]:
        require(len(str(root / rel).encode("utf-16-le")) // 2 < 260, "PATH_LENGTH")


class Entry:
    """Only the installed private project slot may supply parent observations."""

    def __init__(self, base, root, ctl, *, read=False):
        self.base, self.root, self.ctl = base, root, ctl
        self.item, self.registry = self.version()
        self.r = base.parent.parent
        require(root.is_absolute() and ctl.is_absolute() and not root.is_relative_to(self.r)
                and not self.r.is_relative_to(root), "SCOPE")
        self.project = digest(_dir(root))
        self.folder = project_folder(self.r, self.project)
        require(ctl.parent == self.folder / "runs", "SCOPE")
        if not read:
            check_length(ctl)
        self.current = load(self.folder, "current.json")
        self.owner_file = "access.json" if read else "owner.json"
        owner = load(ctl, self.owner_file)
        self.run = digest([ident(owner["session"]), ident(owner["turn"])])
        self.trial = is_trial(base)
        self.trial_session = None
        if self.trial:
            _trial(base, full=False, project=root, owner=owner)
            registration = load(self.r, "trial-session.json")
            self.trial_session = digest(registration)
            if not read:
                require(owner["turn"] == registration["turn"], "SCOPE")
        self.identity = _dir(ctl)
        require(ctl.name == self.run[:16] and self.current == dict(
            source="app.userMessage", project=self.project, run=self.run, owner=digest(owner),
            control=self.identity, installed=self.item["artifactDigest"], kind=self.owner_file,
            projection=self.current["projection"]), "SCOPE")
        self.projection = load(ctl, "parent.json")
        require(self.current["projection"] == digest(self.projection), "STALE")
        require(self.projection["live"] == digest(load(ctl, "live.json")), "STALE")
        self.ledger = self.folder / "ledger.db"
        self.key = ["desktop", self.run]
        self._pins = {}
        records = ("trial.json", "trial-session.json", "trial-live.json") if self.trial else ("active.json",)
        for path in (self.folder / "current.json", ctl / "parent.json", ctl / self.owner_file,
                     *(self.r / f for f in records), self.base.parent / "policy.json"):
            self._pins[path] = _read(path, lambda p: p == path, metadata=True)
        self.recheck(full=True)

    def version(self):
        return installation(self.base)

    def recheck(self, full=False):
        require(not os.path.lexists(self.r / "transaction.json"), "STALE")
        for path, original in self._pins.items():
            require(_read(path, lambda p: p == path, metadata=True) == original, "REVOKED")
        require(self.identity == _dir(self.ctl) and self.project == digest(_dir(self.root)), "IDENTITY")
        if self.trial:
            _trial(self.base, full=False)
        if not full:
            return
        require(self.identity == _dir(self.ctl) and self.project == digest(_dir(self.root))
                and load(self.folder, "current.json") == self.current
                and load(self.ctl, "parent.json") == self.projection
                and digest(load(self.ctl, self.owner_file)) == self.current["owner"]
                and self.version() == (self.item, self.registry), "REVOKED")

    def routes(self):
        path = path_in(self.r, "routes.db")
        require(path.is_file(), "MISSING")
        store = Store(path, "EW12.Roots")
        require(rootmap.registryId(store) == self.registry, "IDENTITY")
        store.verify()
        return store

    def _head(self):
        path = path_in(self.folder, "startup.json")
        if not os.path.lexists(path):
            return None
        value = load(self.folder, "startup.json")
        require(value["digest"] == digest(value["body"]), "STALE")
        return value["body"]

    def save_start(self, controller, **updates):
        """Under the project lock. This is a locator, never authority or a root."""
        controller.guard()
        value = dict(self.opening or {}, **updates)
        location = self.folder / "startup.json"
        temp = self.folder / ("start-" + uuid4().hex + ".part")
        with temp.open("xb") as stream:
            stream.write(canonical(dict(body=value, digest=digest(value))))
            stream.flush()
            os.fsync(stream.fileno())
        controller.guard()
        require(self._head() == self.opening, "STALE")
        os.replace(temp, location)
        self.opening = value

    def _binding(self):
        extra = {"trial": self.trial_session} if self.trial else {}
        return dict(project=self.project, run=self.run, owner=self.current["owner"], path=str(self.root), **extra,
                    folder=_dir(self.folder), control=self.identity, installation=self.item["artifactDigest"],
                    registry=self.registry, epoch=self.projection["epoch"], policy=self.item["policy"],
                    operation=digest(["desktop", self.project, self.run]))

    def begin(self, controller, method):
        require(self.projection["clear"] is True and not self.projection["outstanding"], "PENDING")
        if self.opening and self.opening["run"] == self.run:
            require(method == self.opening["method"] and controller.probe_digest == self.opening["probes"]
                    and digest(self.projection["channels"]) == self.opening["channels"], "STALE")
            if self.opening["preparation"] is not None:
                require(rootmap._file(self.preparation) == self.opening["preparation"], "STALE")
            else:
                self._prepare_file(controller)
            return
        require(not os.path.lexists(controller.work) and not os.path.lexists(self.preparation), "CONFLICT")
        prior = self.row
        before = dict(epoch=0, seq=0, generation=0, route=digest(None), book=None)
        if prior:
            with closing(sqlite3.connect(self.ledger.as_uri() + "?mode=ro", uri=True)) as db:
                tx = Transaction(db, self.project)
                before.update(epoch=tx.epoch, seq=tx.seq, generation=prior["generation"],
                              route=digest(prior), book=prior["book"])
        require(before["epoch"] == self.projection["epoch"], "STALE")
        self.save_start(controller, **self._binding(), method=method, probes=controller.probe_digest,
                        channels=digest(self.projection["channels"]), before=before,
                        phase="PREPARING", prepared=None, preparation=None, work=None, closing=None)
        self._prepare_file(controller)

    def _prepare_file(self, controller):
        require(not os.path.lexists(self.preparation), "UNKNOWN")
        self.preparation.touch(exist_ok=False)
        self.save_start(controller, preparation=rootmap._file(self.preparation))

    def _activation_tail(self, tx, root, start):
        # If the process died before its first Desktop commit, refuse even
        # one unrelated event in place of the grant or the assignment pool.
        baseline = root["body"]["anchor"]["baseline"]["digest"]
        run = root["run"]
        extra = tx.seq - start
        require(0 <= extra <= 2, "UNKNOWN")
        key = digest([run, baseline, self.opening["owner"]])
        grant = tx.get("grant", key)
        pool = tx._db.execute("SELECT * FROM pool WHERE k=?", (run,)).fetchone()
        require(bool(grant) == (extra >= 1) and bool(pool) == (extra == 2), "UNKNOWN")
        if grant:
            proof = grant["origin"]
            ref = dict(kind="Grant", key=key, version="1.0.0", digest=digest(grant))
            op = operation(run, "PLAN", 0, "AUTHORIZE", digest(proof))
            receipt = tx.previous(op, ref)
            require(receipt and receipt["seq"] == start + 1 and proof["key"] == key
                    and not grant["revoked"] and grant["epoch"] == tx.epoch, "STALE")
        if pool:
            receipt = tx.previous(digest(["pool", run]), list(pool))
            require(receipt and receipt["seq"] == start + 2, "STALE")

    def _probe_root(self, row, *, historical=False):
        """Inspect a committed I01 anchor without creating or updating a project."""
        if not self.ledger.exists():
            require(row["state"] == "PENDING" and row["book"] is None, "UNKNOWN")
            return None, False
        physical = rootmap._file(self.ledger)
        require(row["book"] == physical or (row["state"] == "PENDING" and row["book"] is None),
                "IDENTITY")
        with closing(sqlite3.connect(self.ledger.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='project'").fetchone():
                require(row["state"] == "PENDING", "UNKNOWN")
                return None, False
            tx = Transaction(db, self.project)
            head = tx.get("control", ["EW12", "root"])
            if head is None:
                require(row["state"] == "PENDING", "UNKNOWN")
                return None, False
            env = tx.get("evidence", ["EW12", head["key"]])
            if (not env or env["run"] != row["run"] or
                    env["body"]["anchor"]["state"] != row["target"]):
                require(row["state"] == "PENDING", "STALE")
                return None, False
            root = readRecord(tx, head, kind="Root", run=row["run"])
            a = root["body"]["anchor"]
            require(tx.epoch == root["epoch"] and (historical or tx.epoch == self.projection["epoch"]) and
                    a["registryGen"] == row["generation"] and root["opId"] == row["opId"]
                    and a["accountScope"] == row["accountScope"] and digest(a["baseline"]) == row["baseline"]
                    and digest(root["inputs"][0]) == row["proof"] and root["expectedSeq"] < tx.seq
                    and tx.get("control", ["EW12", self.project, row["run"], "Root", row["opId"]]) == head,
                    "STALE")
            desktop = tx.get("control", ["desktop", row["run"]])
            ending = self.opening.get("closing")
            previous = None
            if row["target"] == "RELEASED":
                require(desktop and ending and ending["original"] == desktop["rootRef"]
                        and ending["before"] == root["expectedSeq"]
                        and root["expectedSeq"] + 1 == tx.seq, "STALE")
                previous = desktop["rootRef"]
            receipt = tx.previous(head["key"], dict(before=previous, after=head))
            require(receipt and receipt["seq"] == root["expectedSeq"] + 1, "STALE")
            if desktop:
                require(desktop["owner"] == self.opening["owner"] and desktop["identity"] == self.opening["control"]
                        and desktop["baseRef"] == a["baseline"], "STALE")
            elif row["target"] == "ACTIVE":
                # Before the first Desktop commit only the original grant and
                # its single pool can follow the I01 registration.
                self._activation_tail(tx, root, receipt["seq"])
            else:
                raise ValueError("UNKNOWN")
            return head, bool(desktop)

    def preflight(self, action):
        self.recheck(full=True)
        with route_view(self.r, self.registry) as tx:
            verify_projections(tx)
            prior_reads = tx.get("control", _READS, {}).get(self.project, {})
            for run, pin in prior_reads.items():
                require(run[:16] != self.run[:16], "CONFLICT")
                _closed(tx, self.r, self.project, run, pin)
        self.preparation = self.ctl / "preparation.db"
        self.row = row = self.routes().get("control", ["EW12", "roots"], {}).get(self.project)
        self.opening = head = self._head()
        self.anchor = None
        self.phase = None
        if row:
            require(row["control"] == digest(_dir(self.folder)) and row["path"] == str(self.root)
                    and row["controlPath"] == str(self.folder), "IDENTITY")
        if head and head["run"] == self.run:
            require(all(head[k] == v for k, v in self._binding().items()), "STALE")
            require(action != "start", "CONFLICT")
            if digest(row) == head["before"]["route"]:
                require(head["phase"] in ("PREPARING", "BINDING")
                        and (rootmap._file(self.ledger) if self.ledger.exists() else None)
                        == head["before"]["book"], "UNKNOWN")
                self.phase = "PREPARING"
            else:
                require(row and row["run"] == self.run and row["opId"] == head["operation"]
                        and row["baseline"] == digest(head["prepared"]["baseRef"])
                        and row["generation"] == head["before"]["generation"] + 1, "STALE")
                self.anchor, active = self._probe_root(row)
                if row["state"] == "PENDING":
                    self.phase = "PENDING"
                elif row["state"] == "RELEASED":
                    require(head.get("closing"), "UNKNOWN")
                    self.phase = "RELEASED"
                elif not active:
                    self.phase = "ACTIVATING"
                else:
                    require(row["state"] == "ACTIVE" and self.anchor, "STALE")
            if self.phase:
                require(action in ("status", "recover", "pause") or
                        action == "release" and self.phase == "RELEASED", "PENDING")
            return
        if row:
            require(row["state"] == "RELEASED" and head and head["run"] == row["run"]
                    and head.get("closing") and head["operation"] == row["opId"]
                    and digest(load(self.ctl, "owner.json")["account"]) == row["accountScope"], "PENDING")
            self._probe_root(row)
        else:
            require(not head and not os.path.lexists(self.ledger), "UNKNOWN")
        require(action in ("start", "pause"), "MISSING")
        if action == "start":
            require(not self.projection["outstanding"] and self.projection["clear"] is True, "PENDING")

    def summary(self):
        before = self.opening["before"]
        state = self.phase
        return dict(state=state, run=self.run, operation=self.opening["operation"],
                    generation=before["generation"] + 1,
                    target="ACTIVE" if state == "PREPARING" else self.row["target"],
                    committed=bool(self.anchor), rootRef=self.anchor, next="QUERY" if
                    state == "PENDING" and not self.anchor else "CLOSED" if state == "RELEASED" else "recover")

    def bind(self, controller, baseline, action):
        routes = self.routes()
        old = routes.get("control", ["EW12", "roots"], {}).get(self.project)
        gen = old["generation"] if old else 0
        op = digest(["desktop", self.project, self.run])
        if action != "BIND":
            require(old and old["opId"] == op and old["run"] == self.run
                    and old["owner"] == digest([controller.actor, controller.actor]), "SCOPE")
        clear = self.projection["clear"] is True and not self.projection["outstanding"]
        if action == "BIND":
            before = self.opening["before"]
            require(digest(old) == before["route"] and gen == before["generation"] and
                    baseline == self.opening["prepared"]["baseRef"], "STALE")
            epoch, seq = before["epoch"], before["seq"]
        else:
            epoch, seq = controller.store.epoch(), controller.store.seq()
        body = dict(project=self.project, run=self.run, opId=op, actor=controller.actor,
                    session=controller.actor, accountScope=digest(controller.owner["account"]),
                    registryId=self.registry, control=str(self.folder), controlId=digest(_dir(self.folder)),
                    baseline=baseline, expectedGen=gen, epoch=epoch,
                    expectedSeq=seq, expires=controller.owner["expires"],
                    action=action, authorized=True, clear=clear)
        ref = controller.put("Input", digest(body), body)

        def current():
            controller.guard()
            return ref

        reply = rootmap.bindRoot(self.root, registry=rootmap.RootRegistry(routes, current, controller.read),
                                 run=self.run, opId=op, expectedGen=gen, baseline=baseline)
        require(reply["result"] == "OK", reply["reason"])
        return reply["refs"][0]

# Independent observations have no project ledger. Their start and close
# receipts share the trusted router's event history, never its I01 root map.
_READS = ["EW12", "reads"]


def _file_pin(path):
    return dict(file=rootmap._file(path), sha256=_read(path, lambda p: p == path)[0])


def _book_files(directory):
    _dir(directory)
    db = directory / "observations.sqlite3"
    owner = directory / "observations.owner"
    for suffix in ("-wal", "-journal", "-shm"):
        require(not os.path.lexists(str(db) + suffix), "PENDING")
    if not os.path.lexists(db) and not os.path.lexists(owner):
        return None
    info = db.lstat()
    require(plain_read(owner) == canonical(["EW.Ext", str(info.st_dev), str(info.st_ino)]), "IDENTITY")
    return dict(directory=_dir(directory), db=_file_pin(db), owner=_file_pin(owner))


def verify_projections(tx, *, observation_run=None):
    """Reconcile I03 receipts and actual rows in a borrowed, read-only snapshot."""
    expected = {}
    project, count, tip = tx.project, 0, "0" * 64
    rows = tx._db.execute("SELECT seq,op,payload,receipt FROM event WHERE project=? ORDER BY seq", (project,))
    for seq, op, payload, raw in rows:
        event = strict_loads(payload)
        count += 1
        receipt = dict(event=digest([project, seq, op]), seq=seq, prev=tip, body=digest(event))
        require(count == seq and op == event["op"] and project == event["project"]
                and canonical(event) == payload and canonical(receipt) == raw, "STALE")
        tip = digest(receipt)
        for domain, key, sha in event["changes"]:
            require(domain not in ("claim", "release"), "SCOPE")
            expected[domain, key] = sha
        if observation_run:
            source = event["request"].get("source")
            if isinstance(source, dict) and "run" in source:
                require(source["project"] == project and source["run"] == observation_run, "SCOPE")
    require(tip == tx.tip and count == tx.seq, "STALE")
    for domain, key, raw in tx._db.execute("SELECT domain,k,body FROM projection WHERE project=?", (project,)):
        require(expected.pop((domain, key), None) == hashlib.sha256(raw).hexdigest(), "STALE")
        if domain == "control" and observation_run:
            item = strict_loads(raw)
            if isinstance(item, dict):
                require(not item.get("pending"), "PENDING")
    require(not expected, "MISSING")


def book_snapshot(directory, project, run):
    """Read committed I19 events without opening or migrating a writable Store."""
    before = _book_files(directory)
    if before is None:
        return None
    dbpath = directory / "observations.sqlite3"
    with closing(sqlite3.connect(dbpath.as_uri() + "?immutable=1&mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        require(db.execute("SELECT name FROM project").fetchall() == [(project,)], "SCOPE")
        tx = Transaction(db, project)
        verify_projections(tx, observation_run=run)
    require(_book_files(directory) == before, "STALE")
    return dict(before, seq=tx.seq, tip=tx.tip, epoch=tx.epoch)


def _read_image(folder, control):
    """Bind the entire authorized input tree and its physical lock, never just a flag."""
    names = {p.name for p in control.iterdir()}
    required = {"parent.json", "live.json", "access.json", "reads"}
    require(required <= names <= required | {"observations.sqlite3", "observations.owner"}, "PENDING")
    access = load(control, "access.json")
    reads = control / "reads"
    _dir(reads)
    records = {path.name: _file_pin(path) for path in reads.iterdir()}
    require(set(records) == {ident(k) + ".json" for k in access["records"]} and
            all(records[k + ".json"]["sha256"] == r["sha256"] for k, r in access["records"].items()), "STALE")
    return dict(folder=_dir(folder), control=_dir(control), lock=rootmap._file(folder / "controller.lock"),
                access=digest(access), parent=digest(load(control, "parent.json")),
                authority=digest({k:v for k,v in access.items() if k != "records"}),
                live=digest(load(control, "live.json")), records={
                    key:digest([value, records[key + ".json"]]) for key, value in access["records"].items()})


def _receipt(tx, pin):
    row = tx.get("evidence", [*_READS, pin])
    require(row and digest(row) == pin and tx.previous(digest([_READS, pin]), row), "STALE")
    return row


def _read_commit(tx, row, previous):
    table = tx.get("control", _READS, {})
    runs = table.setdefault(row["project"], {})
    require(runs.get(row["run"]) == previous, "STALE")
    pin = digest(row)
    tx.once("evidence", [*_READS, pin], row)
    runs[row["run"]] = pin
    tx.put("control", _READS, table)
    tx.record(digest([_READS, pin]), row, tx.seq)
    return pin


def _last_close(tx, row):
    """A preflight rejection is distinct from an invocation or a completion."""
    require(row["state"] in ("NOT_STARTED", "CLOSED"), "PENDING")
    if row["state"] == "NOT_STARTED":
        require("start" not in row and "result" not in row and row["reason"], "STALE")
        if row["lastClosed"] is None:
            require(row["book"] is None, "STALE")
            return None
        prior = _receipt(tx, row["lastClosed"])
        require(prior["state"] == "CLOSED" and all(prior[k] == row[k] for k in
                ("project", "run", "accountScope", "installed", "path", "trial", "book")), "STALE")
        row = prior
    start = _receipt(tx, row["start"])
    require(start["state"] == "OPEN" and all(row[k] == value for k, value in start.items()
            if k not in ("state", "book")), "STALE")
    return row


def _closed(tx, root, project, run, pin, *, include_unstarted=False):
    row = _receipt(tx, pin)
    closed = _last_close(tx, row)
    require(row["project"] == project and row["run"] == run, "STALE")
    folder = project_folder(root, project)
    ctl = folder / "runs" / run[:16]
    require(_dir(ctl) == row["image"]["control"] and _read_image(folder, ctl) == row["image"]
            and book_snapshot(ctl, project, run) == row["book"], "STALE")
    access = load(ctl, "access.json")
    require(access["root"] == row["path"] and digest(_dir(Path(row["path"]))) == project
            and digest([access["session"], access["turn"]]) == run
            and digest(access["account"]) == row["accountScope"], "STALE")
    return row if include_unstarted else closed


def read_inventory(root, *, include_unstarted=False):
    """Use include_unstarted=True for maintenance, False for completed observations."""
    result = {}
    if not os.path.lexists(root / "routes.db"):
        return result
    with route_view(root) as tx:
        verify_projections(tx)
        for project, runs in tx.get("control", _READS, {}).items():
            require(_sha(project) and runs, "PENDING")
            for run, pin in runs.items():
                row = _closed(tx, root, project, _sha(run), pin, include_unstarted=include_unstarted)
                if row is not None:
                    result.setdefault(project, {})[run] = row
    return result


@contextmanager
def preflight_read(entry, request, recheck):
    """This scope ends before OPEN. Never infer non-execution from absence of a DB."""
    recheck()
    entry.recheck(full=True)
    image = _read_image(entry.folder, entry.ctl)
    previous = _book_files(entry.ctl)
    try:
        yield
    except (ValueError, KeyError, TypeError) as exc:
        recheck()
        require(_read_image(entry.folder, entry.ctl) == image and _book_files(entry.ctl) == previous, "STALE")
        reason = str(exc) if isinstance(exc, ValueError) and str(exc) in {
            "MISSING", "SCOPE", "STALE", "CONFLICT", "SCHEMA", "INCOMPATIBLE", "DISABLED"} else "INVALID"
        _register_read(entry, request, reason=reason)
        raise


def start_read(entry, request):
    return _register_read(entry, request)


def _register_read(entry, request, *, reason=None):
    """Only enter OPEN after successful preflight. Both locks are still held."""
    entry.recheck(full=True)
    routes = entry.routes()
    project, run = entry.project, entry.run
    owner = load(entry.ctl, "access.json")
    image = _read_image(entry.folder, entry.ctl)
    before = _book_files(entry.ctl)
    with routes._tx() as tx:
        verify_projections(tx)
        route = tx.get("control", ["EW12", "roots"], {}).get(project)
        if route is None:
            require(not any(os.path.lexists(entry.folder / p) for p in ("ledger.db", "startup.json")), "PENDING")
        else:
            require(route["state"] == route["target"] == "RELEASED" and
                    route["control"] == digest(image["folder"]) and route["accountScope"] == digest(owner["account"]),
                    "PENDING")
            entry.opening = entry._head()
            require(entry.opening and entry.opening["run"] == route["run"] and entry.opening["closing"]
                    and entry._probe_root(route, historical=True)[1], "PENDING")
        runs = tx.get("control", _READS, {}).get(project, {})
        for prior_run, prior in runs.items():
            require(_receipt(tx, prior)["state"] in ("CLOSED", "NOT_STARTED"), "PENDING")
            require(prior_run == run or prior_run[:16] != run[:16], "CONFLICT")
        prior = runs.get(run)
        book, closed_pin = None, None
        if prior:
            last = _receipt(tx, prior)
            closed = _last_close(tx, last)
            book = last["book"]
            # A refused first read has no authenticated delivery to inherit.
            # Once any operation completed, account and authority stay bound.
            require((closed is None or last["accountScope"] == digest(owner["account"]))
                    and last["trial"] == entry.trial_session
                    and last["installed"] == entry.current["installed"]
                    and all(last["image"][k] == image[k] for k in ("control", "folder", "lock"))
                    and last["image"]["records"].items() <= image["records"].items(), "STALE")
            if closed:
                closed_pin = digest(closed)
                if reason is None:
                    require(closed["image"]["authority"] == image["authority"], "STALE")
        require((book is None and before is None) or
                (book and before and all(book[k] == v for k, v in before.items())), "UNKNOWN")
        row = dict(project=project, path=str(entry.root), run=run, accountScope=digest(owner["account"]),
                   installed=entry.current["installed"], current=digest(entry.current), image=image,
                   request=request, previous=prior, book=book, trial=entry.trial_session)
        if reason is None:
            row.update(state="OPEN")
        else:
            row.update(state="NOT_STARTED", reason=reason, lastClosed=closed_pin,
                       request=dict(record=request["record"], input=request["input"], digest=digest(request)))
        entry.recheck()
        return _read_commit(tx, row, prior)


def close_read(entry, pin, result, recheck):
    """An exception or uncertain observation retains OPEN for reconciliation."""
    routes = entry.routes()
    recheck()
    entry.recheck(full=True)
    with routes._tx() as tx:
        row = _receipt(tx, pin)
        require(row["state"] == "OPEN" and row["current"] == digest(entry.current)
                and row["image"] == _read_image(entry.folder, entry.ctl), "STALE")
        book = book_snapshot(entry.ctl, entry.project, entry.run)
        recheck()
        _read_commit(tx, dict(row, state="CLOSED", book=book, start=pin, result=digest(result)), pin)
