"""EW/A1 setup adapter. Only the signed-in App controller provisions the control root.

An external SHA256 receipt and an authenticated, private setup directory are
bootstrap inputs. Project content, workers and installer output cannot supply them.
The controller validates App events and the actual probe transcripts before import.
"""
import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import os
import re
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
from uuid import uuid4
import zipfile

BASE = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(BASE))

from adapters.isolation import _dir
from bridge import providers, core_registry, rootmap, supply
from bridge.grants import ActionGate, decideAction
from bridge.host import _time, probeHost
from bridge.office import commitTransition
from bridge.protocol import FLOORS, _fields, _hash, make_ref, verify_ref
from bridge.providers import release_lock, verify_artifact
from core.authority import Authority
from core.decode import canonical, strict_loads
from core.store import Store, Transaction, digest, ident, require
from core.tickets import TicketOffice
from desktop import bridge_entry, extensions, flow
from desktop.flow import _event
from distribution.build import (STEPS, INSTALL_SCOPES, LIVE_FIELDS, OWNER_FIELDS, core_payload,
                                generated, media, verified)
from distribution import bindings, manifest, materials, preview, transaction
from distribution.materials import INDEX
from extension_api.catalog import verify_proof
from distribution.transaction import (Registration, aliases, ensure, fragments, inventory, installed_index,
                                      local_policy, _present, _set)
from pack import restore
from pack.build import sha, trusted_lock
from pack.host_lock import directory, host_lock, plain_read

LOCK = release_lock()
PROBES = {c["id"]: c["probes"] for c in LOCK["components"]}
ID = {c["id"]: c for c in LOCK["components"]}
PINS = dict(action="4696259ea25256b54168ff8ad3faf0eac31cb2ad110dbca585507ffe52128b78",
            dispatch="74243c5268ca18961b978e773991f9c4c08a866d4da95c5d05d33da5ca0a8e23")


def load(path):
    return strict_loads(plain_read(path))


def _now():
    return datetime.now(timezone.utc)


def _tool(roots, name, leaf, components=ID):
    art = next(a for a in components[name]["artifacts"] if Path(a["path"]).name == leaf)
    path = roots[art["root"]] / art["path"]
    try:
        directory(path.parent)
        verify_artifact(path, art)
    except (OSError, ValueError) as exc:
        exc.components = {name: components[name]["recovery"]}
        raise
    return path, art["sha256"]


class Setup:
    """App receipt port and I03/I04 setup transaction. No business grant."""
    def __init__(self, ctl, home, action, expected):
        self.control = directory(ctl)
        self.home = directory(home)
        require(not ctl.is_relative_to(home / ".codex") and not home.is_relative_to(ctl)
                and not ctl.is_relative_to(home / "AppData/Local/EngineeringWorkflow/A1"), "SCOPE")
        self.authorization = None
        self.slot = self.plan = self.roots = None
        self.pins = {}
        self.operation = action
        self.action = "RESTORE" if action in ("rollback", "uninstall", "recover", "trial-cancel") else "INSTALL"
        if action in ("rollback-observe", "preflight"):
            self.action = "READ"
        self.artifact = expected
        self.inputs = directory(ctl / "d1")
        self.input_id = _dir(self.inputs)
        self.original = load(self.inputs / "owner.json")
        self.live = load(self.inputs / "live.json")
        self.identity = _dir(home)
        self.ctl_id = _dir(ctl)
        o = self.original
        _fields(o, OWNER_FIELDS + (["budgetControls"] if "budgetControls" in o else []))
        if "budgetControls" in o:
            _fields(o["budgetControls"], ["pending", "rule", "hardLimitReached"])
        _fields(self.live, LIVE_FIELDS)
        self.actor = ident(o["session"])
        self.account = ident(o["account"])
        self.run = uuid4().hex
        require(action in STEPS and o["source"] == "app.userMessage" and ident(o["turn"])
                and o["home"] == str(home) and o["artifactDigest"] == expected and o["approved"] is True
                and type(o["scope"]) is list and all(k in INSTALL_SCOPES for k in o["scope"])
                and self.action in o["scope"] and self.actor != self.account
                and all(x.casefold() != "unknown" for x in (self.account, self.actor, o["turn"])), "SCOPE")
        if action == "rollback-observe":
            require(set(o["scope"]) == {"READ", "QUERY"}, "SCOPE")
        elif action.startswith("trial-"):
            require("TRIAL" in o["scope"], "SCOPE")
        elif action in ("samples", "restage"):
            require(action.upper() in o["scope"], "SCOPE")
        self.guard()
        self.proof(o["review"])
        self.reg = Registration(home, self.guard)
        self.trial = preview.Trial(self)
        self.rows = {}
        self.approval = None
        self.opa = None

    def guard(self):
        ctl = self.control
        require(not _present(ctl / "STOP") and not _present(self.inputs / "STOP"), "STOPPED")
        require(_dir(self.inputs) == self.input_id, "IDENTITY")
        require(self.ctl_id == _dir(ctl) and self.identity == _dir(self.home), "STALE")
        # _dir already verified the parent immediately above. Re-open both
        # originals and verify handle identity for every guarded effect.
        from core.snapshot import _read
        o = strict_loads(_read(self.inputs / "owner.json", lambda _: True, metadata=True))
        l = strict_loads(_read(self.inputs / "live.json", lambda _: True, metadata=True))
        require(o == self.original and _time(o["expires"]) > _now() and l["authorized"] is True, "SCOPE")
        require(l["stopped"] is False, "STOPPED")
        require(l == self.live and l["source"] == "app.get_usage_limits" and l["session"] == self.actor
                and l["account"] == self.account and 0 <= (_now()-_time(l["observedAt"])).total_seconds() <= 600,
                "STALE")
        require(l["leases"] == [] and bridge_entry.limit(l, o.get("budgetControls")) == "CONTINUE", "CONFLICT")
        if self.plan is not None:
            require(_now() < _time(self.plan["expires"]) and
                    0 <= (_now() - _time(self.plan["host"]["observedAt"])).total_seconds() <= 600, "REVOKED")
            for path, identity in self.pins.items():
                require(_stamp(path) == identity, "REVOKED")
        if self.slot is not None:
            self.slot.recheck()
        if self.authorization is not None:
            require(self.authorization["account"] == self.account and self.authorization["action"] == self.operation
                    and self.authorization["artifactDigest"] == self.artifact, "REVOKED")

    def review(self):
        """仅由 Windows 用户域外置的可信 App 控制器导入，不能从候选旁的报告取权。"""
        self.guard()
        review = strict_loads(self.proof(self.original["review"]))
        _fields(review, ("scope action approval pin manifest artifactDigest home account turn session "
                         "active catalogue originMachine targetMachine evidence history samples events port supply").split()
                 + (["baseArchive"] if "baseArchive" in review else []))
        required = "HISTORY_READ" if self.operation == "rollback-observe" else "RELEASE_CANDIDATE"
        require(review["scope"] == required and review["action"] == self.operation
                and all(review[k] == self.original[k] for k in
                        ("artifactDigest", "home", "account", "turn", "session"))
                and review["active"] == digest(self.reg.state())
                and review["catalogue"] == digest(providers.recovery_catalogue()), "SCOPE")
        for key in ("manifest", "pin", "targetMachine", "originMachine", "evidence"):
            _hash(review[key])
        require(review["targetMachine"] == bridge_entry.device_id(), "SCOPE")
        require(type(review["port"]) is dict, "SCHEMA")
        raw = self.proof(review["evidence"])
        require(strict_loads(raw) == {k: v for k, v in review.items() if k not in ("approval", "evidence")},
                "EVIDENCE")
        require(type(review["history"]) is list, "SCHEMA")
        manifest.approved(review["approval"], review["pin"])
        plan = strict_loads(self.proof(review["supply"]))
        supplied = supply.read_id(BASE)
        require(plan["schema"] == "EW.Acquire/1" and plan["release"] == self.artifact
                and plan["device"] == review["targetMachine"] and plan["user"] == supply.user_sid()
                and all(plan[k] == review[k] for k in ("action", "home", "account", "session", "turn"))
                and all(plan[k] == supplied[k] for k in ("rid", "rights"))
                and _time(plan["expires"]) <= _time(self.original["expires"]), "SCOPE")
        for key in (self.original["review"], review["evidence"], review["supply"],
                    plan["license"], plan["host"]["evidence"]):
            _hash(key)
            path = self.control / "proofs" / key
            self.pins[path] = _stamp(path)
            self.proof(key)
        self.authorization = review
        self.approval = review["approval"]
        self.plan = plan
        self.guard()
        return review

    def authorize(self, query):
        self.guard()
        review = self.authorization
        require(review and strict_loads(self.proof(self.original["review"])) == review, "REVOKED")
        self.proof(review["evidence"])
        ref = dict(kind="Evidence", key=self.original["turn"], version="1.0.0", digest=review["evidence"])
        if "operation" in query:
            require(self.operation in ("activate", "rollback", "uninstall"), "SCOPE")
            return dict(query=query, evidence=ref)
        require(query["action"] in ("VERIFY", "STAGE", "OPA_HTTPS"), "SCOPE")
        if query["action"] != "VERIFY":
            path = Path(query["path"])
            require(self.operation == "stage" and query["provider"] == "opa" and (
                    path.is_relative_to(self.control / "cache") or
                    path.parents[3].parent == self.reg.root and path.parents[3].name.startswith("prepare-")
                    and path.parents[2].name == "kit" and path.parent.name == "opa"), "SCOPE")
            if query["action"] == "OPA_HTTPS":
                require("OPA_HTTPS" in self.original["scope"], "SCOPE")
        return dict(query=query, evidence=ref, originMachine=review["originMachine"],
                    targetMachine=review["targetMachine"])

    def supplies(self):
        """只消费同版 Node 已验的正式目录，不在 Python 侧从网络或旧工具补件。"""
        plan = self.plan
        self.slot = supply.open_slot(self.home, plan["rid"], rights=plan["rights"],
            device=bridge_entry.device_id(), user=supply.user_sid(), account=self.account)
        if self.operation == "preflight":
            # A read may originate outside the installed interpreter. It needs
            # only the verified inventory, never permission to execute a tool.
            self.guard()
            return
        self.roots = self.slot.roots()
        require(Path(sys.executable) == self.slot.file("python/python.exe") and
                sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "SCOPE")
        self.opa = self.slot.file(supply.OPA)
        self.opa_sources = {"installed": self.roots["tools"]}
        self.guard()

    def preserve(self, raw):
        self.guard()
        path = self.control / "proofs" / sha(raw)
        if not _present(path):
            _set(path, None, raw)
        require(plain_read(path) == raw, "STALE")
        return path.name

    def proof(self, key):
        _hash(key)
        value = plain_read(self.control / "proofs" / key)
        require(value.strip() and sha(value) == key, "STALE")
        return value

    def connections(self, stage, *, lock=None, fingerprint=None, path=None):
        data = load(path or self.inputs / "connections.json")
        components_by_id = {r["id"]: r for r in (lock or LOCK)["components"]}
        probes_by_id = {key: row["probes"] for key, row in components_by_id.items()}
        _hash(data["fingerprint"])
        require(data["fingerprint"] == (fingerprint or stage["checks"]["fingerprint"]), "STALE")
        _fields(data, "source stageDigest artifactDigest fingerprint session account turn status components".split())
        require(data["source"] == "app.read_thread" and data["status"] == "completed" and ident(data["turn"])
                and ident(data["session"]) != self.actor and data["account"] == self.account
                and data["session"].casefold() != "unknown" and data["stageDigest"] == digest(stage)
                and data["artifactDigest"] == stage["artifactDigest"], "STALE")
        components = data["components"]
        _fields(components, probes_by_id)
        origin = {k: data[k] for k in ("source", "session", "account", "turn", "stageDigest", "artifactDigest", "fingerprint")}
        receipts = set()
        seen = set()
        review = self.original["review"]
        for name, probes in probes_by_id.items():
            _fields(components[name], probes)
            for key in probes:
                pointer = components[name][key]
                _hash(pointer)
                require(pointer != review and pointer not in receipts, "CONFLICT")
                row = strict_loads(self.proof(pointer))
                expected = dict(origin, component=name, version=components_by_id[name]["version"], probe=key, result="PASS")
                _fields(row, expected.keys() | {"observed", "evidenceDigest"})
                require(all(row[k] == v for k, v in expected.items()), "STALE")
                raw, sample = row["evidenceDigest"], row["observed"]
                _hash(raw)
                require(raw != review and type(sample) is str and sample.strip()
                        and (raw, sample.strip()) not in seen and sample.encode() in self.proof(raw), "SCOPE")
                seen.add((raw, sample.strip()))
                receipts.add(pointer)
        require(receipts.isdisjoint(raw for raw, _ in seen), "CONFLICT")
        return data

    def emit(self, ref, body):
        require(digest(body) == ref["digest"], "STALE")
        self.rows[digest(ref)] = body
        file = self.control / "objects" / (digest(ref) + ".json")
        if _present(file):
            require(load(file) == body, "STALE")
        else:
            _set(file, None, canonical(body))

    def put(self, kind, key, body):
        ref = make_ref(kind, key, body)
        self.emit(ref, body)
        return ref

    def read(self, ref):
        return self.rows[digest(ref)]

    def owner_bytes(self, key):
        self.guard()
        require(key == self.run, "SCOPE")
        return canonical(dict(project=self.store.project, run=self.run, actor=self.actor, user=self.account,
            epoch=0, source="host-receipt", receiptId=self.run, phase="implement", scope=[a for a in self.original["scope"] if a in ("INSTALL", "RESTORE")] + ["READ"],
            baseline=self.baseline, roots=[str(self.sample), str(self.reg.root), str(self.reg.config)],
            expires=self.original["expires"], budget=dict(unit="setup", limit=1)))

    def current(self, tx, env):
        self.guard()
        return dict(self.context, request=digest(env))

    def _sample_root(self, operation):
        require(type(operation) is str and re.fullmatch("[a-f0-9]{32}", operation), "SCOPE")
        return self.inputs / ("s-" + self.artifact[:12] + "-" + operation[:12])

    def _repository(self, folder, name, *, create=False):
        git, _ = _tool(self.roots, "git", "git.exe")
        repo = folder / name
        def query(*args):
            self.guard()
            return subprocess.run([str(git), "--no-optional-locks", "--no-replace-objects", "--no-lazy-fetch",
                "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
                "-c", "user.name=EW", "-c", "user.email=setup@example.invalid", *args],
                check=True, capture_output=True, cwd=repo, timeout=20, env={
                "SystemRoot": os.environ["SystemRoot"], "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}).stdout
        if create:
            self.guard()
            repo.mkdir()
            query("init", "-q", "--template=")
            query("commit", "-qm", "Local setup probe", "--allow-empty")
        directory(repo)
        require({p.name for p in repo.iterdir()} == {".git"} and not any(_present(repo / ".git" / p)
                for p in ("commondir", "objects/info/alternates", "objects/info/http-alternates")), "CONFLICT")
        require(not query("remote") and not query("ls-tree", "-rz", "HEAD"), "CONFLICT")
        return dict(directory=_dir(repo), objects=_dir(repo / ".git/objects"),
                    commit=query("rev-parse", "HEAD").decode().strip(), files=digest(inventory(repo)))

    def _scope(self):
        return dict(artifact=self.artifact, account=digest(self.account), session=self.actor, home=self.identity,
                    device=bridge_entry.device_id(), control=self.ctl_id, inputs=self.input_id, supply=self.slot.binding)

    def _verify_sample(self, sample):
        self.guard()
        folder = self._sample_root(sample["operation"])
        require(sample["scope"] == self._scope() and sample["identity"] == _dir(folder)
                and sample["events"] == _dir(folder / "events") and
                sample["repositories"].keys() <= {"source", "probe"}, "STALE")
        for name, saved in sample["repositories"].items():
            require(saved == self._repository(folder, name), "STALE")
        if len(sample["repositories"]) == 2:
            a, b = (sample["repositories"][name] for name in ("source", "probe"))
            require(a["objects"] != b["objects"] and a["directory"] != b["directory"], "IDENTITY")
        return folder

    def _issued_sample(self):
        pointer = load(self.inputs / "samples.json")
        path = self._sample_root(pointer["operation"])
        receipt = load(path / "samples.json")
        require(pointer == dict(operation=receipt["operation"], samples=digest(receipt), request=receipt["request"])
                and set(receipt["repositories"]) == {"source", "probe"}
                and load(self.inputs / ("request-" + receipt["request"] + ".json")) == pointer, "STALE")
        folder = self._verify_sample(receipt)
        require({p.name for p in folder.iterdir()} == {"source", "probe", "events", "samples.json"}, "STALE")
        return dict(state="WAIT_EVENTS", receipt=receipt, events=str(folder / "events"),
                    samples=pointer["samples"], operation=pointer["operation"])

    def _finish_sample(self, pending):
        note = self.inputs / "samples-pending.json"
        pointer = self.inputs / "samples.json"
        require(plain_read(note) == canonical(pending) and pending["scope"] == self._scope()
                and pending["active"] == digest(self.reg.state()), "STALE")
        previous = transaction._decode(pending["before"])
        current = transaction._read_optional(pointer)
        folder = self._sample_root(pending["operation"])
        if pending["identity"] is None:
            require(not _present(folder), "UNKNOWN")
        else:
            self._verify_sample(pending)
            if "receipt" not in pending and "completed" in pending and _present(folder / "samples.json"):
                saved = canonical(pending)
                require(plain_read(folder / "samples.json") == saved, "STALE")
                pending = dict(pending, receipt=sha(saved))
                self.guard()
                _set(note, saved, canonical(pending))
            require(not any((folder / "events").iterdir()), "UNKNOWN")
            names = {"events", *pending["repositories"]}
            if "receipt" in pending:
                names.add("samples.json")
            require({p.name for p in folder.iterdir()} == names, "UNKNOWN")
        tracking = self.inputs / ("request-" + pending["request"] + ".json")
        if "receipt" not in pending:
            require(current == previous, "STALE")
            # 仅终结已证明未提交的一代。不碰残件，不在原目录重跑 Git。
            reply = dict(state="INCOMPLETE", operation=pending["operation"], intent=digest(pending))
            stored = canonical(reply)
        else:
            receipt = load(folder / "samples.json")
            require(digest(receipt) == pending["receipt"] and
                    receipt == {k: v for k, v in pending.items() if k != "receipt"}
                    and set(receipt["repositories"]) == {"source", "probe"}, "STALE")
            reply = dict(operation=receipt["operation"], samples=digest(receipt), request=receipt["request"])
            stored = canonical(reply)
            require(current in (previous, stored), "STALE")
        self.guard()
        if not _present(tracking):
            _set(tracking, None, stored)
        require(plain_read(tracking) == stored, "CONFLICT")
        if "receipt" in pending:
            self.guard()
            _set(pointer, current, stored)
        self.guard()
        _set(note, canonical(pending), None)
        return self._issued_sample() if "receipt" in pending else reply

    def recover_samples(self):
        """不依赖未生成的宿主事件。只核本次明确指定的原号和日志摘要。"""
        self.guard()
        port = self.authorization["port"]
        require(set(port) == {"sampleOperation", "pending"} and "SAMPLES" in self.original["scope"], "SCOPE")
        note = self.inputs / "samples-pending.json"
        if not _present(note):
            result = self._issued_sample()
            require(result["operation"] == port["sampleOperation"] and port["pending"] is None, "STALE")
            return result
        pending = load(note)
        require(digest(pending) == port["pending"] and pending["operation"] == port["sampleOperation"], "STALE")
        return self._finish_sample(pending)

    def samples(self):
        """先返回不含用户资料的独立 Git 样件。原 1.1 仓与事件均不进入本次命令。"""
        self.guard()
        note = self.inputs / "samples-pending.json"
        pointer = self.inputs / "samples.json"
        require(not _present(note), "UNKNOWN")
        request = digest([self._scope(), self.original["turn"], self.original["review"]])
        before = transaction._read_optional(pointer)
        if before and strict_loads(before)["request"] == request:
            return self._issued_sample()
        require(not _present(self.inputs / ("request-" + request + ".json")), "CONFLICT")
        folder = self._sample_root(self.run)
        require(not _present(folder), "CONFLICT")
        longest = folder / "source/.git/objects/00" / ("0" * 38)
        require(len(str(longest).encode("utf-16-le")) < 520, "PATH_LENGTH")
        pending = dict(operation=self.run, request=request, scope=self._scope(), active=digest(self.reg.state()),
                       before=transaction._encode(before), review=self.original["review"], identity=None,
                       events=None, repositories={}, created=_now().isoformat())

        def update(**values):
            self.guard()
            old = canonical(pending)
            pending.update(values)
            _set(note, old, canonical(pending))

        self.guard()
        _set(note, None, canonical(pending))
        self.guard()
        folder.mkdir()
        self.guard()
        (folder / "events").mkdir()
        update(identity=_dir(folder), events=_dir(folder / "events"))
        for name in ("source", "probe"):
            require(_dir(folder) == pending["identity"], "STALE")
            observed = self._repository(folder, name, create=True)
            update(repositories={**pending["repositories"], name: observed})
        self._verify_sample(pending)
        update(completed=_now().isoformat())
        receipt = canonical(pending)
        self.guard()
        _set(folder / "samples.json", None, receipt)
        update(receipt=sha(receipt))
        return self._finish_sample(pending)

    def prepare(self, image):
        self.guard()
        root = self.control
        require(not _present(self.inputs / "samples-pending.json"), "UNKNOWN")
        selection = self._issued_sample()
        sample = selection["receipt"]
        require(selection["samples"] == self.authorization["samples"], "STALE")
        folder = self._sample_root(selection["operation"])
        self.sample = directory(folder / "source")
        probe_copy = directory(folder / "probe")

        _tool(self.roots, "git", "git.exe")
        if self.opa is None:
            opa, opa_sha = _tool(self.roots, "opa", "opa.exe")
        else:
            opa = self.opa
            part, = ID["opa"]["artifacts"]
            verify_artifact(opa, part)
            opa_sha = part["sha256"]
        primary, peer, stop = [_event(folder, name, name, self.actor,
            status="interrupted" if name == "stop" else "completed") for name in ("probe", "peer", "stop")]
        require(len({v["thread"] for v in (primary, peer, stop)}) == 3 and primary["final"] and peer["final"]
                and _time(primary["completedAt"]) <= _time(peer["startedAt"]), "SCOPE")
        if self.authorization:
            require(self.authorization["events"] == digest([primary, peer, stop])
                    and all(_time(event["startedAt"]) >= _time(sample["completed"])
                            for event in (primary, peer, stop)), "EVIDENCE")
        facts = dict(account=self.live, quota=self.live, approval=self.original, launch=primary, final=primary,
                     proposal=primary, review=peer, reconcile=peer, stop=stop)
        probe = dict(schema="EW/A1", scope="setup", opId=self.run, actor=self.actor,
                     action="probeHost", epoch=0, expectedSeq=0, inputs=[])
        raw = dict(host="app", actor=self.actor, account=self.account, session=self.actor, route="NATIVE",
                   observedAt=self.live["observedAt"], validUntil=self.original["expires"],
                   quotaSource=self.live["source"], windows=self.live["windows"],
                   facts={k: ["PROVED", "app." + k, digest(v)] for k, v in facts.items()})
        ensure(root / "objects", self.guard)
        self.host = probeHost(probe, read=lambda: raw, root=self.sample, copy=probe_copy, emit=self.emit)
        require(self.read(self.host)["byLevel"]["L2"] == "PROVED", "NEED_CAPABILITY")
        self.pre = self.put("Preimage", self.run, image)
        self.lock = self.put("Lock", "release", LOCK)
        self.baseline = digest([self.original, self.pre, self.operation, self.lock, self.host])
        self.target = self.put("Resource", "home", dict(id=digest(["setup", self.identity])))
        self.guard()
        self.store = Store(root / "setup.db", digest(self.identity))
        self.store.verify()
        auth = Authority(self.store, self.owner_bytes)
        grant = auth.admit(self.run, self.store.seq())
        TicketOffice(self.store, None).open_pool(self.run, "setup", 1, 0, self.original["expires"])
        self.context = dict(projectRef=None, grant=grant, run=self.run, baseline=self.baseline, root=str(self.sample),
                probe=probe, hostRef=self.host, host="app", account=self.account, session=self.actor, route="NATIVE",
                target=self.target, effect="install", risks=["engineering"], floors=dict.fromkeys(FLOORS[1:], "L1"),
                stopped=False, pending=False, separate=False, lock=digest(LOCK), plan=None,
                policy=dict(review="PASS", isolated=True, budget=True, resourcesFree=True, inputVerified=True,
                            held=False, disputes=[], missing=[], required=[], proofs={}))
        self.gate = ActionGate(auth, current=self.current, read=self.read, emit=self.emit, opa=opa, opa_digest=opa_sha,
            profile={k: dict(path="policy/" + k + ".rego", digest=v) for k, v in PINS.items()})

    def pair(self, request, op, receipt=None):
        refs = [self.target, self.lock, self.pre, self.host, self.put("Request", op, request)]
        if receipt:
            self.context["receipt"] = receipt
            refs.append(receipt)
        env = dict(schema="EW/A1", scope="setup", actor=self.actor, opId=op, action=self.action,
                   epoch=0, expectedSeq=self.store.seq(), inputs=refs)
        decision = decideAction(env, gate=self.gate)
        require(self.read(decision)["result"] == "ALLOW", "SCOPE")
        return env, decision


    def _track(self, phase, binding, receipt=None):
        def update(tx, ref):
            pending = tx.get("control", "installing")
            if phase == "RESERVED":
                require(not pending, "UNKNOWN")
                pending = dict(action=self.action, mode=self.operation, artifact=self.artifact, actor=self.actor,
                               account=self.account, binding=binding, before=self.reg.surface())
            require(pending["binding"] == binding, "STALE")
            if phase == "CONFIRMED":
                pending["physicalDigest"] = digest(self._physical(pending))
            if phase == "SETTLED":
                if pending["state"] == "CONFIRMED":
                    require(pending["physicalDigest"] == digest(self._physical(pending)), "STALE")
                tx.once("evidence", ["setup.complete", binding["targetOpId"]], dict(pending, settled=ref))
                tx.put("control", "installing", None)
            else:
                tx.put("control", "installing", dict(pending, state=phase, receipt=receipt, operation=ref))
        return update

    def _path(self, pending):
        return self.control / ("physical-" + ident(pending["binding"]["targetOpId"]) + ".json")

    @staticmethod
    def _intent(pending):
        return {k: pending[k] for k in ("binding", "before", "action", "mode", "artifact", "actor", "account")}

    def _record(self, pending, outcome, journal=None):
        # The before image is anchored by RESERVED in I03. This durable, one-shot
        # result precedes deletion of the physical journal and survives SETTLED.
        self.guard()
        note = dict(intent=self._intent(pending), after=self.reg.surface(), outcome=outcome,
                    journal=None if journal is None else sha(journal))
        _set(self._path(pending), None, canonical(note))

    def _staged_result(self, pending):
        """切换目录完成、登记写入中断时，只补原号的同一已核槽。"""
        op = ident(pending["binding"]["targetOpId"])
        path = self.control / ("ready-" + op + ".json")
        if not _present(path):
            return False
        ready = load(path)
        item = ready["item"]
        require(ready["operation"] == op and item["artifactDigest"] == self.artifact
                and item["manifest"] == self.authorization["manifest"] and
                item["productPin"] == self.approval["productPin"], "STALE")
        slot = self.reg.version(item)
        if not _present(slot):
            return False
        if self.slot is not None:
            _check_deployments(self.slot, item)
        self.reg.inspect(item)
        target = self.control / ("stage-" + self.artifact + ".json")
        before = transaction._read_optional(target)
        if before != canonical(item):
            require((sha(before) if before is not None else None) == ready["previous"], "STALE")
            self.guard()
            _set(target, before, canonical(item))
        return True

    def _physical(self, pending, *, recovering=False):
        path = self._path(pending)
        if recovering and not _present(path):
            # No committed result. A switch still in progress is reversible.
            # Retirement, in contrast, must finish its exact remaining inventory.
            self.reg.operation = pending["binding"]["targetOpId"]
            self.reg.committed = lambda raw: self._record(pending, "APPLIED", raw)
            try:
                self.reg.recover()
            finally:
                self.reg.operation = self.reg.committed = None
            if not _present(path):
                require(self.reg.surface() == pending["before"], "CONFLICT")
                applied = (pending["mode"] in ("stage", "restage") and self._staged_result(pending))
                if pending["mode"].startswith("trial-"):
                    applied = self.trial.reconcile(pending["binding"]["targetOpId"])
                self._record(pending, "APPLIED" if applied else "REVERTED")
        note = load(path)
        _fields(note, ("intent", "after", "outcome", "journal"))
        require(note["intent"] == self._intent(pending) and note["after"] == self.reg.surface()
                and note["outcome"] in ("APPLIED", "REVERTED"), "STALE")
        if note["outcome"] == "REVERTED":
            require(note["after"] == pending["before"], "CONFLICT")
        if recovering:
            self.reg.before()  # Revalidate the entire active version and its live entry bindings.
            if _present(self.reg.log):
                raw = plain_read(self.reg.log)
                require(note["journal"] == sha(raw) and note["outcome"] == "APPLIED"
                        and strict_loads(raw)["opId"] == pending["binding"]["targetOpId"], "CONFLICT")
                self.guard()
                _set(self.reg.log, raw, None)
        return note

    def reconcile(self, pending):
        """Reconcile a previous physical switch without sending its intent a second time."""
        require(self.operation == "recover" and pending["artifact"] == self.artifact
                and pending["account"] == self.account and pending["actor"] == self.actor
                and pending["action"] in self.original["scope"], "UNKNOWN")
        binding = pending["binding"]
        phase = pending["state"]
        require(phase in ("RESERVED", "SENT", "CONFIRMED"), "UNKNOWN")
        env, decision = self.pair(dict(state="reconcile", **binding), uuid4().hex)
        with self.store._tx() as tx:
            self.gate.check(tx, env, decision)
            latest = tx.get("dispatch", ["EW11", binding["targetOpId"]])
            require(latest == pending["operation"] and latest == tx.get("control", "installing")["operation"],
                    "UNKNOWN")
            evidence = tx.get("evidence", latest)
            require(evidence["state"] == phase and evidence["outboxRef"]["digest"] ==
                    digest(tx.get("outbox", evidence["outboxRef"])), "STALE")
            physical = None if phase == "RESERVED" else self._physical(pending, recovering=True)
        evidence = dict(reconciled=pending, physical=physical, state=digest(self.reg.state()))
        cost = int(phase != "RESERVED")
        disposition = "confirmed" if cost else "not-sent"
        if phase == "CONFIRMED":
            receipt = pending["receipt"]
            self.emit(receipt, load(self.control / "objects" / (digest(receipt) + ".json")))
        else:
            self.put("Observation", self.run, evidence)
            receipt = self.put("Receipt", self.run, dict(host="app", account=self.account, route="NATIVE",
                       session=self.actor, actual=cost, disposition=disposition, evidence=digest(evidence), **binding))
        saved = self.action
        self.action = pending["action"]
        try:
            for step in (["CONFIRMED", "SETTLED"] if phase == "SENT" else ["SETTLED"]):
                req = dict(state=step, **binding)
                if step == "SETTLED":
                    req.update(actual=cost, disposition=disposition)
                commitTransition(*self.pair(req, uuid4().hex, receipt), gate=self.gate,
                                 apply=self._track(step, binding, receipt))
        finally:
            self.action = saved

    def perform(self, effect):
        """Reserve, consume once, then record the actual outcome, even for a rejected switch."""
        pending = self.store.get("control", "installing")
        if pending:
            self.reconcile(pending)
        env, decision = self.pair(dict(state="RESERVED", card="install", attempt=0, author=self.actor,
                                       pool=self.run, cost=1), self.run)
        binding = dict(targetOpId=self.run, requestHash=digest(env))
        op = commitTransition(env, decision, gate=self.gate, apply=self._track("RESERVED", binding))
        reserved = self.store.get("control", "installing")
        sent = self.pair(dict(state="SENT", **binding), uuid4().hex)
        result, error = [], []
        def send(tx, ref):
            self.guard()
            require(self.reg.surface() == reserved["before"], "STALE")
            self.effect_tx = tx
            self.reg.operation = self.run
            self.reg.committed = lambda raw: self._record(reserved, "APPLIED", raw)
            try:
                result.append(effect())
            except Exception as exc:
                error.append(exc)
            finally:
                self.reg.operation = self.reg.committed = None
                self.effect_tx = None
            if not _present(self._path(reserved)):
                require(not _present(self.reg.log) and not _present(self.reg.root / "checking.json") and not _present(self.trial.log), "UNKNOWN")
                if error and self.operation == "stage" and _present(self.control / ("ready-" + self.run + ".json")):
                    require(not _present(self.reg.version(dict(artifactDigest=self.artifact))), "UNKNOWN")
                self._record(reserved, "REVERTED" if error else "APPLIED")
        commitTransition(*sent, gate=self.gate, send=send, apply=self._track("SENT", binding))
        evidence = dict(artifact=self.artifact, operation=self.operation, reservation=op,
                        physical=self._physical(reserved), outcome="REJECTED" if error else "APPLIED", result=result)
        receipt = self.put("Receipt", self.run, dict(host="app", account=self.account, route="NATIVE",
                          session=self.actor, actual=1, disposition="confirmed", evidence=digest(evidence), **binding))
        self.put("Observation", self.run, evidence)
        for state in ("CONFIRMED", "SETTLED"):
            request = dict(state=state, **binding)
            if state == "SETTLED":
                request.update(actual=1, disposition="confirmed")
            commitTransition(*self.pair(request, uuid4().hex, receipt), gate=self.gate,
                             apply=self._track(state, binding, receipt))
        if error:
            raise error[0]
        return result[0]


def _invoke(args, cwd, env, *, expected=0, stdin=b"", timeout=25):
    result = subprocess.run(list(map(str, args)), input=stdin, capture_output=True, cwd=cwd, env=env,
                            timeout=timeout, check=False)
    require(result.returncode == expected and result.stdout and not result.stderr, "INCOMPATIBLE")
    return result.stdout


def _clean():
    return {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA",
                                        "USERPROFILE", "Path", "COMSPEC") if k in os.environ}


def _core(directory_, node, archive, setup):
    """Recover the original C with its own I26 installer before adding any A1 code."""
    data, candidate = core_payload(archive)
    require(setup.product["core"] == core_registry.selectedCore(), "STALE")
    opa = setup.opa
    verify_artifact(opa, ID["opa"]["artifacts"][0])
    git, _ = _tool(setup.roots, "git", "git.exe")
    setup.guard()
    with tempfile.TemporaryDirectory(dir=directory_, prefix="internal-") as work:
        tmp = Path(work)
        root, skills = tmp / "C", tmp / "skills"
        root.mkdir()
        skills.mkdir()
        def authorize(action, manifest):
            setup.guard()
            return manifest == candidate["manifest"]
        profile = restore.Profile(root, skills, opa, node, git, authorize)
        original = restore.install(archive, digest=ID["engineering-workflow"]["artifacts"][0]["sha256"],
                                   candidate=candidate, profile=profile)
        require(restore.recover(profile) == original and not (original / "bridge").exists(), "STALE")
        env = dict(_clean(), EW_NODE=str(node), EW_DEPS=str(original / "deps"), LOCALAPPDATA=work)
        reply = strict_loads(_invoke([sys.executable, "-I", "-B", "-S", original / "cli/main.py",
            "--goal", "Inspect locally", "--offline"], original, env, expected=3))
        require(reply["status"] == "BLOCKED" and reply["reasons"] == ["NO_PROJECT_ACCESS"], "SCOPE")
        results = []
        for stop in (False, True):
            facts = dict(required=[], proofs={}, action="INSTALL", scope=["INSTALL"], phase="implement",
                         review="PASS", isolated=True, live=True, current=True, budget=True, resourcesFree=True,
                         inputVerified=True, hostVerified=True, stopped=stop, held=False, disputes=[], missing=[])
            answer = _invoke([opa, "eval", "--format=raw", "--stdin-input", "--data",
                              original / "policy/dispatch.rego", "data.ew.approved"], original, env,
                              stdin=canonical(facts)).strip()
            require(answer == (b"false" if stop else b"true"), "SCOPE")
            results.append(answer.decode())
        # OPA is external-only. Never carry its temporary I26 validation copy into A1.
        expanded = restore._expanded(data, trusted_lock(data), b"")
        for name, value in expanded.items():
            if name.startswith("deps/") and not name.startswith("deps/opa/"):
                require(plain_read(original / name, 12 << 20) == value, "STALE")
        setup.guard()
        restore.uninstall(profile)
        require(restore.recover(profile) is None, "STALE")
    return ({k: v for k, v in expanded.items() if k.startswith("deps/") and not k.startswith("deps/opa/")},
            dict(candidate=candidate, gate=results, entry=digest(reply), restored=True, retired=True))


def _check_deployments(slot, stage, *, mismatch="STALE"):
    """The logical lock alone cannot identify an installed generation."""
    checks = stage.get("checks")
    require(stage.get("supply") == slot.binding and type(checks) is dict and
            checks.get("deployments") == {name: slot.deployment(name) for name in ID}, mismatch)


def _route_deployment(base, slot, deployments, selected, row):
    measured = row.get("deployment")
    require(measured == deployments[selected] == slot.deployment(selected), "STALE")
    if selected in ("bmad", "spec-kit", "oh-my-codex", "gstack-full"):
        expected = dict(argv=slot.command(base, selected), supply=digest(slot.binding))
        if selected == "gstack-full":
            expected.update(browse=slot.command(base, "browse"), server=slot.command(base, "browse-server"))
        require(row.get("tool") == expected, "STALE")
    else:
        require("tool" not in row, "SCOPE")
    return measured


def _routes(base, lock, *, roots, candidate=False, deployments=None):
    """A13 verifies every actual artifact, external or bundled, in the installed process."""
    managed = tomllib.loads(plain_read(base / "distribution/defaults.toml").decode())["aliases"]
    by_id = {row["id"]: row for row in lock["components"]}
    require(by_id.keys() == ID.keys(), "INCOMPATIBLE")
    names = ["auto", "$tdd", "$superpowers:test-driven-development", "$test-audit", "$team",
             "$windows-omx-team", *["$" + alias for alias in managed]]
    slot = getattr(roots, "slot", None)
    if slot is not None:
        require(type(deployments) is dict and deployments.keys() == by_id.keys(), "STALE")
        # P1 enters through observe_host() with the complete Superpowers inventory.
        names.extend(name for name, item in lock["routes"].items()
                     if item["selected"] == "superpowers" and name not in names)
    require(all(name in lock["routes"] for name in names), "MISSING")
    cmd = [str(base / "flow.cmd"), "route"]
    for name in names:
        cmd.extend(["--method", name])
    try:
        if candidate:
            # The real desktop intentionally refuses a staged or switching slot.
            # Reuse its read-only resolver with these exact verified roots.
            result = extensions.routes(base, True, names, roots,
                {k: base / "media" / k for k in roots}, flow._route)
        else:
            result = strict_loads(_invoke(cmd, base, _clean(), timeout=135))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        issues = {}
        bundle = {k: base / "media" / k for k in roots}
        for name, component in by_id.items():
            try:
                if slot is not None:
                    measured = providers.verifyMaterial(component, roots, bundle_roots=bundle,
                                                        deps=base.parent / "deps")
                    require(measured == deployments[name], "STALE")
                else:
                    for art in component["artifacts"]:
                        root = (bundle if art["mode"] == "bundle" else roots)[art["root"]]
                        verify_artifact(root / art["path"], art)
            except (OSError, ValueError):
                issues[name] = component["recovery"]
        if not issues:
            issues = {k: by_id[k]["recovery"] for k in ("codex", "superpowers")}
        exc.components = issues
        raise
    rows = result["methods"]
    require(len(rows) == len(names), "MISSING")
    checks = {}
    observation = rows[0]["observation"]
    require(observation["components"].keys() == {"codex", "superpowers"}
            and observation["fingerprint"] == digest(observation["components"]), "STALE")
    for name, row in zip(names, rows, strict=True):
        plan = row["provider"]
        route = lock["routes"][name]
        component = by_id[route["selected"]]
        require(row["observation"] == observation and plan["lockRef"]["digest"] == digest(lock), "STALE")
        require(row["route"] == route and plan["requested"] == name and plan["selected"] == component["id"]
                and plan["version"] == component["version"] and plan["artifactHash"] == component["artifactHash"]
                and plan["capability"]["digest"] == digest(dict(**route, requested=name, state="PROVED",
                    conflict=False, artifacts={k: v["artifactHash"] for k, v in by_id.items()}))
                and row["providerRef"]["digest"] == digest(plan)
                and row["sha256"] == sha(plain_read(Path(row["skill"]))), "STALE")
        checks[name] = dict(route=route, skill=row["sha256"], provider=row["providerRef"])
        if slot is not None:
            checks[name]["deployment"] = _route_deployment(base, slot, deployments, component["id"], row)
    return checks, observation


def _probes(base, *, expected=None, roots=None):
    lock = load(base / "distribution/release.lock.json")
    components = {c["id"]: c for c in lock["components"]}
    env = _clean()
    candidate = expected is not None
    deployments = None
    if candidate:
        require(getattr(roots, "slot", None) is not None, "SCOPE")
        slot = roots.slot.for_base(base)
        roots = slot.roots()
        require(roots.slot is slot and components.keys() == ID.keys(), "STALE")
    else:
        # 1.1 的回退校验必须复用它自己的原工具与连接凭据。
        roots = providers.source_roots()
        env["PATH"] = os.pathsep.join((str(roots["git"] / "cmd"), str(Path(os.environ["SystemRoot"]) / "System32")))
    require(roots is not None, "MISSING")
    opa = base.parent / "deps/opa/opa.exe" if candidate else _tool(roots, "opa", "opa.exe", components)[0]
    verify_artifact(opa, components["opa"]["artifacts"][0])
    if candidate:
        materials_root = {k: base / "media" / k for k in roots}
        deployments = {}
        for name, row in components.items():
            measured = providers.verifyMaterial(row, roots, deps=base.parent / "deps", bundle_roots=materials_root)
            require(measured == slot.deployment(name), "STALE")
            deployments[name] = measured
        spec = providers.recovery_catalogue()["modules"]["local.bro"]["external"]
        extensions.External(slot)(**spec)
    results = {}
    for key, exe, arg in (
            ("node", base / "media/tools/bin/node.exe", "--version"),
            ("python", _tool(roots, "python", "python.exe", components)[0], "--version"),
            ("git", roots["git"] / "cmd/git.exe", "--version"),
            ("opa", opa, "version"),
            ("psmux", base / "media/psmux/psmux.exe", "--version")):
        version = components[key]["version"]
        raw = _invoke([exe, *(("-I", "-B", "-S") if key == "python" else ()), arg], base, env)
        tool_version = version.rsplit(".", 1)[0] if key == "git" else version
        require(tool_version.encode() in raw, "INCOMPATIBLE")
        results[key] = sha(raw)
    index = installed_index(base, expected=expected)
    active = (not _present(base.parent.parent / "transaction.json") and
              _present(base.parent.parent / "active.json") and
              load(base.parent.parent / "active.json")["versions"][-1]["artifactDigest"][:24] == base.parent.name[2:])
    if not candidate or active:
        require(_invoke([base / "flow.cmd", "modules"], base, env) == canonical(index), "STALE")
    routes, observed = _routes(base, lock, roots=roots, candidate=candidate and not active,
                               deployments=deployments)
    checks = dict(tools=results, routes=routes, lock=digest(lock), index=digest(index), **observed)
    if candidate:
        checks["deployments"] = deployments
    return checks


def _previous(setup, state):
    """旧槽按它自己的安装登记、双锁、原始制品清单和连接回执核验。"""
    if not state:
        return None
    reg = setup.reg
    previous = state["versions"][-1]
    require(previous["artifactDigest"] == providers.BASE_ARCHIVE and "product" not in previous
            and previous["manifest"] == "5fb7852a68958e06cc022289e64a0bced13e37e2f27edfcbae4b645a59cb10fb"
            and previous["index"] == setup.approval["development"]
            and previous["lock"] == digest(LOCK), "INCOMPATIBLE")
    receipt = setup.control / ("stage-" + providers.BASE_ARCHIVE + ".json")
    require(load(receipt) == previous, "STALE")
    base = reg.inspect(previous)
    location = setup.authorization.get("baseArchive")
    if location is not None:
        require(setup.action == "INSTALL" and type(location) is str and Path(location).is_absolute()
                and not Path(location).is_relative_to(reg.root), "SCOPE")
        setup.guard()
        baseline, _ = verified(Path(location), providers.BASE_ARCHIVE)
        require(digest(baseline) == previous["manifest"], "STALE")
        setup.preserve(canonical(baseline))
    old = strict_loads(setup.proof(previous["manifest"]))
    require(old["schema"] == "EW/A1" and old["lock"] == previous["lock"], "STALE")
    for name, (size, checksum) in old["entries"].items():
        if name not in generated():
            require(sha(plain_read(base / name, size)) == checksum, "STALE")
    fingerprint = _probes(base)["fingerprint"]
    setup.connections(previous, lock=LOCK, fingerprint=fingerprint,
                      path=setup.control / ("connections-" + providers.BASE_ARCHIVE + ".json"))
    return previous


def _policy(setup, prior, image):
    if not prior:
        return local_policy(setup.home, image["migrated"])
    value = load(setup.reg.version(prior) / "policy.json")
    _fields(value, "schema excludedNames excludedRoots requiredApproval minimumLevel".split())
    require(value["schema"] == "EW/A1-policy" and type(value["requiredApproval"]) is bool
            and value["minimumLevel"] in ("L1", "L2") and type(value["excludedRoots"]) is list
            and type(value["excludedNames"]) is list
            and all(type(n) is str and n and Path(n).name == n for n in value["excludedNames"])
            and all(Path(n).is_absolute() and ".." not in Path(n).parts for n in value["excludedRoots"]), "SCOPE")
    return value


def _check_paths(setup, payload):
    """核内层归档和最长依赖路径。不要通过切换全局 Windows 策略来安装。"""
    part, = ID["engineering-workflow"]["artifacts"]
    archive = setup.kit / "media" / part["root"] / part["path"]
    data, _ = core_payload(archive)
    expanded = restore._expanded(data, trusted_lock(data), b"")
    version = setup.reg.version(dict(artifactDigest=setup.artifact))
    candidates = [version / "base" / k for k in payload]
    candidates.extend(version / name for name in expanded if name.startswith("deps/"))
    scratch = setup.control / "internal-00000000/C" / ("v-" + "0" * 20)
    candidates.extend(scratch / name for name in expanded)
    require(all(len(str(path).encode("utf-16-le")) < 520 for path in candidates), "PATH_LENGTH")


def _projection(setup, release, payload, deps, policy):
    approval = setup.approval
    index = strict_loads(payload[INDEX])
    verify_proof(index, approval["proof"], expected=approval["runtime"])
    names = aliases(setup.kit, index)
    files = {"base/" + k: v for k, v in payload.items() if k not in generated()}
    files.update(deps)
    files.update({"base/flow.cmd": preview.FLOW, "policy.json": canonical(policy)})
    files.update({"preview/" + k: v for k, v in fragments(release / "base", names).items()})
    return names, files


def _check_projection(setup, stage, doc, payload):
    """用外部批准及同版原件重算整个拟执行槽，不信任相邻的 stage 文件自报内容。"""
    _check_deployments(setup.slot, stage)
    require(stage["manifest"] == digest(doc) and stage["product"] == setup.product
            and stage["index"] == doc["index"] and stage["productPin"] == setup.approval["productPin"], "STALE")
    slot = setup.reg.version(stage)
    part, = ID["engineering-workflow"]["artifacts"]
    data, _ = core_payload(setup.kit / "media" / part["root"] / part["path"])
    expanded = restore._expanded(data, trusted_lock(data), b"")
    deps = {k: v for k, v in expanded.items() if k.startswith("deps/") and not k.startswith("deps/opa/")}
    policy = load(slot / "policy.json")
    names, files = _projection(setup, slot, payload, deps, policy)
    rows = inventory(slot)
    require(digest(rows) == stage["tree"] and stage["aliases"] == names and digest(policy) == stage["policy"],
            "STALE")
    checksums = {k: sha(v) for k, v in files.items()}
    checksums["deps/opa/opa.exe"] = ID["opa"]["artifacts"][0]["sha256"]
    require({k: v[-1] for k, v in rows.items() if not k.endswith("/")} == checksums, "STALE")
    require(stage["checks"]["image"]["image"]["before"]["digest"] == digest(stage["preimage"])
            and stage["checks"]["image"] == preview.image(doc, stage["checks"]["image"]["image"]["before"], slot),
            "STALE")


def _write_projection(setup, kit, release, doc, payload, deps, prior, policy):
    names, files = _projection(setup, release, payload, deps, policy)
    approval = setup.approval
    index = strict_loads(payload[INDEX])
    before = setup.reg.version(prior) if prior else None
    report = preview.project(kit, files, setup.guard, previous=before, expected=prior["tree"] if prior else None)
    part, = ID["opa"]["artifacts"]
    supply = materials.recover_material("opa", part["root"], part["path"], sources=setup.opa_sources,
                                        destination=kit / "deps", authorize=setup.authorize)
    report["opa"] = supply
    report["written"] += supply["written"]
    report["copied"] += supply["written"]
    require(supply["sha256"] == part["sha256"], "STALE")
    base = kit / "base"
    require(installed_index(base, expected=approval["runtime"]) == index and
            aliases(base, index) == names, "STALE")
    setup.reg.compatible(base, setup.reg.state(), expected=approval["runtime"])
    return names, report


def stagePreview(setup, doc, payload, image):
    """在已核 A06 派发内，以本次批准的用户前像和完整投影建立独立试用槽。"""
    reg = setup.reg
    setup.guard()
    require(setup.authorization and setup.authorization["manifest"] == digest(doc)
            and setup.product == doc["product"] and image == reg.preimage()
            and setup.pre["digest"] == digest(image), "STALE")
    prior = _previous(setup, reg.state())
    policy = _policy(setup, prior, image)
    ensure(reg.root, setup.guard)
    # 按实际载荷预留一份新投影、C 的独立复原工作区、外置 OPA 和空间余量。
    required = sum(len(v) for v in payload.values()) + ID["opa"]["artifacts"][0]["size"] + (320 << 20)
    require(shutil.disk_usage(reg.root).free > required, "CAPACITY")
    release = reg.version(dict(artifactDigest=setup.artifact))
    require(not _present(release), "CONFLICT")
    part, = ID["engineering-workflow"]["artifacts"]
    archive = setup.kit / "media" / part["root"] / part["path"]
    node = setup.kit / "media/tools/bin/node.exe"
    verify_artifact(node, next(a for a in ID["node"]["artifacts"] if a["path"] == "bin/node.exe"))
    deps, core = _core(setup.control, node, archive, setup)
    with tempfile.TemporaryDirectory(prefix="prepare-", dir=reg.root) as work:
        kit = Path(work) / "kit"
        kit.mkdir()
        names, writes = _write_projection(setup, kit, release, doc, payload, deps, prior, policy)
        checks = _probes(kit / "base", expected=doc["index"], roots=setup.roots)
        checks["image"] = preview.image(doc, setup.pre, kit)
        checks["writes"] = setup.put("Observation", setup.run + ".writes", writes)
        fingerprint = digest(inventory(kit))
        item = dict(artifactDigest=setup.artifact, manifest=digest(doc), tree=fingerprint, preimage=image,
                    host=setup.host, core=core, checks=checks, aliases=names, index=doc["index"], lock=digest(LOCK),
                    policy=digest(policy), product=doc["product"], productPin=setup.approval["productPin"],
                    supply=setup.slot.binding)
        old = transaction._read_optional(setup.control / ("stage-" + setup.artifact + ".json"))
        ready = dict(operation=setup.run, previous=sha(old) if old is not None else None, item=item)
        setup.guard()
        _set(setup.control / ("ready-" + setup.run + ".json"), None, canonical(ready))
        require(reg.preimage() == image and not _present(release), "STALE")
        setup.guard()
        kit.rename(release)
    reg.inspect(item)
    return item


def _stage(setup, doc, payload, image):
    return stagePreview(setup, doc, payload, image)


def _history(setup, current, stage):
    """回退从已提交的移交代及全部真实运行清点取得来源。只在独立副本转换。"""
    reverse = setup.operation in ("rollback", "uninstall")
    active = current["versions"][-1] if current else None
    if not reverse and active == stage:
        return None
    item = active if reverse else stage
    require(item and "product" in item, "STALE")
    base = setup.reg.inspect(item)
    index = installed_index(base, expected=item["index"])
    approval = setup.approval
    require(item["index"] == approval["runtime"] and item["productPin"] == approval["productPin"], "STALE")
    config_path = setup.reg.root / "extensions.json"
    config = load(config_path) if _present(config_path) else {}
    prior = None
    entries, lineage = {}, set()
    r = setup.reg.root
    if _present(r / "routes.db"):
        rid = transaction.registry_id(r / "routes.db")
        require(not current or current.get("registryId", rid) == rid, "IDENTITY")
        with bridge_entry.route_view(r, rid) as tx:
            bridge_entry.verify_projections(tx)
            head = tx.get("control", transaction.HEAD)
            tail = tx.get("control", transaction.TAIL)
            if current is None:
                require(not reverse and not setup.authorization["history"], "SCOPE")
                prior = extensions.retained_generation(tx, registry_id=rid,
                    account_scope=digest(setup.account), target=stage)
            elif head is not None:
                require(head == dict(active=digest(current), registryId=rid, generation=tail), "STALE")
                prior = extensions._committed_generation(tx, head, tx.get("control", transaction.ANCHOR))
                require(prior["target"] == active["artifactDigest"] and
                        prior["targetIndex"] == active["index"] and prior["reverse"] != reverse, "STALE")
            else:
                require(tail is None and active["artifactDigest"] == providers.BASE_ARCHIVE and
                        tx.get("control", transaction.ANCHOR) is None, "MISSING")
            require(tail == (digest(prior) if prior is not None else None), "STALE")
            seen = set()
            while tail:
                require(tail not in seen, "CONFLICT")
                seen.add(tail)
                generation = tx.get("evidence", [*transaction.GENERATION, tail])
                require(generation and digest(generation) == tail, "STALE")
                for c in generation["copies"]:
                    lineage.add((c["project"], c["run"], c["source"], c["before"]["db"]["sha256"],
                                 c["before"]["db"]["file"]))
                tail = generation["previous"]
    else:
        require(not reverse and (not active or active["artifactDigest"] == providers.BASE_ARCHIVE)
                and not _present(r / "controls") and not _present(setup.control / "history"), "MISSING")
    require(not reverse or prior, "MISSING")
    if prior:
        for row in prior["copies"]:
            original = bridge_entry.book_snapshot(Path(row["source"]), row["project"], row["run"])
            now = bridge_entry.book_snapshot(Path(row["path"]), row["project"], row["run"])
            require(original == row["before"] and now == row["after"]
                    and row["accountScope"] == digest(setup.account), "STALE")
            entries[row["project"], row["run"]] = dict(path=row["path"], project=row["project"],
                root=row["root"], run=row["run"], accountScope=row["accountScope"], sha256=now["db"]["sha256"])
    if reverse:
        require(not setup.authorization["history"], "SCOPE")
        for project, data in transaction.paused(r).items():
            for run, entry in data["observations"].items():
                if (project, run) in entries:
                    require((project, run, entry["path"], entry["sha256"],
                             rootmap._file(Path(entry["path"]) / "observations.sqlite3")) in lineage, "CONFLICT")
                    continue
                entries[project, run] = entry
    else:
        rows = setup.authorization["history"]
        require(not rows or active and active["artifactDigest"] == providers.BASE_ARCHIVE, "SCOPE")
        for entry in rows:
            _fields(entry, ["path", "project", "run", "sha256", "root", "accountScope"])
            key = (entry["project"], entry["run"])
            if key in entries:
                require(entry["accountScope"] == entries[key]["accountScope"] and
                        entry["root"] == entries[key]["root"] and (*key, entry["path"], entry["sha256"],
                        rootmap._file(Path(entry["path"]) / "observations.sqlite3")) in lineage, "CONFLICT")
            else:
                entries[key] = entry
    copies = []
    if entries:
        folder = ensure(setup.control / "history" / setup.run, setup.guard)
        require(not any(folder.iterdir()), "CONFLICT")
    used = set()
    for key, entry in sorted(entries.items()):
        require(entry["accountScope"] == digest(setup.account) and
                digest(_dir(Path(entry["root"]))) == entry["project"], "SCOPE")
        source = directory(Path(entry["path"]))
        require(not source.is_relative_to(setup.reg.config) and not source.is_relative_to(setup.kit)
                and not source.is_relative_to(base.parent) and not source.is_relative_to(setup.trial.root)
                and not source.is_relative_to(Path(entry["root"])), "SCOPE")
        actual = bridge_entry.book_snapshot(source, entry["project"], entry["run"])
        require(actual and actual["db"]["sha256"] == entry["sha256"] and
                actual["db"]["file"] not in used, "STALE")
        used.add(actual["db"]["file"])
        if not reverse and not prior and not (source / "access.json").exists() and not (source / "owner.json").exists():
            # 旧 1.1 的裸观察目录没有新式权限投影，必须有真实原号事件。
            with closing(sqlite3.connect((source / "observations.sqlite3").as_uri() +
                                          "?mode=ro&immutable=1", uri=True)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                matches = False
                for raw, in db.execute("SELECT payload FROM event WHERE project=?", (entry["project"],)):
                    request = strict_loads(raw)["request"]
                    event = request.get("source")
                    if type(event) is dict and event.get("run") == entry["run"]:
                        matches = True
                        break
                require(matches, "MISSING")
        op = digest([setup.run, entry, reverse])
        copy = preview.migrate_copy(source, folder / op[:16], project=entry["project"], run=entry["run"],
            operation=op, base=base, index=index, proof=approval["proof"], previous=approval["development"],
            expected=approval["runtime"], config=config, authorize=setup.authorize,
            guard=setup.guard, reverse=reverse)
        checked = extensions.history_copy(copy, project_root=Path(entry["root"]), account_scope=entry["accountScope"])
        require(checked["before"] == actual, "STALE")
        copies.append(checked)
    result = dict(schema="EW12.History/1", operation=setup.run, previous=digest(prior) if prior else None,
                  reverse=reverse, source=active["artifactDigest"] if active else None,
                  target=stage["artifactDigest"] if stage else None,
                  sourceIndex=approval["runtime" if reverse else "development"],
                  targetIndex=approval["development" if reverse else "runtime"], copies=copies)
    setup.guard()
    setup.put("Observation", setup.run + ".history", result)
    return result


def _rollback_observe(setup):
    """同包外部安装助手只核回退原件并交给独立读端，不运行已退役代码。"""
    port = setup.authorization["port"]
    _fields(port, ["root", "run", "record", "access", "topics", "generation"])
    project = directory(Path(port["root"]))
    r = setup.reg.root
    ctl = bridge_entry.project_folder(r, digest(_dir(project))) / "runs" / ident(port["run"])[:16]
    current, _, _ = setup.reg.before()
    require(current and not _present(setup.reg.log) and not _present(setup.trial.log)
            and current["versions"][-1]["artifactDigest"] == providers.BASE_ARCHIVE, "SCOPE")
    item = current["versions"][-1]
    require(load(setup.control / ("stage-" + providers.BASE_ARCHIVE + ".json")) == item
            and item["manifest"] == "5fb7852a68958e06cc022289e64a0bced13e37e2f27edfcbae4b645a59cb10fb"
            and item["index"] == setup.approval["development"] and item["lock"] == digest(LOCK), "STALE")
    setup.proof(item["manifest"])

    def authorize(state):
        setup.guard()
        access = load(ctl / "access.json")
        require(state == current and digest(state) == setup.authorization["active"]
                and strict_loads(setup.proof(setup.original["review"])) == setup.authorization
                and access["account"] == setup.account and access["session"] == setup.actor
                and access["turn"] == setup.original["turn"] and digest(access) == port["access"]
                and port["run"] == digest([access["session"], access["turn"]])
                and access["records"][port["record"]]["migrated"]["generation"] == port["generation"],
                "REVOKED")
        return True

    result = extensions.rollback_observe(project, ctl, port["record"], authorize=authorize, topics=port["topics"])
    require(authorize(setup.reg.state()) and setup.reg.inspect(item), "STALE")
    return result



def _report(setup, state, stage, connections=None, checks=None):
    components = []
    linked = connections is not None
    if stage:
        target_lock = load(setup.reg.version(stage) / "base/distribution/release.lock.json")
        for row in target_lock["components"]:
            name = row["id"]
            body = dict(id=name, version=row["version"], artifactHash=row["artifactHash"],
                        source=row["source"], status="CONNECTED" if linked else "MEASURED",
                        probes=connections["components"][name] if linked else {})
            components.append(setup.put("Component", digest([setup.run, name]), body))
    connection = dict(state=state, stage=stage, effective=checks, connections=connections)
    proof = setup.put("Observation", digest([setup.run, "connection"]), connection)
    undo = setup.put("Undo", setup.run, dict(before=setup.pre, operation=setup.operation,
                                           active=digest(setup.reg.state()), pending=_present(setup.reg.log)))
    effective_lock = setup.put("Lock", "release", target_lock) if stage else setup.lock
    body = dict(lockRef=effective_lock, artifactDigest=stage["artifactDigest"] if stage else setup.artifact,
                componentRefs=components,
                preimage=setup.pre, hostChecks=setup.host, connectionProof=proof, undoRef=undo)
    ref = setup.put("InstallReport", setup.run, body)
    reply = dict(state=state, ref=ref, report=body,
                 target="user" if setup.home == Path.home() else "isolated")
    if stage:
        folder = setup.reg.version(stage)
        reply.update(base=str(folder / "base"), pendingRegistration=str(folder / "preview"),
                     stageDigest=digest(stage), probes={c["id"]: c["probes"] for c in target_lock["components"]},
                     fingerprint=(checks or {}).get("fingerprint", stage["checks"]["fingerprint"]), targetDigest=stage["artifactDigest"],
                     targetLock=digest(target_lock), index=stage["index"])
    return reply


def _restage(setup, doc, payload, image):
    """Read the existing stage before auxiliary writes and recheck it at dispatch."""
    reg = setup.reg
    directory(reg.version(dict(artifactDigest=setup.artifact)))
    item = load(setup.control / ("stage-" + setup.artifact + ".json"))
    require(item["artifactDigest"] == setup.artifact and item["manifest"] == digest(doc)
            and item["supply"] == setup.slot.binding, "STALE")
    state = reg.state()
    require(not state or state["versions"][-1]["artifactDigest"] != setup.artifact, "SCOPE")
    require(setup.authorization["port"] == dict(previous=digest(item), before=digest(image))
            and item["preimage"]["state"] == image["state"] == digest(state)
            and item["preimage"]["data"] == image["data"], "STALE")
    _check_projection(setup, item, doc, payload)
    return item


def stageDefault(setup, doc, payload):
    """Return a typed setup InstallReport reference. The CLI also exposes its body."""
    reg = setup.reg
    action = setup.operation
    record = setup.control / ("stage-" + setup.artifact + ".json")
    image = reg.preimage() if action != "recover" else dict(home=setup.identity, recovery=True)
    item = stage = links = target_lock = link_path = None
    trial = setup.trial
    is_trial = action.startswith("trial-")
    if not is_trial and action != "recover":
        trial.idle()
    if action == "restage":
        item = _restage(setup, doc, payload, image)
    elif is_trial:
        item = load(record)
        require(item["artifactDigest"] == setup.artifact and item["manifest"] == digest(doc), "STALE")
        require(item["supply"] == setup.slot.binding, "STALE")
        if action != "trial-cancel":
            require(item["preimage"] == image and item["preimage"]["state"] == digest(reg.state()), "STALE")
            _check_projection(setup, item, doc, payload)
    if action in ("uninstall", "rollback"):
        current = reg.state()
        require(current and current["versions"][-1]["artifactDigest"] == setup.artifact, "STALE")
        _check_projection(setup, current["versions"][-1], doc, payload)
        if action == "rollback":
            require(len(current["versions"]) > 1, "MISSING")
            stage = current["versions"][-2]
    if action in ("check", "activate"):
        stage = load(record)
        require(stage["artifactDigest"] == setup.artifact and stage["manifest"] == digest(doc), "STALE")
        if action == "check":
            require(reg.state() and reg.state()["versions"][-1] == stage, "STALE")
        elif not reg.state() or reg.state()["versions"][-1] != stage:
            require(stage["preimage"] == image, "STALE")
    if stage:
        if "product" in stage:
            _check_projection(setup, stage, doc, payload)
        base = reg.inspect(stage)
        target_lock = load(base / "distribution/release.lock.json")
        reg.compatible(base, reg.state(), expected=stage["index"] if "product" in stage else None)
        # Activation and check consume the controller's explicit input only.
        # Rollback reopens the retained target generation, never today's links.
        link_path = (setup.control / ("connections-" + stage["artifactDigest"] + ".json")
                     if action == "rollback" else setup.inputs / "connections.json")
        incoming = load(link_path)
        links = setup.connections(stage, lock=target_lock, fingerprint=incoming["fingerprint"], path=link_path)
    setup.prepare(image)

    def effect():
        nonlocal item
        if action == "recover":
            require(not _present(trial.log), "UNKNOWN")
            reg.recover()
            return _report(setup, "RECONCILED", None)
        require(reg.preimage() == image and not _present(reg.log), "STALE")
        if is_trial:
            if action == "trial-open":
                require(_probes(reg.inspect(item), expected=item["index"], roots=setup.roots)["fingerprint"]
                        == item["checks"]["fingerprint"], "STALE")
                transition = trial.open(item)
            else:
                transition = trial.advance(item)
            answer = _report(setup, transition["state"], item, checks=transition)
            answer.update(trial=transition["trial"], operation=transition["operation"], receipt=digest(transition))
            if transition["state"] in ("OPEN", "BOUND"):
                answer.update(preview=str(trial.version(item) / "preview"), base=str(trial.version(item) / "base"))
            return answer
        if action == "restage":
            observed = _probes(reg.inspect(item), expected=item["index"], roots=setup.roots)
            reg.compatible(reg.version(item) / "base", reg.state(), expected=item["index"])
            require(item["policy"] == digest(_policy(setup, _previous(setup, reg.state()), image)), "STALE")
            observed.update(writes=item["checks"]["writes"], image=preview.image(doc, setup.pre, reg.version(item)),
                            previous=digest(item), operation=setup.run)
            renewed = dict(item, preimage=image, host=setup.host, checks=observed)
            require(reg.preimage() == image, "STALE")
            setup.guard()
            ready = dict(operation=setup.run, previous=digest(item), item=renewed)
            _set(setup.control / ("ready-" + setup.run + ".json"), None, canonical(ready))
            setup.guard()
            _set(record, canonical(item), canonical(renewed))
            return _report(setup, "STAGED", renewed, checks=observed)
        if action == "stage":
            old = plain_read(record) if _present(record) else None
            folder = reg.version(dict(artifactDigest=setup.artifact))
            if old and _present(folder):
                item = strict_loads(old)
                current = reg.state()
                require(item["artifactDigest"] == setup.artifact and item["manifest"] == digest(doc)
                        and (item["preimage"] == image or current and current["versions"][-1] == item), "STALE")
                require(item["productPin"] == setup.approval["productPin"] and
                        item["index"] == setup.approval["runtime"], "STALE")
                _check_projection(setup, item, doc, payload)
                observed = _probes(reg.inspect(item), expected=item["index"], roots=setup.roots)
            else:
                if old is not None:
                    previous = strict_loads(old)
                    require(previous["artifactDigest"] == setup.artifact and _present(reg.root / "routes.db"), "STALE")
                    with bridge_entry.route_view(reg.root) as tx:
                        tail = tx.get("control", transaction.TAIL)
                        ended = tx.get("evidence", [*transaction.GENERATION, tail])
                        require(ended and digest(ended) == tail and ended["reverse"] is True and
                                ended["source"] == setup.artifact, "STALE")
                item = _stage(setup, doc, payload, image)
                observed = item["checks"]
                setup.guard()
                _set(record, old, canonical(item))
            return _report(setup, "STAGED", item, checks=observed)
        checks = {}
        def recheck(base):
            checks.update(_probes(base, expected=stage["index"] if "product" in stage else None, roots=setup.roots))
            if links:
                if links["fingerprint"] != checks["fingerprint"]:
                    error = ValueError("STALE")
                    error.components = dict(required="Refresh connections against this host observation",
                        fingerprint=checks["fingerprint"], artifactDigest=stage["artifactDigest"],
                        stageDigest=digest(stage))
                    raise error
                require(setup.connections(stage, lock=target_lock, fingerprint=checks["fingerprint"],
                                          path=link_path) == links, "STALE")
            setup.guard()
        if stage:
            recheck(reg.inspect(stage))
            if action != "rollback":
                trial.closed(stage, links, activating=action == "activate" and (
                    not reg.state() or reg.state()["versions"][-1] != stage))
            if action != "rollback":
                target = setup.control / ("connections-" + stage["artifactDigest"] + ".json")
                original = plain_read(target) if _present(target) else None
                if original is not None:
                    setup.preserve(original)
                setup.preserve(canonical(links))
                setup.guard()
                _set(target, original, canonical(links))
        if action != "check":
            if action == "activate" and (not reg.state() or reg.state()["versions"][-1] != stage):
                prior = _previous(setup, reg.state())
                require(stage["policy"] == digest(_policy(setup, prior, image)), "STALE")
            history = _history(setup, reg.state(), stage)
            reg.switch(action, recheck, stage, expected=image, history=history,
                       cold=recheck if action == "activate" else None)
            if history is not None:
                checks["history"] = history
        status = dict(check="ACTIVE", activate="ACTIVE", rollback="ROLLED_BACK", uninstall="UNINSTALLED")
        return _report(setup, status[action], stage, links, checks)

    setup.result = setup.perform(effect)
    return setup.result["ref"]


def _stamp(path):
    from core.snapshot import _identity, _probe
    return _identity(_probe(path, lambda _: True))


def _pending(path, project):
    """Only an existing ledger may be inspected. No Store constructor or journal replay."""
    if not _present(path):
        return None
    before = transaction.core_channel._read(path)
    with closing(sqlite3.connect(path.as_uri() + "?immutable=1&mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        require(db.execute("SELECT name FROM project").fetchall() == [(project,)], "IDENTITY")
        tx = Transaction(db, project)
        result = tx.get("control", "installing")
        # I03 setup also has claim/release events. Check the actual log chain and
        # its last projection of this exact key without issuing a write transaction.
        seq, tip, last = 0, "0" * 64, None
        key = digest("installing")
        for n, op, raw, receipt in db.execute(
                "SELECT seq,op,payload,receipt FROM event WHERE project=? ORDER BY seq", (project,)):
            seq += 1
            expected = dict(event=digest([project, seq, op]), seq=seq, prev=tip, body=sha(raw))
            event = strict_loads(raw)
            require(n == seq and event["op"] == op and event["project"] == project
                    and canonical(expected) == receipt, "EVIDENCE")
            tip = digest(expected)
            for domain, name, value in event["changes"]:
                if domain == "control" and name == key:
                    last = value
        require((seq, tip) == (tx.seq, tx.tip) and
                (last == digest(result) or last is None and result is None), "STALE")
    require(transaction.core_channel._read(path) == before, "STALE")
    return result


def _admission(setup, archive_size):
    require(len(str(setup.home).encode("utf-16-le")) <= 132, "PATH_LENGTH")
    reserve = setup.plan["reserve"]
    minimum = (archive_size + ID["opa"]["artifacts"][0]["size"] + (320 << 20)
               if setup.operation in ("preflight", "samples", "stage", "restage") else 0)
    require(type(reserve) is int and reserve >= minimum, "CAPACITY")


def _node_preflight(setup, archive):
    """Both front doors invoke the approved program. No Python acquisition path."""
    setup.guard()
    plan = setup.plan
    node = BASE / "media/tools/bin/node.exe"
    verify_artifact(node, next(a for a in ID["node"]["artifacts"] if a["path"] == "bin/node.exe"))
    program = BASE / "distribution/supply.mjs"
    for key in ("distribution/supply.mjs", "distribution/portable.mjs"):
        require(sha(plain_read(BASE / key)) == setup.approval["files"].get(key), "STALE")
    request = dict(home=str(setup.home), archive=str(archive), expanded=str(BASE),
                   release=setup.artifact, rid=plan["rid"], action=setup.operation,
                   device=bridge_entry.device_id(), user=supply.user_sid())
    slot = setup.control.parent / "R" / plan["rid"][:16]
    if setup.operation != "preflight" and plan["https"]:
        require(_present(slot / ".complete.json"), "MISSING")
    checked = subprocess.run([str(node), str(program), "preflight"], input=canonical(request),
        cwd=BASE, capture_output=True, timeout=570, creationflags=subprocess.CREATE_NO_WINDOW,
        env=dict(SystemRoot=os.environ["SystemRoot"], PATH="", NODE_DISABLE_COMPILE_CACHE="1"))
    setup.guard()
    report = strict_loads(checked.stdout)
    require(not checked.stderr and checked.returncode in (0, 2) and
            report["release"] == setup.artifact and report["rid"] == plan["rid"]
            and report["state"] == ("READY" if checked.returncode == 0 else "BLOCKED")
            and type(report["items"]) is list and report["items"], "EVIDENCE")
    if checked.returncode == 0:
        require(report["operation"] == plan["operation"] and Path(report["slot"]) == slot and
                all(r["state"] == "READY" for r in report["items"]), "EVIDENCE")
    return report


def _host(setup):
    current = providers.observe_host()
    facts = current["components"]
    require(set(facts) == {"codex", "superpowers"} and current["fingerprint"] == digest(facts)
            and facts["superpowers"]["version"] == setup.plan["host"]["superpowers"]["version"], "STALE")


def _target(setup, archive, payload):
    action = setup.operation
    reg, trial = setup.reg, setup.trial
    previous = None
    _admission(setup, archive.stat().st_size)
    require(setup.authorization["active"] == digest(reg.state()), "STALE")
    sample_pending = _present(setup.inputs / "samples-pending.json")
    switching = any(_present(p) for p in (reg.log, trial.log, reg.root / "checking.json"))
    pending = _pending(setup.control / "setup.db", digest(setup.identity))
    if action == "recover":
        if "sampleOperation" in setup.authorization["port"]:
            require(not switching and not pending, "UNKNOWN")
        else:
            require(not sample_pending and (not switching or pending), "UNKNOWN")
        return
    require(not (switching or sample_pending or pending), "UNKNOWN")
    if action != "rollback-observe":
        for path in (setup.control, setup.inputs, setup.control / "proofs", setup.control.parent / "R"):
            bindings.require_access(path)
    if action in ("preflight", "samples", "stage", "restage"):
        for path in (reg.root, trial.root, reg.config / "skills", reg.config / "skills/bro"):
            bindings.require_access(path)
        _check_paths(setup, payload)
        available = shutil.disk_usage(setup.home).free
        require(available >= setup.plan["reserve"], "CAPACITY")
        source = setup.reg.version(dict(artifactDigest=setup.artifact))
        require(action != "restage" or _present(source), "MISSING")
        if _present(source):
            previous = load(setup.control / ("stage-" + setup.artifact + ".json"))
            require(previous["artifactDigest"] == setup.artifact, "CONFLICT")
            reg.inspect(previous)
        if action in ("preflight", "samples"):
            longest = setup._sample_root(setup.run) / "source/.git/objects/00" / ("0" * 38)
            require(len(str(longest).encode("utf-16-le")) < 520, "PATH_LENGTH")
    if action not in ("trial-bind", "trial-close", "trial-cancel"):
        trial.idle()
    if action != "rollback-observe":
        image = reg.preimage()
        if action in ("preflight", "samples", "stage", "restage"):
            reg.compatible(BASE, reg.state(), expected=setup.approval["runtime"])
            if not reg.state():
                local_policy(setup.home, image["migrated"])
    return previous


def _preflight(setup, archive, payload):
    report = _node_preflight(setup, archive)
    try:
        previous = _target(setup, archive, payload)
        if setup.operation == "preflight" and previous is not None and report["state"] == "READY":
            setup.guard()
            setup.supplies()
            require(load(setup.control / ("stage-" + setup.artifact + ".json")) == previous, "STALE")
            _check_deployments(setup.slot, previous, mismatch="STAGE_DEPLOYMENT")
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        code = str(exc) if isinstance(exc, ValueError) else "CONFLICT"
        row = dict(release=setup.artifact, rid=setup.plan["rid"], identity="installation",
                   phase="TARGET", method="PREIMAGE", observed={"error": code})
        report["items"].append(dict(identity=row["identity"], phase=row["phase"], state="DENY",
                                    reason=code, evidence=row, next="RECHECK_TARGET"))
        report["state"] = "BLOCKED"
    if report["state"] == "READY" and setup.action != "RESTORE" and setup.operation != "rollback-observe":
        try:
            _host(setup)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            row = dict(release=setup.artifact, rid=setup.plan["rid"], identity="installation/host",
                       phase="HOST", method="SKILLS_LIST", observed={"error": "STALE"})
            report["items"].append(dict(identity=row["identity"], phase=row["phase"], state="DENY",
                                        reason="STALE", evidence=row, next="RECHECK_HOST"))
            report["state"] = "BLOCKED"
    if setup.operation == "preflight":
        return report
    if report["state"] != "READY":
        error = ValueError("PENDING")
        error.components = report
        raise error
    setup.guard()
    setup.supplies()
    if setup.operation in ("samples", "stage", "restage"):
        slot = setup.reg.version(dict(artifactDigest=setup.artifact))
        if _present(slot):
            record = load(setup.control / ("stage-" + setup.artifact + ".json"))
            _check_deployments(setup.slot, record)
    return report


def _binding(setup):
    external = providers.recovery_catalogue(runtime=setup.slot)["modules"]["local.bro"]["external"]
    bro = bindings.Bro(setup, external["sha256"])
    phase = bro.inspect()
    if setup.operation in ("samples", "stage", "restage"):
        phase = bro.ensure()
        setup.guard()
        try:
            extensions.External(setup.slot)(**external)
        except (OSError, ValueError, subprocess.SubprocessError):
            setup.guard()
            require(bro.inspect() == phase, "STALE")
            return bro, dict(state="WAIT_SKILLS", operation=setup.plan["operation"],
                             binding=phase, next="REFRESH_ENABLED_USER_BRO")
        require(bro.inspect() == phase, "STALE")
    elif setup.operation not in ("rollback", "uninstall", "recover", "trial-cancel", "rollback-observe"):
        require(phase in ("SHARED", "BOUND"), "MISSING")
    return bro, None


def _retire_bro(setup, bro):
    if setup.reg.state() or _present(setup.trial.root / "trial.json"):
        return "REFERENCED"
    setup.trial.idle()
    setup.guard()
    return bro.retire()


def _execute(setup, doc, payload):
    action = setup.operation
    control = setup.control
    setup.guard()
    if action == "restage":
        _restage(setup, doc, payload, setup.reg.preimage())
        setup.guard()
    bro, wait = _binding(setup)
    if wait:
        return wait
    if action == "recover" and "broOperation" in setup.authorization["port"]:
        require(bro.record and bro.record["operation"] == setup.plan["operation"]
                and setup.authorization["port"] == {"broOperation": setup.plan["operation"]}
                and not _pending(control / "setup.db", digest(setup.identity))
                and not _present(setup.reg.log) and not _present(setup.trial.log), "PENDING")
        return dict(state=_retire_bro(setup, bro), operation=setup.plan["operation"])
    setup.preserve(canonical(setup.original))
    setup.preserve(canonical(setup.live))
    if action == "samples" or action == "recover" and "sampleOperation" in setup.authorization["port"]:
        setup.trial.idle()
        return setup.samples() if action == "samples" else setup.recover_samples()
    ref = stageDefault(setup, doc, payload)
    verify_ref(ref, "InstallReport", setup.run, setup.result["report"])
    if action in ("trial-cancel", "rollback", "uninstall"):
        setup.result["bro"] = _retire_bro(setup, bro)
    setup.guard()
    return setup.result


def run(action, home, control, archive, expected, *, operation=None, owner_digest=None):
    _hash(expected)
    require(action != "withdraw" and home == bridge_entry.home() and
            control == home / "AppData/Local/EngineeringWorkflow/Setup"
            and archive.is_absolute() and expected != providers.BASE_ARCHIVE, "SCOPE")
    with bindings.exclusive(supply.user_sid()):
        setup = Setup(control, home, action, expected)
        require(not BASE.is_relative_to(control.parent) and not BASE.is_relative_to(home / ".agents")
                and not BASE.is_relative_to(setup.reg.config), "SCOPE")
        approval = setup.review()
        if operation is not None or owner_digest is not None:
            require(operation == setup.plan["operation"] and
                    owner_digest == sha(plain_read(setup.inputs / "owner.json")), "STALE")
        doc, payload = verified(archive, expected, approval=setup.approval, pin=approval["pin"], expanded=BASE)
        require(doc["scope"] == "RELEASE_CANDIDATE" and doc["source"]["changed"] == []
                and approval["manifest"] == digest(doc) and doc["supply"] == supply.read_id(BASE), "STALE")
        setup.kit, setup.product = BASE, doc["product"]
        with ExitStack() as maintenance:
            maintenance.enter_context(host_lock(home))
            maintenance.enter_context(transaction.paused_locks(setup.reg.root))
            maintenance.enter_context(transaction.paused_locks(setup.trial.root))
            checked = _preflight(setup, archive, payload)
            if action == "preflight":
                return checked
            if action == "rollback-observe":
                # The history reader rechecks the registration under its own host/project
                # lock. Keep the setup mutex while handing those two locks back to it.
                maintenance.close()
                return _rollback_observe(setup)
            env = dict(PATH=os.pathsep.join((str(setup.roots["git"] / "cmd"),
                                             str(Path(os.environ["SystemRoot"]) / "System32"))),
                       PATHEXT=".EXE", NoDefaultCurrentDirectoryInExePath="1")
            original = {k: os.environ.get(k) for k in env}
            try:
                os.environ.update(env)
                require(Path(shutil.which("git") or "") == setup.slot.file("git/cmd/git.exe"), "IDENTITY")
                return _execute(setup, doc, payload)
            finally:
                for key, value in original.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="EW/A1 private user setup")
    parser.add_argument("action", choices=STEPS)
    parser.add_argument("--home-root", type=Path, default=Path.home())
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--operation")
    parser.add_argument("--owner-digest")
    args = parser.parse_args()
    try:
        result = run(args.action, args.home_root, args.control, args.archive, args.digest,
                     operation=args.operation, owner_digest=args.owner_digest)
    except (OSError, KeyError, ValueError, TypeError, AttributeError, subprocess.SubprocessError,
            RuntimeError, sqlite3.Error, zipfile.BadZipFile) as exc:
        code = str(exc) if str(exc) in {"SCOPE", "MISSING", "CONFLICT", "STOPPED", "UNKNOWN", "STALE",
                                        "NEED_CAPABILITY", "INCOMPATIBLE", "CAPACITY", "SCHEMA",
                                        "PENDING", "REVOKED", "PATH_LENGTH", "IDENTITY", "EVIDENCE"} else "UNKNOWN"
        if isinstance(exc, (FileNotFoundError, KeyError)):
            code = "MISSING"
        import traceback
        site = traceback.extract_tb(exc.__traceback__)[-1]
        sys.stdout.buffer.write(canonical(dict(state="BLOCKED", code=code, action=args.action,
            reason=type(exc).__name__, location=Path(site.filename).name + "." + str(site.lineno),
            osCode=getattr(exc, "winerror", None), components=getattr(exc, "components", {}))))
        sys.exit(2)
    sys.stdout.buffer.write(canonical(result))
    if result.get("state") == "BLOCKED":
        sys.exit(2)
