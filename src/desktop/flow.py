"""EW/A1 desktop adapter. The current App session owns all private ports.

The controller provisions the external registry and submits operations. Workers
can only modify a single checked-out tree. This is a same-account L2 workflow.
Neither Python nor a project file can authenticate an App session by itself.
"""
from datetime import datetime, timezone
from functools import lru_cache
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sqlite3
import sys
import time
from uuid import uuid4

BASE = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(BASE))

from adapters.isolation import _dir, path_in
from bridge import gates, proofs
from desktop import bridge_entry
from bridge.assign import (_inputs, _inspect, _last, _materialize, applyProposal, collectProposal,
                           issueWork, readAssignment, readDelta, resourceIds)
from bridge.coverage import compilePlan, ready
from bridge.grants import ActionGate, decideAction
from bridge.host import _time, probeHost
from bridge.incident import incidentWork, preflightIncident, readResolutions, resolveIncident
from bridge.office import (_copy, _current, _fetch, _one, _refs, commitTransition, readOperation)
from bridge.project import manifestFor, pinProject, readSnapshot, verifyBaseline
from bridge.protocol import (FLOORS, _fields, make_ref, parse_envelope, validate_ref, verify_ref)
from bridge.providers import local_roots, release_lock, resolveProvider, verify_artifacts, verify_artifact
from bridge.recovery import _sealed, queryOriginal, reconcileCheckpoint
from core.authority import Authority
from core.decode import MAX_BYTES, canonical, read_raw, strict_loads
from core.intake import routeGoal, _READ_ONLY
from core.prejoin import validateJoinInput
from core.profile_verifier import composeJoin, profileVerifier
from core.review import sealReview
from core.snapshot import _read
from core.store import Store, digest, ident, natural, require
from core.tickets import TicketOffice


def _utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _legacy(kind, key, body):
    return dict(kind=kind, key=ident(key), version="1.0.0", digest=digest(body))


def _prejoin(plan, heads):
    """I23 input adaptation only. A1 uses the actual A09 transaction namespace.
    Never synthesize legacy C leases, Delivery rows or a CorePass from A1 records.
    """
    base = dict(baseline=plan["baseRef"]["digest"],
                coreRef=_legacy("Plan", "current", plan),
                contracts=[_legacy("Contract", k, v) for k, v in sorted(plan["interfaces"].items())],
                deliveries=[_legacy("Evidence", k, v) for k, v in sorted(heads.items())],
                manifestRef=_legacy("Manifest", "heads", heads), checksRequired=sorted(heads))
    return composeJoin(base, profileVerifier(), lambda p, v: validateJoinInput(base, p, verify=v))[0]


def _headset(tx, gate, env, plan):
    admission = _one(env, "Admission")
    project = env["projectRef"]
    heads, sources, oracles, excluded = {}, {}, {}, set()
    excluded.update((env["actor"], *(item["owner"] for item in plan["cards"].values())))
    for batch, members in plan["receiptBatches"].items():
        ids = set(members)
        if ids <= plan["excluded"].keys():
            continue
        require(ids.isdisjoint(plan["excluded"]), "SCOPE")
        refs = {k: tx.get("delivery", ["EW11.pass", digest(admission), k]) for k in members}
        ref = refs[members[0]]
        require(ref and all(value == ref for value in refs.values()), "MISSING")
        proof = _sealed(tx, project, ref)
        require(_fetch(gate, ref) == proof and proof["receiptBatchId"] == batch and
                all(proof[field].keys() == ids for field in ("assignments", "deltaRefs", "actorFinalRefs",
                    "assuranceRefs", "required", "oracleRefs", "executed")), "STALE")
        tested = tx.get("evidence", ["EW11.tested", proof["snapshot"]])
        seal = tx.get("evidence", ["EW11.seal", tested])
        require(set(seal["events"]) == {"code", "total"}, "MISSING")
        for event in seal["events"].values():
            excluded.update((event["actor"], event["thread"]))
        excluded.update(proof["excluded"])
        for k in members:
            ar, dr = proof["assignments"][k], proof["deltaRefs"][k]
            assignment = readAssignment(tx, ar, gate=gate)
            delta = readDelta(tx, dr, gate=gate)
            row = plan["cards"][k]
            require(assignment["admissionRef"] == admission and assignment["card"] == k and
                    assignment["baseRef"] == plan["baseRef"] and assignment["receiptBatchId"] == batch
                    and delta["admissionRef"] == admission and delta["assignmentRef"] == ar and
                    tx.get("delivery", ["EW11.delta", ar]) == dr and row["support"] == "PROVED", "STALE")
            op = assignment["operationId"]
            latest = tx.get("dispatch", ["EW11", op])
            require(latest and readOperation(tx, latest, project_ref=project)["state"] == "SETTLED", "UNKNOWN")
            oracle = _fetch(gate, proof["oracleRefs"][k])
            require(oracle == tx.get("evidence", proof["oracleRefs"][k]) and
                    oracle["oracleRef"] == plan["obligations"][k]["oracleRef"] and
                    oracle["argv"] == plan["obligations"][k]["argv"], "STALE")
            excluded.add(oracle["actor"])
            oracles[k] = oracle
            sources[k] = delta
        heads.update(refs)
    require(heads and heads.keys() == plan["cards"].keys() - plan["excluded"].keys(), "MISSING")
    for k in heads:
        a = readAssignment(tx, _fetch(gate, heads[k])["assignments"][k], gate=gate)
        require(set(plan["cards"][k]["depends"]) <= a["parentProofs"].keys(), "MISSING")
        for parent, link in a["parentProofs"].items():
            require(heads[parent] == link["evidenceRef"] and
                    _fetch(gate, heads[parent])["deltaRefs"][parent] == link["deltaRef"], "STALE")
    return heads, sources, oracles, excluded


def _join_state(tx, gate, env, decision_ref, *, opening=False):
    ctx = _current(gate, tx, env)
    admission, plan = gates.readAdmission(tx, env, gate=gate)
    decision = gate.check(tx, env, decision_ref) if opening else _fetch(gate, decision_ref)
    resolutions = readResolutions(tx, _one(env, "Admission"))
    heads, sources, oracles, excluded = _headset(tx, gate, env, plan)
    excluded.add(admission["approvedScope"]["user"])
    for report in admission["reviewRefs"]:
        excluded.add(_fetch(gate, report)["actor"])
    require(_one(env, "Plan") == admission["planRef"] and
            sorted(map(digest, _refs(env, "Evidence"))) == sorted(set(map(digest, heads.values()))) and
            _refs(env, "Resolution") == resolutions and ctx["lock"] == digest(release_lock()), "STALE")
    level = _fetch(gate, decision["assuranceRef"])["requiredLevel"]
    require(level == max(plan["actionFloors"][k]["requiredLevel"] for k in heads)
            and ctx["route"] == "NATIVE" and level in ("L1", "L2"), "SCOPE")
    for action in ("TEST", "VERIFY", "INTEGRATE"):
        gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                               baseline=ctx["baseline"], action=action, tx=tx)
    _last(tx, gate, env, ctx, decision)
    return ctx, plan, heads, sources, oracles, sorted(excluded), resolutions, decision


def finalScope(subject_ref, subject, excluded):
    return dict(candidate=subject_ref["digest"], stage="integration", action="verify",
                objects=sorted(subject), authors=sorted(set(excluded)), excluded=[],
                requiredInputs=[digest(subject_ref), *[digest(subject[n]) for n in sorted(subject)]])


def _freeze(env, decision_ref, gate, execute):
    require(callable(execute), "MISSING")
    store = gate.authority.store
    token = ["EW11.integration", _one(env, "Admission"), sorted(_refs(env, "Evidence"), key=digest)]
    with store._tx() as tx:
        state = _join_state(tx, gate, env, decision_ref, opening=True)
        ctx, plan, heads, sources, oracles, excluded, resolutions, decision = state
        require(not tx.get("evidence", token), "UNKNOWN")
        _prejoin(plan, heads)
        parent = Path(ctx["integration"])
        identity = _dir(parent)
        root = Path(ctx["root"])
        require(not parent.is_relative_to(root) and not root.is_relative_to(parent) and
                gate.authority.allows_path(ctx["grant"], parent, actor=env["actor"], run=ctx["run"],
                                           baseline=ctx["baseline"], action="INTEGRATE", tx=tx), "SCOPE")
        tx.once("evidence", token, dict(op=env["opId"], decision=decision_ref, heads=heads))
        tx.record(env["opId"], env, env["expectedSeq"])
        cursor = tx.seq

    def valid(tx):
        require(tx.seq == cursor and _dir(parent) == identity, "STALE")
        _last(tx, gate, env, ctx, decision)

    with store._tx() as tx:
        valid(tx)
        tree = _materialize(parent / ("j-" + digest(token)), _inputs(gate, ctx, plan, sources),
                            "L2", lambda: valid(tx))
    cases, observations = {}, {}
    for k in sorted(heads):
        with store._tx() as tx:
            valid(tx)
            require(_inspect(tree) == tree["files"], "STALE")
        item, card = oracles[k], plan["cards"][k]
        obligation = plan["obligations"][k]
        ids = obligation["integration"]
        expected = {name: item["cases"][name] for name in ids}
        cases[k] = dict(interface=card["interface"], entry=card["entry"], cases=ids,
                        oracleRef=_fetch(gate, heads[k])["oracleRefs"][k])
        job = dict(card=k, operationId=env["opId"], root=tree["root"], head=tree["head"],
                   argv=item["argv"], programDigest=item["programDigest"], required=ids,
                   entry=card["entry"], selectors={i: row["selector"] for i, row in expected.items()},
                   inputs={i: row["input"] for i, row in expected.items()})
        start = _utc()
        observed = _copy(execute(_copy(job)))
        finish = _utc()
        require(0 <= (_time(finish)-_time(start)).total_seconds() <= 180, "UNKNOWN")
        proofs._observed(job, observed, expected)
        observations[k] = dict(job=job, observation=observed, startedAt=start, completedAt=finish)
    with store._tx() as tx:
        valid(tx)
        require(state == _join_state(tx, gate, env, decision_ref) and
                _inspect(tree) == tree["files"], "STALE")
        subject = dict(planRef=_one(env, "Plan"), baselineRef=plan["baseRef"], acceptedHeads=heads,
                       mergedTree=tree, integrationCases=cases, consumerResults=observations,
                       resolutionRefs=resolutions, limitations=dict(excluded=plan["excluded"],
                       assurance="same-account", publication=False))
        ref = make_ref("JoinSubject", env["opId"], subject, project_ref=env["projectRef"])
        tx.once("evidence", ref, subject)
        tx.once("evidence", ["EW11.frozen", ref], dict(token=token, excluded=excluded,
                at=_utc(), op=env["opId"], admissionRef=_one(env, "Admission")))
        tx.record(digest(["freeze", ref]), ref, cursor)
    gate.emit(ref, subject)
    return ref


def _subject(tx, env, gate, state):
    sr = _one(env, "JoinSubject")
    frozen = tx.get("evidence", ["EW11.frozen", sr])
    require(frozen and frozen["admissionRef"] == _one(env, "Admission"), "STALE")
    body = verify_ref(sr, "JoinSubject", frozen["op"], tx.get("evidence", sr),
                      project_ref=env["projectRef"])
    require(body == _fetch(gate, sr) and body["acceptedHeads"] == state[2] and
            frozen["excluded"] == state[5] and body["resolutionRefs"] == state[6] and
            body["planRef"] == _one(env, "Plan") and body["baselineRef"] == _one(env, "Baseline")
            and _inspect(body["mergedTree"]) == body["mergedTree"]["files"], "STALE")
    return sr, body, frozen


def _sign(env, decision_ref, gate, resolve, origins):
    with gate.authority.store._tx() as tx:
        state = _join_state(tx, gate, env, decision_ref, opening=True)
        ctx = state[0]
        sr, body, frozen = _subject(tx, env, gate, state)
        boundary = finalScope(sr, body, state[5])
        scope = _legacy("ReviewScope", frozen["op"], boundary)
        seen, events = set(state[5]), {}
        wires = _refs(env, "Review")
        require(len(wires) == 2 and not tx.get("join", sr), "CONFLICT")
        reports = []
        for wire in wires:
            value = _fetch(gate, wire)
            verify_ref(wire, "Review", value["lens"], value, project_ref=env["projectRef"])
            reports.append(_legacy("Review", value["lens"], value))
        require([r["key"] for r in reports] == ["entry", "total"], "SCOPE")

        def source(actor, ref):
            event = _copy(origins(actor, ref))
            require({actor, event["thread"]}.isdisjoint(seen) and
                    _time(frozen["at"]) <= _time(event["startedAt"]) <=
                    _time(event["completedAt"]) <= _time(_utc()), "SCOPE")
            seen.update((actor, event["thread"]))
            events[ref["key"]] = event
            return event

        sealReview(sr["digest"], scope, required={"entry": boundary["objects"]}, report_refs=reports,
                   resolve=resolve, origins=source, authority=gate.authority, grant_ref=ctx["grant"],
                   context=dict(actor=env["actor"], run=ctx["run"], baseline=ctx["baseline"], tx=tx))
        require(_time(events["entry"]["completedAt"]) <= _time(events["total"]["startedAt"]), "STALE")
        _subject(tx, env, gate, _join_state(tx, gate, env, decision_ref, opening=True))
        result = dict(subjectRef=sr, finalReview=wires[-1])
        ref = make_ref("Candidate", env["opId"], result, project_ref=env["projectRef"])
        tx.once("evidence", ref, result)
        tx.once("join", sr, dict(candidateRef=ref, reviews=wires, events=events, decision=decision_ref))
        tx.record(env["opId"], env, env["expectedSeq"])
    gate.emit(ref, result)
    return ref


def runDesktop(env, decision_ref, *, gate, execute=None, resolve=None, origins=None):
    """INTEGRATE freezes JoinSubject, REVIEW signs it and returns Candidate.ref.
    Each stage requires a fresh A03 Decision and exactly the active Admission,
    Baseline, Plan, unique Evidence heads, current Resolutions and Resource.
    """
    env = parse_envelope(canonical(env))
    require(env["scope"] == "project", "SCOPE")
    if env["action"] == "INTEGRATE":
        require(not (_refs(env, "JoinSubject") or _refs(env, "Review")), "SCOPE")
        return _freeze(env, decision_ref, gate, execute)
    require(env["action"] == "REVIEW" and callable(resolve) and callable(origins), "SCOPE")
    return _sign(env, decision_ref, gate, resolve, origins)


@lru_cache(maxsize=1)
def _development(base):
    """Recognize the external build workspace and its pinned Git lineage only."""
    require(base == BASE, "SCOPE")
    top = local_roots()["tools"] / "engineering-workflow-core" / "build-a11/iteration"
    require(BASE == top / "src" or BASE.parent in (top / "agents", top / "review"), "SCOPE")
    _dir(BASE)
    gitdir = BASE / ".git"
    _dir(gitdir / "objects")
    require(not any((gitdir / item).exists() for item in
            ("commondir", "objects/info/alternates", "objects/info/http-alternates", "info/grafts")), "SCOPE")
    head = _read(gitdir / "HEAD", lambda p: p.parent == gitdir, metadata=True)
    require(head.strip() == b"ref: refs/heads/ew/u1", "SCOPE")
    roots = local_roots()
    exe = roots["git"] / "cmd/git.exe"
    component = next(c for c in release_lock()["components"] if c["id"] == "git")
    verify_artifact(exe, next(a for a in component["artifacts"] if a["path"] == "cmd/git.exe"))
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run([str(exe), "--no-optional-locks", "--no-replace-objects",
        "--no-lazy-fetch", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
        "merge-base", "--is-ancestor", "ca7409417b4f0c561bf05060722fea5d0d3c41c4", "HEAD"],
        cwd=BASE, env=env, capture_output=True, timeout=10)
    require(result.returncode == 0, "SCOPE")


def _source():
    # Any installation signal rules out the development path, even if a
    # partial uninstall also removed both dependency directories.
    policy = BASE.parent / "policy.json"
    media, deps = BASE / "media", BASE.parent / "deps"
    if not any(os.path.lexists(p) for p in (policy, media, deps, BASE / "deps", BASE.parent / "modules.sha256", BASE / "modules/index.json")):
        _development(BASE)
        return None
    require(media.is_dir() and deps.is_dir(), "MISSING")
    item, _ = bridge_entry.installation(BASE)
    if "supply" in item or os.path.lexists(BASE / "bridge/supply.py") or os.path.lexists(BASE / "distribution/supply-id.json"):
        from bridge import supply
        require("supply" in item and supply.read_id(BASE)["rid"] == item["supply"]["rid"], "STALE")
    _dir(media)
    _dir(deps)
    value = _load(path_in(BASE.parent, "policy.json"))
    _fields(value, "schema excludedNames excludedRoots requiredApproval minimumLevel".split())
    require(value["schema"] == "EW/A1-policy" and type(value["requiredApproval"]) is bool
            and value["minimumLevel"] in ("L1", "L2", "L3") and
            type(value["excludedNames"]) is list and type(value["excludedRoots"]) is list, "SCHEMA")
    for name in value["excludedNames"]:
        require(type(name) is str and name and Path(name).name == name, "SCHEMA")
    for name in value["excludedRoots"]:
        require(type(name) is str and Path(name).is_absolute() and ".." not in Path(name).parts, "SCHEMA")
    return value


def _policy(root, ctl):
    value = _source()
    if value is None:
        return dict(minimumLevel="L1", requiredApproval=False)
    for name in value["excludedNames"]:
        require(all(name.casefold() not in {part.casefold() for part in p.parts}
                    for p in (root, ctl)), "SCOPE")
    for name in value["excludedRoots"]:
        excluded = Path(name)
        require(all(not p.is_relative_to(excluded) and not excluded.is_relative_to(p)
                    for p in (root, ctl)), "SCOPE")
    return value


def _roots():
    installed = _source() is not None
    if installed and os.path.lexists(BASE / "distribution/supply-id.json"):
        from bridge.supply import installed as current_supply
        roots = current_supply(BASE).roots()
    else:
        roots = local_roots()
    packaged = BASE / "media"
    bundle = {k: packaged / k for k in roots} if installed else None
    return roots, bundle


def _runtime():
    roots, bundle = _roots()
    use = bundle or roots
    slot = getattr(roots, "slot", None)
    node = slot.media(BASE, "tools/bin/node.exe") if slot else use["tools"] / "bin/node.exe"
    opa = roots["tools"] / "engineering-workflow-core/deps/opa/opa.exe"
    deps = BASE.parent / "deps" if bundle else opa.parents[1]
    opa = deps / "opa/opa.exe"
    for name, target in (("node", node), ("opa", opa), ("python", Path(sys.executable)),
                         ("git", roots["git"] / "cmd/git.exe")):
        component = next(row for row in release_lock()["components"] if row["id"] == name)
        artifact = next(item for item in component["artifacts"] if Path(item["path"]).name == target.name)
        if name != "opa":
            require(target == (use if artifact["mode"] == "bundle" else roots)[artifact["root"]] /
                    artifact["path"], "SCOPE")
        verify_artifact(target, artifact)
    if slot:
        require(slot.file("python/python.exe") == Path(sys.executable) and sys.flags.isolated
                and sys.flags.no_site and sys.dont_write_bytecode, "IDENTITY")
        slot.file("git/cmd/git.exe")
    os.environ.update(EW_NODE=str(node), EW_DEPS=str(deps), NoDefaultCurrentDirectoryInExePath="1",
                      PATHEXT=".EXE", PATH=os.pathsep.join(
        [str(node.parent), str(roots["git"] / "cmd"), str(Path(sys.executable).parent),
         str(Path(os.environ["SystemRoot"]) / "System32")]))
    if getattr(roots, "slot", None) is not None:
        import shutil
        require(Path(shutil.which("git") or "") == roots["git"] / "cmd/git.exe"
                and Path(shutil.which("node") or "") == node, "IDENTITY")
        for key in ("NODE_OPTIONS", "NODE_PATH", "NODE_COMPILE_CACHE"):
            os.environ.pop(key, None)
    return opa


def _route(name, emit, project=None, actor="controller", artifacts=None):
    lock = release_lock()
    require(name in lock["routes"], "MISSING")
    if artifacts is None:
        roots, bundle = _roots()
        artifacts = verify_artifacts(roots, bundle_roots=bundle, methods=[name],
                                     deps=BASE.parent / 'deps' if bundle else None)
    branch = lock["routes"][name]
    request = dict(requested=name, level="L2", acquisition="offline")
    capability = dict(**branch, requested=name, state="PROVED", conflict=False, artifacts=artifacts)
    op = uuid4().hex
    refs = []
    for kind, key, item in [("Request", op, request), ("Lock", "release", lock),
                            ("Capability", op, capability)]:
        ref = make_ref(kind, key, item, project_ref=project)
        emit(ref, item)
        refs.append(ref)
    env = dict(schema="EW/A1", opId=op, scope="project" if project else "setup",
               action="resolveProvider", actor=actor, epoch=0, expectedSeq=0, inputs=refs)
    if project:
        env.update(projectRef=project)
    return resolveProvider(env, request=request, capability=capability, emit=emit)


def _load(path):
    with path.open("rb") as stream:
        return strict_loads(read_raw(stream))


def _live_file(ctl):
    data = _load(path_in(ctl, "live.json"))
    _fields(data, "source session account observedAt windows stopped authorized".split())
    require(data["source"] == "app.get_usage_limits" and type(data["windows"]) is dict, "SCOPE")
    return data


def _valid_age(live):
    return 0 <= (_time(_utc()) - _time(live["observedAt"])).total_seconds() <= 600


def _event(ctl, key, task, session, *, after=None, status="completed"):
    raw = _load(path_in(ctl, "events/" + ident(key) + ".json"))
    _fields(raw, "source parent task thread turn status startedAt completedAt final".split())
    require(raw["source"] == "app.read_thread" and raw["task"] == task and raw["parent"] == session
            and ident(raw["thread"]) != session and ident(raw["turn"]) and raw["status"] == status
            and _time(raw["startedAt"]) <= _time(raw["completedAt"]) <= _time(_utc()), "SCOPE")
    if after:
        require(_time(raw["startedAt"]) >= _time(after), "STALE")
    return raw


class Desktop:
    """Single-writer App controller. Never accept a grant or command from a request."""

    def __init__(self, root, ctl, *, entry=None):
        self.root, self.ctl = root, ctl
        self.entry = entry
        self.managed = None
        self.preparing = False
        self.ledger = entry.ledger if entry else ctl / "ledger.db"
        self.state_key = entry.key if entry else "desktop"
        require(root.is_absolute() and ctl.is_absolute() and not root.is_relative_to(ctl)
                and not ctl.is_relative_to(root) and not root.drive.startswith("\\\\")
                and not ctl.drive.startswith("\\\\"), "SCOPE")
        self.policy = _policy(root, ctl)
        self.base, self.installed = BASE, "schema" in self.policy
        _dir(ctl)
        owner = self.owner = _load(path_in(ctl, "owner.json"))
        _fields(owner, "source turn session account root goal explicit expires scope budget owners protected".split())
        require(owner["source"] == "app.userMessage" and owner["root"] == str(root)
                and owner["protected"] is False and type(owner["explicit"]) is bool
                and owner["goal"].strip() and not _READ_ONLY.search(owner["goal"])
                and not routeGoal(owner["goal"])["mode"] == "stop"
                and _time(owner["expires"]) > _time(_utc()) and ident(owner["turn"]), "SCOPE")
        require(not self.policy["requiredApproval"] or owner["explicit"], "SCOPE")
        self.actor = ident(owner["session"])
        require(self.actor != ident(owner["account"]), "SCOPE")
        self.live = _live_file(ctl)
        require(self.live["session"] == self.actor and self.live["account"] == owner["account"], "SCOPE")
        self.supply = None
        if entry and "supply" in entry.item:
            from bridge import supply
            self.supply = supply.installed(BASE, account=owner["account"])
        self.run = digest([self.actor, owner["turn"]])
        if entry:
            require(entry.run == self.run and entry.project == digest(_dir(root))
                    and entry.projection["live"] == digest(self.live), "STALE")
            self.parent = entry.projection
        self.raw = ctl / "objects"
        self.cache = {}
        self.work = ctl / "work"
        self.ctx = dict(run=self.run, stopped=self.live["stopped"], session=self.actor,
                        host="app", account=owner["account"], route="NATIVE", projectRef=None)
        self.project = None
        self.store = None
        self.state = {}
        self.control = Store(ctl / "checkpoint.db", self.run)
        self.gate = ActionGate(None, current=self.current, read=self.read, emit=self.emit,
                               opa=None, opa_digest=None, profile={})

    def emit(self, ref, body):
        require(digest(body) == ref["digest"], "STALE")
        key = digest(ref)
        path = self.raw / (key + ".json")
        if path.exists():
            require(self.read(ref) == body, "STALE")
            return
        with path.open("xb") as stream:
            stream.write(canonical(body))
        self.cache[key] = _copy(body)

    def read(self, ref):
        # Immutable content-addressed originals, cached only for this invocation.
        key = digest(ref)
        if self.entry or key not in self.cache:
            path = self.raw / (key + ".json")
            raw = _read(path, lambda p: p == path, metadata=True)
            self.cache[key] = strict_loads(raw)
        body = self.cache[key]
        require(digest(body) == ref["digest"], "STALE")
        return _copy(body)

    def put(self, kind, key, body, *, legacy=False):
        ref = (_legacy(kind, key, body) if legacy else
               make_ref(kind, key, body, project_ref=self.project))
        self.emit(ref, body)
        return ref

    def guard(self):
        if getattr(self, "supply", None):
            self.supply.recheck()
        if self.entry:
            self.entry.recheck()
        else:
            require(self.policy == _policy(self.root, self.ctl), "STALE")
        require(_load(path_in(self.ctl, "owner.json")) == self.owner and
                _time(self.owner["expires"]) > _time(_utc()) and self.live["authorized"] is True, "SCOPE")
        live = _live_file(self.ctl)
        require(live["stopped"] is False and not (self.ctl / "STOP").exists(), "STOPPED")
        require(live == self.live and _valid_age(live), "STALE")

    def current(self, tx, env):
        if env["action"] != "PAUSE":
            self.guard()
            if self.managed is not None and not (env["action"] == "READ" and "query" in self.ctx):
                self.managed.check(tx, env)
        return self.ctx

    def capture(self, emergency=False):
        self.raw.mkdir(exist_ok=True)
        _dir(self.raw)
        probe = dict(schema="EW/A1", scope="setup", opId=uuid4().hex, actor=self.actor,
                     action="probeHost", epoch=0, expectedSeq=0, inputs=[])
        facts = {}
        for name, original in (("account", self.live), ("quota", self.live), ("approval", self.owner)):
            facts[name] = ["PROVED", "app." + name, digest(original)]
        if not emergency:
            primary, peer, stop = [
                _event(self.ctl, k, k, self.actor, status="interrupted" if k == "stop" else "completed")
                for k in ("probe", "peer", "stop")]
            require(all(self.parent["events"][key] == digest(row) for key, row in
                        zip(("probe", "peer", "stop"), (primary, peer, stop))), "STALE")
            require(len({v["thread"] for v in (primary, peer, stop)}) == 3 and
                    _time(primary["completedAt"]) <= _time(peer["startedAt"]) and
                    primary["final"] and peer["final"], "SCOPE")
            for name, row in dict(launch=primary, final=primary, proposal=primary, review=peer,
                                  reconcile=peer, stop=stop).items():
                facts[name] = ["PROVED", "app." + name, digest(row)]
            # This native channel shares the parent identity. No OS boundary is offered.
            for name in ("enforcement", "protectedIdentity", "protectedAudit", "resources", "process"):
                facts[name] = ["UNSUPPORTED", "app.shared", digest([self.run, name, "same-account"])]
            self.probe_digest = digest([primary, peer, stop])
            self.probes = [v["thread"] for v in (primary, peer, stop)]
        raw = dict(host="app", account=self.owner["account"], session=self.actor, actor=self.actor,
                   route="NATIVE", observedAt=self.live["observedAt"], validUntil=self.owner["expires"],
                   quotaSource=self.live["source"], windows=self.live["windows"], facts=facts)
        ref = probeHost(probe, read=lambda: raw, root=self.root, emit=self.emit,
                        copy=None if emergency else self.ctl / "probe")
        self.ctx.update(probe=probe, hostRef=ref)
        self.put("Input", probe["opId"], dict(owner=self.owner, live=self.live, raw=raw))
        return self.read(ref)

    def bind(self, emergency=False, action=None):
        rootid = digest(_dir(self.root))
        self.project = make_ref("Project", rootid, dict(root=rootid))
        path = self.entry.preparation if getattr(self, "preparing", False) else getattr(
            self, "ledger", self.ctl / "ledger.db")
        self.store = Store(path, rootid)
        self.store.verify()
        if getattr(self, "preparing", False):
            require(self.store.seq() <= 1 and not self.store.get("control", ["EW12", "root"]), "UNKNOWN")
        self.state = self.store.get("control", getattr(self, "state_key", "desktop"), {})
        if getattr(self, "entry", None):
            require(self.store.get("control", "desktop") is None and
                    self.store.epoch() == self.parent["epoch"], "STALE")
        if self.state:
            require(self.state["policy"] == digest(self.policy) and
                    self.state["owner"] == digest(self.owner) and
                    self.state["identity"] == _dir(self.ctl), "STALE")
        self.ctx.update(projectRef=self.project, root=str(self.root), integration=str(self.work))
        self.gate.authority = Authority(self.store, self.owner_bytes)
        if emergency:
            return
        opa = getattr(self, "_opa", None) or _runtime()
        self.gate.opa = opa
        self.gate.opa_digest = _hash(opa.read_bytes())
        pins = dict(action="4696259ea25256b54168ff8ad3faf0eac31cb2ad110dbca585507ffe52128b78",
                    dispatch="74243c5268ca18961b978e773991f9c4c08a866d4da95c5d05d33da5ca0a8e23")
        self.gate.profile = {k: dict(path="policy/" + k + ".rego", digest=v) for k, v in pins.items()}
        s = self.state
        self.ctx.update(baseline=s.get("baseline", digest(self.owner)), grant=s.get("grant"),
                        plan=s["planRef"]["digest"] if "planRef" in s else None,
                        lock=digest(release_lock()), admission=s.get("admission"), pending=False,
                        separate=False, policy=dict(review="PASS" if s.get("approved") else "PENDING",
                        isolated=True, budget=True, resourcesFree=True, inputVerified=True, held=False,
                        disputes=[], missing=[], required=[], proofs={}))
        if s:
            require(s["lock"] == self.ctx["lock"] and self.probes == s["probes"], "STALE")
            self.gate.authority.resolve(s["grant"], actor=self.actor, run=self.run,
                                        baseline=s["baseline"], action="READ")
            self.plan = self.read(s["planRef"]) if "planRef" in s else None
            from desktop.extensions import verify_session
            verify_session(self, action, s["method"], *_roots())
            if self.entry:
                require(self.entry.bind(self, s["baseRef"], "LOOKUP") == s["rootRef"], "STALE")

    def save(self):
        self.guard()
        with self.store._tx() as tx:
            self.save_in(tx)

    def save_in(self, tx):
        self.guard()
        for key in ("baseRef", "planRef"):
            if key in self.state:
                self.state.setdefault(key + "Seq", tx.seq + 1)
        tx.put("control", self.state_key, self.state)
        tx.record(uuid4().hex, dict(operation="desktop", run=self.run, digest=digest(self.state)), tx.seq)

    def owner_bytes(self, key):
        self.guard()
        owner = self.owner
        baseline = self.ctx["baseline"] if "baseline" in self.ctx else self.state["baseline"]
        if key != digest([self.run, baseline, digest(owner)]):
            return None
        return canonical(dict(project=self.project["key"], run=self.run, actor=self.actor,
            user=owner["account"], epoch=0, source="host-receipt", receiptId=key,
            phase="audit" if self.preparing else "implement",
            scope=["READ"] if self.preparing else owner["scope"], baseline=baseline,
            roots=[str(self.root)] if self.preparing else [str(self.root), str(self.work)],
            expires=owner["expires"],
            budget=dict(unit="assignment", limit=0 if self.preparing else natural(owner["budget"]))))

    def grant(self, baseline):
        self.ctx["baseline"] = baseline
        key = digest([self.run, baseline, digest(self.owner)])
        recorded = self.store.get("grant", key)
        if recorded is None:
            ref = self.gate.authority.admit(key, self.store.seq())
        else:
            ref = _legacy("Grant", key, recorded)
        self.gate.authority.resolve(ref, actor=self.actor, run=self.run, baseline=baseline, action="READ")
        self.ctx["grant"] = ref
        return ref

    def env(self, action, refs, op=None):
        e = dict(schema="EW/A1", actor=self.actor, opId=op or uuid4().hex, scope="project",
                 projectRef=self.project, action=action, inputs=refs, epoch=self.store.epoch(),
                 expectedSeq=self.store.seq())
        self.ctx.update(request=digest(e))
        return e

    def pair(self, action, refs, cards=(), **extra):
        levels = [self.plan["actionFloors"][k] for k in cards]
        risks = sorted({risk for row in levels for risk in row["risks"]}) or ["engineering"]
        floors = {k: max((row[k] for row in levels), default="L1") for k in FLOORS[1:]}
        floors["projectFloor"] = max(floors["projectFloor"], self.policy["minimumLevel"])
        self.ctx.update(target=refs[0], risks=risks, floors=floors,
                        effect="read" if action in ("READ","PLAN","REVIEW","REPORT","DIAGNOSE") else "copy",
                        **extra)
        if action == "DISPATCH" and not _refs({"inputs": refs}, "Assignment"):
            outgoing = self.state["outgoing"]
            e = self.env(action, refs, op=outgoing["operation"])
            e["expectedSeq"] += 1
            self.ctx.update(request=digest(e))
            outgoing["target"] = dict(targetOpId=e["opId"], requestHash=digest(e))
            self.save()
        else:
            e = self.env(action, refs)
        if self.managed is not None and "query" not in extra:
            self.managed.action(e, cards)
        ref = decideAction(e, gate=self.gate)
        decision = self.read(ref)
        require(decision["result"] == "ALLOW", self.read(decision["assuranceRef"])["reason"])
        return e, ref

    def resources(self, cards):
        keys = sorted({i for k in cards for i in resourceIds(self.plan, k, self.root)})
        return [self.put("Resource", key, {"id": key}) for key in keys]

    def pin(self, manifest):
        channels = self.parent["channels"]
        _fields(channels, ["formal", "draft", "accepted", "errors"])
        values = {k: "absent" if v == "absent" else self.put("Input", k, v)
                  for k, v in channels.items() if v == "absent" or type(v) is dict and v}
        require(values.keys() == channels.keys(), "MISSING")
        value = dict(roots=[str(self.root)], mode="snapshot", manifest=manifest, **values)
        ref = self.put("Resource", digest(value), value)
        return pinProject(*self.pair("READ", [ref]), gate=self.gate)

    def start(self, method="auto"):
        """Prepare under audit-only rights. I01 creates the business ledger."""
        entry = self.entry
        require(self.preparing and not self.state and not (self.root / ".engineering-channel").exists(),
                "CONFLICT")
        require({"READ", "IMPLEMENT"} <= set(self.owner["scope"]), "SCOPE")
        self.grant(self.ctx["baseline"])
        require(self.store.seq() == 1, "STALE")
        from desktop.extensions import verify_session
        artifacts, method_hash = verify_session(self, "start", method, *_roots())
        prepared = entry.opening["prepared"]
        if not prepared:
            provider = _route(method, self.emit, self.project, self.actor, artifacts)
            self.guard()
            first = self.read(self.pin("absent"))
            snapshot = readSnapshot(first["workspace"]["snapshotRef"], self.read, project_ref=self.project)
            manifest = manifestFor(snapshot, owners=self.owner["owners"], branch=first["workspace"]["branch"])
            base = self.pin(manifest)
            actual = self.read(base)
            require(actual["completeness"] == "complete", "MISSING")
            snap = readSnapshot(actual["workspace"]["snapshotRef"], self.read, project_ref=self.project)
            require(snapshot["dirty"] == snap["dirty"], "STALE")
            bridge_entry.check_length(self.ctl, [row["path"] for row in snap["files"]])
            prepared = dict(baseRef=base, providerRef=provider, methodHash=method_hash,
                            probeDigest=self.probe_digest, lock=self.ctx["lock"], grant=self.ctx["grant"])
            entry.save_start(self, prepared=prepared, phase="BINDING")
        else:
            base, provider = prepared["baseRef"], prepared["providerRef"]
            require(prepared["grant"] == self.ctx["grant"] and prepared["lock"] == self.ctx["lock"]
                    and prepared["probeDigest"] == self.probe_digest and prepared["methodHash"] == method_hash
                    and self.read(provider)["requested"] == method, "STALE")
            actual = verifyBaseline(self.root, base, read=self.read, fresh=True)
            snap = readSnapshot(actual["workspace"]["snapshotRef"], self.read, project_ref=self.project)
        if entry.phase in ("PENDING", "ACTIVATING"):
            # Use the already committed head. A pending row alone cannot create
            # an anchor and never enables another BIND.
            self.preparing = False
            self.bind(emergency=True)
            require(not self.state and entry.anchor, "PENDING")
            operation = "RECOVER" if entry.phase == "PENDING" else "LOOKUP"
            root_ref = entry.bind(self, base, operation)
            require(root_ref == entry.anchor, "STALE")
        else:
            root_ref = entry.bind(self, base, "BIND")
            self.preparing = False
        self.bind(action="start")
        require(not self.state, "CONFLICT")
        self.grant(base["digest"])
        route = routeGoal(self.owner["goal"], mode="implement", authority=self.gate.authority,
                          grant_ref=self.ctx["grant"], root=self.root, context=dict(actor=self.actor,
                          run=self.run, baseline=self.ctx["baseline"]))
        require(route["mode"] == "implement", "SCOPE")
        TicketOffice(self.store, None).open_pool(self.run, "assignment", self.owner["budget"], 0,
                                                self.owner["expires"])
        if entry.opening["work"] is None:
            require(not os.path.lexists(self.work), "UNKNOWN")
            stage = self.ctl / "new-work"
            stage.mkdir()
            entry.save_start(self, work=_dir(stage), phase="ACTIVATING")
        if not os.path.lexists(self.work):
            stage = self.ctl / "new-work"
            require(_dir(stage) == entry.opening["work"] and not any(stage.iterdir()), "IDENTITY")
            stage.rename(self.work)
        require(_dir(self.work) == entry.opening["work"] and not any(self.work.iterdir()), "STALE")
        self.state = dict(rootRef=root_ref, policy=digest(self.policy), method=method, methodHash=method_hash,
                          baseRef=base, providerRef=provider, grant=self.ctx["grant"], baseline=base["digest"],
                          owner=digest(self.owner), identity=_dir(self.ctl), lock=self.ctx["lock"],
                          initialHost=self.ctx["compatibilityRef"], probeDigest=self.probe_digest,
                          workIdentity=_dir(self.work), probes=self.probes, at=_utc(), approved=False,
                          reviews={}, actors=self.probes.copy(), cards={}, batches={}, incidents={})
        self.state["scans"] = self.scans(snap)
        verifyBaseline(self.root, base, read=self.read, fresh=True)
        self.save()
        return dict(baseRef=base, providerRef=provider, tree=actual["workspace"]["tree"],
                    scans=self.state["scans"], goal=self.owner["goal"], rootRef=root_ref, next="prepare")

    def scans(self, snapshot):
        from desktop.extensions import scans
        return scans(BASE, self.root, snapshot)

    def observer(self, argv, expected):
        require(type(argv) is list and len(argv) == 4 and argv[:3] == [sys.executable, "-I", "-B"],
                "SCOPE")
        script = Path(argv[3])
        require(script.parent == self.ctl / "observers" and script.suffix == ".py" and
                script == path_in(self.ctl, "observers/" + script.name) and
                _hash(script.read_bytes()) == expected, "STALE")

    def execute(self, job):
        self.guard()
        self.observer(job["argv"], job["programDigest"])
        # Use a private host observer outside both author and integrated copies.
        # Its input contains selectors and stimuli only. No reference answers.
        payload = {k: job[k] for k in ("card", "required", "selectors", "inputs")}
        log = path_in(self.ctl, "runs/" + digest(job))
        log.mkdir(parents=True)
        env = {k: os.environ[k] for k in ("SystemRoot", "PATH", "WINDIR", "EW_NODE") if k in os.environ}
        env.update(TEMP=str(log), TMP=str(log))
        start = time.monotonic()
        paths = [log / name for name in ("stdout", "stderr")]
        with paths[0].open("xb") as out, paths[1].open("xb") as err:
            self.guard()
            if getattr(self, "supply", None):
                require(Path(sys.executable) == self.supply.file("python/python.exe")
                        and env["EW_NODE"] == str(self.supply.media(self.base, "tools/bin/node.exe")), "IDENTITY")
            if self.managed:
                self.managed.fence(self.managed.stage, self.managed.request_cards)
            with subprocess.Popen(job["argv"], cwd=job["root"], env=env, stdin=subprocess.PIPE,
                                  stdout=out, stderr=err, shell=False) as child:
                try:
                    child.stdin.write(canonical(payload))
                    child.stdin.close()
                    while child.poll() is None:
                        self.guard()
                        require(time.monotonic()-start < 170 and
                                all(p.stat().st_size < MAX_BYTES for p in paths), "UNKNOWN")
                        time.sleep(.05)
                finally:
                    if child.poll() is None:
                        subprocess.run([str(Path(os.environ["SystemRoot"])/"System32/taskkill.exe"),
                                        "/PID", str(child.pid), "/T", "/F"], capture_output=True, timeout=5)
                        child.kill()
        self.guard()
        self.observer(job["argv"], job["programDigest"])
        require(all(p.stat().st_size < MAX_BYTES for p in paths), "UNKNOWN")
        try:
            cases = _load(paths[0])
        except ValueError:
            cases = []
        if not isinstance(cases, list):
            cases = []
        return dict(jobDigest=digest(job), exitCode=child.returncode, stdout=_hash(paths[0].read_bytes()),
                    stderr=_hash(paths[1].read_bytes()), complete=bool(cases), count=len(cases), cases=cases)

    def register(self, target, boundary, key, first):
        scope = self.put("ReviewScope", key, boundary, legacy=True)
        self.state["reviews"][target] = dict(scope=scope, first=first, wires=[], previous=[], at=_utc())
        return self.pending(target)

    def pending(self, target):
        item = self.state["reviews"][target]
        scope = self.read(item["scope"])
        extra = {}
        if target == "plan" and "frozen" in self.state:
            extra = dict(frozen=self.state["frozen"], criteria=self.state["criteriaReview"])
        return dict(target=target, candidate=scope["candidate"], objects=scope["objects"], **extra,
                    requiredInputs=scope["requiredInputs"], reviewed=item["previous"],
                    lens="total" if item["previous"] else item["first"])

    def compile(self, event, goal=None, proposal=None):
        s = self.state
        if "planRef" in s:
            require(s["boundState"] == "PLAN_FROZEN" and event == s["catalogEvent"]
                    and goal is None and proposal is None, "STALE")
            info = self.managed.inspect_bound()
            if not info["conditions"]["investigate"]:
                info = self.managed.advance()
            return self.plan_result(info)
        require(goal["text"] == self.owner["goal"], "STALE")
        self.gate.authority.resolve(s["grant"], actor=self.actor, run=self.run,
                                    baseline=s["baseline"], action="PLAN")
        source = _event(self.ctl, event, "catalogue", self.actor, after=s["at"])
        original = source["final"]
        oracle, checks = original["oracle"], original["checks"]
        require(source["thread"] == oracle["reviewer"] and source["thread"] not in s["actors"] and
                all(oracle[k] == v for k, v in s["scans"].items()) and
                proposal["cards"].keys() == checks.keys(), "SCOPE")
        for k, card in proposal["cards"].items():
            require(card["owner"] not in (self.actor, self.owner["account"]), "SCOPE")
        require(not proposal["excluded"], "SCOPE")  # No project file may approve a deferral.
        name = uuid4().hex
        oracle_ref = self.put("Oracle", name, oracle)
        refs = [s["baseRef"], s["providerRef"], self.put("Goal", name, goal), oracle_ref,
                self.put("Request", name, proposal)]
        env = self.env("compilePlan", refs, op=name)
        plan_ref = compilePlan(env, read=self.read, emit=self.emit,
                               read_oracle=lambda r: oracle if r == oracle_ref else None)
        self.plan = self.read(plan_ref)
        bridge_entry.check_length(self.ctl, [p for row in self.plan["cards"].values() for p in row["writes"]])
        require(all(row["projectFloor"] in ("L1", "L2", "L3") and
                    row["projectFloor"] >= self.policy["minimumLevel"]
                    for row in self.plan["actionFloors"].values()), "SCOPE")
        self.guard()
        s["actors"].append(source["thread"])
        s.update(planRef=plan_ref, catalogue=self.put("Input", name, source), catalogEvent=event, planEvents={},
                 admission=dict(planRef=plan_ref, compileEnv=env, user=self.owner["account"],
                 explicit=self.owner["explicit"], reviewRefs=[], approvalRef=None))
        self.register("plan", gates.reviewScope(env, plan_ref, self.plan), name, "design")
        return self.plan_result(self.managed.advance(freeze=True))

    def plan_result(self, info):
        result = dict(planRef=self.state["planRef"], cards=self.plan["cards"], **self.progress(info))
        if self.state["boundState"] == "DESIGN_REVIEW":
            result["review"] = self.pending("plan")
        return result

    def _report(self, target, key):
        s = self.state
        item, request = s["reviews"][target], self.pending(target)
        lens = request["lens"]
        original = _event(self.ctl, key, lens, self.actor, after=item["at"])
        reply = original["final"]
        require(self.managed.event(key) == original, "STALE")
        if target == "plan":
            require(reply["frozen"] == s["frozen"] and reply["criteria"] == s["criteriaReview"], "STALE")
            s["planEvents"][lens] = key
        thread = original["thread"]
        require(thread not in s["actors"] and thread != self.owner["account"] and
                all(thread != c["owner"] for c in self.plan["cards"].values()), "SCOPE")
        require(len(item["previous"]) < 2 and reply["result"] == "PASS" and
                reply["candidate"] == request["candidate"] and reply["lens"] == lens and
                reply["inputs"] == request["requiredInputs"] and reply["reviewed"] == request["reviewed"]
                and set(request["objects"]) == reply["findings"].keys(), "STALE")
        scope = item["scope"]
        checks = []
        for obj in request["objects"]:
            row = reply["findings"][obj]
            _fields(row, ["source", "expected", "actual"])
            require(all(row.values()), "MISSING")
            finding = dict(key=obj, actor=thread, scope=scope, result="PASS",
                sourceRef=self.put("Source", obj, row["source"], legacy=True),
                expected=self.put("Oracle", obj, row["expected"], legacy=True),
                actual=self.put("Evidence", obj, row["actual"], legacy=True))
            raw = dict(finding, candidate=reply["candidate"], lens=lens, thread=thread, verdict="PASS",
                       original=self.put("Input", key, original))
            checks.append(dict(finding, rawRef=self.put("Raw", obj, raw, legacy=True)))
        body = dict(candidate=reply["candidate"], actor=thread, scope=scope, result="PASS",
                    lens=lens, findings=checks)
        internal = self.put("Review", lens, body, legacy=True)
        meta = dict(actor=thread, thread=thread, reportRef=internal, scope=scope,
                    candidate=body["candidate"], freshContext=True, contributed=False,
                    inputs=reply["inputs"], openBlockers=[], reviewed=reply["reviewed"],
                    startedAt=original["startedAt"], completedAt=original["completedAt"])
        item["wires"].append(self.put("Review", lens, body))
        item["previous"].append(internal)
        item["at"] = original["completedAt"]
        s.setdefault("origins", {})[digest(internal)] = dict(meta=meta, event=key, sha=digest(original))
        s["actors"].append(thread)
        return item["wires"]

    def origins(self, actor, ref):
        origin = self.state["origins"][digest(ref)]
        original = _event(self.ctl, origin["event"], ref["key"], self.actor)
        require(original["thread"] == actor and digest(original) == origin["sha"], "STALE")
        return origin["meta"]

    def admit(self):
        s = self.state
        control = s["admission"]
        control["reviewRefs"] = s["reviews"]["plan"]["wires"]
        refs = [self.put("Resource", "plan", {"id": digest(s["planRef"])}),
                s["baseRef"], s["planRef"], *control["reviewRefs"]]
        if control["approvalRef"]:
            refs.append(control["approvalRef"])
        s["admissionRef"] = gates.admitPlan(*self.pair("REVIEW", refs), gate=self.gate,
                                             resolve=self.read, origins=self.origins)
        result = self.read(s["admissionRef"])["state"]
        s["approved"] = False
        s["pendingApproval"] = s.get("userEvent", control["reviewRefs"][-1])
        if result == "WAIT_APPROVAL":
            s["waitingAt"] = _utc()
        self.save()
        return self.complete_admission()

    def complete_admission(self):
        s = self.state
        require(s.get("pendingApproval") and self.store.get("approval", ["EW11", self.run])
                == s["admissionRef"], "PENDING")
        result = self.read(s["admissionRef"])["state"]
        self.managed.advance(s["pendingApproval"])
        return dict(state=result, admissionRef=s["admissionRef"], **self.progress(),
                    bound=s["bound"], scope=self.managed.scope_ref, waiting=s.get("waiting"))

    def approve(self):
        s = self.state
        require(s["admission"]["explicit"] and not s["approved"] and
                self.read(s["admissionRef"])["state"] == "WAIT_APPROVAL", "SCOPE")
        event = _load(path_in(self.ctl, "approval.json"))
        _fields(event, "source session account turn at decision planRef waitingRef scope frozen waiting".split())
        require(digest(event) == self.parent["approval"] and event["waiting"] == s["waiting"]
                and event["scope"] == self.managed.scope_ref and event["frozen"] == s["frozen"]
                and s["boundState"] == "WAIT_APPROVAL", "STALE")
        ident(event["turn"])
        require(event["source"] == "app.userMessage" and event["session"] == self.actor and
                event["account"] == self.owner["account"] and event["turn"] != self.owner["turn"]
                and event["decision"] == "APPROVE" and event["planRef"] == s["planRef"] and
                event["waitingRef"] == s["admissionRef"] and
                _time(s["waitingAt"]) <= _time(event["at"]) <= _time(_utc()), "SCOPE")
        approval = dict(source="host-receipt", user=self.owner["account"], decision="APPROVE",
                        phase="implement", waitingRef=s["admissionRef"], grantOrigin=s["grant"],
                        epoch=self.store.epoch(), run=self.run, planRef=s["planRef"],
                        floorDigest=digest(self.plan["actionFloors"]))
        s["admission"]["approvalRef"] = self.put("Approval", digest(event), approval)
        s["userEvent"] = self.put("Input", digest(event), event)
        return self.admit()

    def accepted(self):
        s = self.state
        return {k: r for k in self.plan["cards"] if
                (r := self.store.get("delivery", ["EW11.pass", digest(s["admissionRef"]), k]))}

    def batch_work(self, batch, members):
        """Read A10 ownership before suggesting a test. A batch name survives repairs."""
        s, project = self.state, self.project
        adm = s["admissionRef"]
        assignments = {k: s["cards"][k]["assignment"] for k in members}
        deltas = {k: s["cards"][k]["delta"] for k in members}
        previous = s["batches"].get(batch)
        token = digest([adm, batch, assignments])
        with self.store._tx() as tx:
            # A10 commits this index before Desktop can persist its projection.
            # A lost response must never be treated as a new attempt.
            current = tx.get("evidence", ["EW11.collect", token])
            if current and (not previous or current != previous.get("snapshot")):
                return "reconcile"
            prior_ops = {}
            for k, ref in assignments.items():
                a = readAssignment(tx, ref, gate=self.gate)
                d = readDelta(tx, deltas[k], gate=self.gate)
                row, op = s["cards"][k], a["operationId"]
                require(a["card"] == k and a["receiptBatchId"] == batch
                        and a["admissionRef"] == d["admissionRef"] == adm
                        and row["target"]["targetOpId"] == op and a["attempt"] == row["attempt"]
                        and tx.get("attempt", ["EW11.attempt", self.run, k]) == dict(
                            attempt=a["attempt"], operationId=op)
                        and tx.get("evidence", ["EW11.assignment", op]) == ref
                        and tx.get("delivery", ["EW11.delta", ref]) == deltas[k]
                        and d["assignmentRef"] == ref, "STALE")
                if a["attempt"] > 1:
                    work = incidentWork(tx, adm, k)
                    require(not work["held"], "PENDING")
                    prior_ops[k] = work["reopen"]
            # Same gate as A10, including receipt matching for every
            # intersecting A12 decision and its actual CONSUME sequence.
            proofs._repair_gate(tx, project, adm, assignments, deltas, None)
            if not previous:
                return "test"
            ref = previous["snapshot"]
            snap = proofs._read(tx, ref, "Snapshot", project)
            require(snap["receiptBatchId"] == batch and
                    snap["assignments"].keys() == snap["deltaRefs"].keys() == assignments.keys(), "STALE")
            op = tx.get("evidence", ["EW11.test", ref])
            tested = tx.get("evidence", ["EW11.tested", ref])
            failure = tx.get("first", ["EW11.test", ref])
            if tested:
                subject = proofs._read(tx, tested, "EvidenceSubject", project)
                require(not failure and previous.get("tested", tested) == tested
                        and subject["snapshot"] == ref and subject["operationId"] == op
                        and subject["assignments"] == snap["assignments"]
                        and subject["deltaRefs"] == snap["deltaRefs"], "STALE")
            elif failure:
                captured = tx.get("first", ["EW11.captured", ref])
                if not captured or "tested" in previous:
                    return "reconcile"
                incident = proofs._read(tx, captured, "Incident", project)
                require(incident["snapshot"] == failure["job"]["snapshot"] == ref
                        and incident["actual"] == digest(failure) and failure["job"]["operationId"] == op
                        and incident["origin"] == snap["assignments"][failure["job"]["card"]], "STALE")
            else:
                return "reconcile"
            if current:
                require(snap["assignments"] == assignments and snap["deltaRefs"] == deltas, "STALE")
                if not tested or tested != previous.get("tested"):
                    return "reconcile"
                proofs._repair_gate(tx, project, adm, assignments, deltas, ref)
                review = s["reviews"].get("batch." + batch)
                if (not review or tx.get("evidence", ["EW11.seal", tested])
                        or self.read(review["scope"]) != proofs.reviewScope(subject)):
                    return "reconcile"
                return "review"
            # Only a known completed/captured previous attempt linked by A12
            # may yield to the replacement. Unknown or mixed cohorts stay held.
            for k, old in snap["assignments"].items():
                a = proofs._read(tx, old, "Assignment", project)
                d = proofs._read(tx, snap["deltaRefs"][k], "Delta", project)
                require(a["admissionRef"] == d["admissionRef"] == adm and d["assignmentRef"] == old
                        and a["card"] == k and a["receiptBatchId"] == batch
                        and a["operationId"] == prior_ops[k]
                        and a["attempt"] + 1 == s["cards"][k]["attempt"], "STALE")
            return "test"

    def progress(self, info=None):
        """Select next work for the existing App parent. Never submit from a read."""
        s = self.state
        if not s.get("bound"):
            return dict(ready=self.available(), work=[])
        if info is None:
            info = self.managed.ready() if s["approved"] else self.managed.inspect_bound()
        c = info["conditions"]
        work, needs = [], []
        result = dict(ready=info.get("ready", []), work=work, needs=needs,
                      conditions=c, held=info.get("held", []), reopen=info.get("reopen", []))
        if not s["approved"]:
            if c["investigate"]:
                return result
            if s["boundState"] == "PLAN_FROZEN":
                work.append(dict(action="plan", event=s["catalogEvent"]))
            elif s["boundState"] == "WAIT_APPROVAL":
                needs.append(dict(action="approve", waiting=s["waiting"]))
            else:
                work.append(dict(action="review", target="plan", lens=self.pending("plan")["lens"]))
            return result
        blocked = c["blocked"]
        for card, wait in sorted(info.get("leaseWait", {}).items()):
            needs.append(dict(action="recheck", card=card, **wait))
        scope = self.owner["scope"]
        def allowed(stage, members):
            return set(members).isdisjoint(blocked[stage]) and set(members).isdisjoint(
                [*self.parent["held"], *self.parent["changed"]])

        # Preserve any known operation and let the parent supply its original
        # event. Work in flight does not suppress another independent task.
        slots = 2
        for card, row in sorted(s["cards"].items()):
            if "event" not in row:
                slots -= 1
                op = row["target"]["targetOpId"]
                if self.parent["deliveries"][op]["state"] == "COMPLETED":
                    if "WRITE" in scope and allowed("WRITE", [card]):
                        work.append(dict(action="collect", card=card, operation=op))
                else:
                    needs.append(dict(action="query", card=card, operation=op))
        reviews = set()
        for batch, members in sorted(self.plan["receiptBatches"].items()):
            if not all("delta" in s["cards"].get(k, {}) and not s["cards"][k].get("settled") for k in members):
                continue
            try:
                action = self.batch_work(batch, members)
            except (KeyError, TypeError, ValueError, OSError) as exc:
                if str(exc) in ("REVOKED", "STOPPED"):
                    raise
                action = "reconcile"
            if action == "review":
                reviews.add("batch." + batch)
            elif action == "reconcile":
                needs.append(dict(action="reconcile", batch=batch))
            elif "TEST" in scope and allowed("TEST", members):
                work.append(dict(action="test", batch=batch))
        for name, task in sorted(s["reviews"].items()):
            if (name != "join" and name not in reviews) or len(task["wires"]) == 2:
                continue
            signing = name == "join"
            members = self.plan["cards"] if signing else self.plan["receiptBatches"][name[6:]]
            if "REVIEW" in scope and allowed("SIGN" if signing else "REVIEW", members):
                work.append(dict(action="review", target=name, lens=self.pending(name)["lens"]))
        if slots > 0 and {"DISPATCH", "IMPLEMENT", "WRITE"} <= set(scope):
            report = self.managed.report()
            holders = set(info["leaseHolders"])
            for card in result["ready"]:
                quote = self.parent.get("costs", {}).get(card)
                attempt = s["cards"].get(card, {}).get("attempt", 0) + 1
                if not self.managed.quoted(card, attempt, quote, report):
                    needs.append(dict(action="estimate", card=card, attempt=attempt))
                    continue
                # Ready lists individual choices. A second suggested dispatch
                # must also fit the first lease and the current outstanding set.
                if not self.managed.catalogue.releases.possible(holders | {card}, info["verified"]):
                    continue
                holders.add(card)
                work.append(dict(action="dispatch", card=card))
                slots -= 1
                if not slots:
                    break
        if (info["verified"].keys() == self.plan["cards"].keys() and "subjectRef" not in s
                and "INTEGRATE" in scope and allowed("INTEGRATE", self.plan["cards"])):
            work.append(dict(action="integrate"))
        return result

    def available(self):
        s = self.state
        if not s["approved"] or s.get("pendingApproval"):
            return []
        if self.managed is not None:
            return self.managed.ready()["ready"]
        busy = [k for k, v in s["cards"].items() if not v.get("settled")]
        passed = self.accepted()
        with self.store._tx() as tx:
            options = ready(self.plan, passed, busy=busy)
            return [k for k in options if k not in incidentWork(tx, s["admissionRef"], k)["held"]]

    def checkpoint(self):
        if self.store:
            env = self.env("PAUSE", [])
        else:
            env = dict(schema="EW/A1", opId=uuid4().hex, scope="setup", action="PAUSE",
                       actor=self.actor, epoch=0, expectedSeq=0, inputs=[])
            self.ctx["request"] = digest(env)
        ref = reconcileCheckpoint(env, gate=self.gate, control=self.control)
        return dict(checkpointRef=ref, checkpoint=self.control.get("evidence", ref))

    def work_pair(self, card, request, *, assignment=None, write=False):
        s = self.state
        owner = self.plan["cards"][card]["owner"]
        with self.store._tx() as tx:
            work = incidentWork(tx, s["admissionRef"], card)
        work.update(parent=str(self.work), actorRef=self.put("Actor", owner, dict(id=owner, eligible=True)),
                    busy=[k for k, v in s["cards"].items() if k != card and not v.get("settled")])
        refs = [*self.resources([card]), s["admissionRef"], s["baseRef"]]
        if assignment:
            refs.append(assignment)
        if "resolutionRef" in work:
            refs.append(work["resolutionRef"])
        if write:
            work["proposalDigest"] = digest(request)
        refs.append(self.put("Request", uuid4().hex, request))
        return self.pair("WRITE" if write else "DISPATCH", refs, [card], work=work)

    def dispatch(self, card):
        s = self.state
        require(card in self.available(), "SCOPE")
        item = self.plan["cards"][card]
        previous = s["cards"].get(card)
        require(sum("event" not in row for row in s["cards"].values()) < 2, "CONFLICT")
        request = dict(state="RESERVED", card=card, attempt=previous["attempt"] + 1 if previous else 1,
                       author=item["owner"], pool=self.run, cost=1)
        self.managed.reserve(card, request, self.resources([card])[0])
        pair = self.work_pair(card, request)
        assignment = issueWork(*pair, gate=self.gate)
        target = dict(targetOpId=pair[0]["opId"], requestHash=digest(pair[0]))
        require(target == s["outgoing"]["target"], "STALE")
        s["outgoing"].update(assignment=assignment, at=_utc())
        self.save()
        intents = []
        send_pair = self.work_pair(card, dict(state="SENT", **target), assignment=assignment)
        issueWork(*send_pair, gate=self.gate, send=intents.append)
        require(len(intents) == 1, "UNKNOWN")
        cost = s.pop("outgoing")
        row = dict(assignment=assignment, target=target, attempt=request["attempt"], at=_utc(), cost=cost)
        if previous:
            row["authorThread"] = self.read(previous["original"])["thread"]
        s["cards"][card] = row
        self.save()
        return dict(intents[0], attempt=row["attempt"], receiptBatchId=item["receiptBatchId"],
                    reservation=cost["reservation"]["refs"][0],
                    instruction=self.owner["goal"], card=item, authorThread=row.get("authorThread"))

    def collect(self, card, event):
        row = self.state["cards"][card]
        require("event" not in row, "CONFLICT")
        item = self.plan["cards"][card]
        original = _event(self.ctl, event, item["owner"], self.actor, after=row["at"])
        require(self.managed.event(event) == original, "STALE")
        self.managed.confirm_delivery(row, original)
        self.managed.require_action("WRITE")
        self.managed.check_before_collection(card)
        reply = original["final"]
        if row.get("authorThread"):
            require(original["thread"] == row["authorThread"], "SCOPE")
        else:
            require(original["thread"] not in self.state["actors"], "SCOPE")
        require(reply["operationId"] == row["target"]["targetOpId"] and
                reply["selfTest"].strip() and reply["content"].strip() and reply["unverified"] == [], "SCOPE")
        assignment = row["assignment"]
        proposal = collectProposal(assignment, gate=self.gate)
        require(reply["files"] == {change["path"]: change["after"] for change in proposal["files"]},
                "STALE")
        delta = applyProposal(*self.work_pair(card, proposal, assignment=assignment, write=True),
                              gate=self.gate)
        row.update(event=event, original=self.put("Input", event, original), delta=delta)
        if original["thread"] not in self.state["actors"]:
            self.state["actors"].append(original["thread"])
        self.save()
        return dict(deltaRef=delta, assignmentRef=assignment, batch=item["receiptBatchId"])

    def final(self, assignment):
        a = self.read(assignment)
        row = self.state["cards"][a["card"]]
        owner = self.plan["cards"][a["card"]]["owner"]
        raw = _event(self.ctl, row["event"], owner, self.actor, after=row["at"])
        require(raw == self.read(row["original"]) and row["assignment"] == assignment, "STALE")
        event = raw["final"]
        sent = self.store.get("evidence", ["EW11.sent", a["operationId"]])
        return dict(assignmentRef=assignment, sentRef=sent["sentRef"], operationId=a["operationId"],
                    route="NATIVE", event="FINAL", actor=owner, thread=raw["thread"],
                    startedAt=raw["startedAt"], completedAt=raw["completedAt"],
                    proposalDigest=self.read(row["delta"])["proposalDigest"], selfTest=event["selfTest"],
                    unverified=event["unverified"], content=event["content"])

    def oracle(self, card, obligation):
        source = self.read(self.state["catalogue"])
        check = source["final"]["checks"][card]
        return dict(card=card, oracleRef=obligation["oracleRef"], actor=source["thread"],
                    argv=obligation["argv"], **check)

    def batch_pair(self, batch, refs, action="TEST"):
        s = self.state
        members = self.plan["receiptBatches"][batch]
        return self.pair(action, [*self.resources(members), s["admissionRef"], s["baseRef"], *refs], members)

    def test(self, batch):
        s = self.state
        members = self.plan["receiptBatches"][batch]
        rows = [s["cards"][k] for k in members]
        require(all("delta" in row and not row.get("settled") for row in rows), "MISSING")
        refs = [row[key] for key in ("assignment", "delta") for row in rows]
        # A10 calls final under its own transaction. Read the immutable SENT refs first.
        events = {digest(row["assignment"]): self.final(row["assignment"]) for row in rows}
        snap = proofs.collectBatch(*self.batch_pair(batch, refs), gate=self.gate,
                                   final=lambda r: events[digest(r)], oracle=self.oracle)
        s["batches"][batch] = dict(snapshot=snap)
        self.save()
        tested = proofs.testBatch(*self.batch_pair(batch, [snap]), gate=self.gate, execute=self.execute)
        s["batches"][batch]["tested"] = tested
        subject = self.read(tested)
        pending = self.register("batch." + batch, proofs.reviewScope(subject), subject["operationId"], "code")
        self.save()
        return dict(subjectRef=tested, review=pending, snapshotRef=snap)

    def settle(self, card):
        row = self.state["cards"][card]
        event = self.final(row["assignment"])
        receipt = self.put("Receipt", row["target"]["targetOpId"], dict(**row["target"],
            host="app", account=self.owner["account"], session=self.actor, route="NATIVE", actual=1,
            disposition="confirmed", evidence=digest(event)))
        for state in ("CONFIRMED", "SETTLED"):
            request = dict(state=state, **row["target"])
            if state == "SETTLED":
                request.update(actual=1, disposition="confirmed")
            refs = [*self.resources([card]), self.state["baseRef"], receipt,
                    self.put("Request", uuid4().hex, request)]
            commitTransition(*self.pair("CLOSE", refs, [card], receipt=receipt), gate=self.gate)
        row["settled"] = True
        self.managed.close_cost(card)

    def review(self, target, event):
        s = self.state
        if target == "plan":
            require(s["boundState"] in ("DESIGN_REVIEW", "TOTAL_REVIEW"), "PENDING")
            require(not self.managed.inspect_bound()["conditions"]["investigate"], "MISSING")
        elif target.startswith("batch.") or target == "join":
            self.managed.inspect_bound()
            members = self.plan["cards"] if target == "join" else self.plan["receiptBatches"][target[6:]]
            self.managed.fence("SIGN" if target == "join" else "REVIEW", members)
        reports = self._report(target, event)
        if len(reports) == 1:
            if target == "plan":
                self.managed.advance(reports[0])
            else:
                self.save()
            return dict(review=self.pending(target))
        if target == "plan":
            return self.admit()
        if target.startswith("batch."):
            batch = target[6:]
            current = s["batches"][batch]
            proof = proofs.sealBatch(*self.batch_pair(batch, [current["tested"], *reports], "REVIEW"),
                                     gate=self.gate, resolve=self.read, origins=self.origins)
            current["proof"] = proof
            for card in self.plan["receiptBatches"][batch]:
                self.settle(card)
            self.save()
            return dict(evidenceRef=proof, **self.progress())
        require(target == "join", "SCOPE")
        ref = runDesktop(*self.join_pair("REVIEW", [s["subjectRef"], *reports]),
                         gate=self.gate, resolve=self.read, origins=self.origins)
        s["candidateRef"] = ref
        self.save()
        info = self.managed.inspect_bound()
        if info["conditions"]["blocked"]["DELIVER"]:
            return self.progress()
        self.managed.fence("DELIVER", self.plan["cards"])
        return dict(candidateRef=ref, **self.read(ref))

    def join_pair(self, action, additional):
        s = self.state
        accepted = self.accepted()
        require(accepted and accepted.keys() == self.plan["cards"].keys(), "MISSING")
        with self.store._tx() as tx:
            resolutions = readResolutions(tx, s["admissionRef"])
        ordered = {digest(r): r for r in accepted.values()}
        resource = self.put("Resource", "integration", dict(id=digest([self.project, "integration"])))
        refs = [resource, s["baseRef"], s["admissionRef"], s["planRef"],
                *[ordered[k] for k in sorted(ordered)], *resolutions, *additional]
        return self.pair(action, refs, accepted)

    def integrate(self):
        s = self.state
        ref = runDesktop(*self.join_pair("INTEGRATE", []), gate=self.gate, execute=self.execute)
        s["subjectRef"] = ref
        body = self.read(ref)
        frozen = self.store.get("evidence", ["EW11.frozen", ref])
        pending = self.register("join", finalScope(ref, body, frozen["excluded"]), frozen["op"], "entry")
        self.save()
        return dict(subjectRef=ref, mergedTree=body["mergedTree"], review=pending)

    def status(self):
        s = self.state
        result = dict(run=self.run, baseRef=s["baseRef"], approved=s["approved"], **self.progress(),
                      pending=[self.pending(k) for k, v in s["reviews"].items() if len(v["wires"]) < 2],
                      operations={k: v["target"] for k, v in s["cards"].items()})
        if self.managed:
            result.update(cost=self.managed.report(), journal=s["journal"], binding=s["binding"],
                          bound=s.get("bound"), frozen=s.get("frozen"))
        if "subjectRef" in s:
            env, decision = self.join_pair("READ", [s["subjectRef"]])
            with self.store._tx() as tx:
                state = _join_state(tx, self.gate, env, decision, opening=True)
                ref, body, _ = _subject(tx, env, self.gate, state)
                result.update(subjectRef=ref, mergedTree=body["mergedTree"])
                if "candidateRef" in s:
                    candidate = s["candidateRef"]
                    require(tx.get("join", ref)["candidateRef"] == candidate and
                            tx.get("evidence", candidate) == self.read(candidate), "STALE")
                    if not result["conditions"]["blocked"]["DELIVER"]:
                        self.managed.fence("DELIVER", self.plan["cards"], tx)
                        result["candidateRef"] = candidate
        return result


    def resume(self, card):
        previous = self.control.get("recovery", ["latest", self.project, self.run])
        require(previous, "MISSING")
        refs = [*self.resources([card]), self.state["baseRef"], self.state["admissionRef"], previous]
        pair = self.pair("READ", refs, [card], resumeCard=card)
        ref = reconcileCheckpoint(*pair, gate=self.gate, control=self.control)
        return dict(checkpointRef=ref, checkpoint=self.control.get("evidence", ref))

    def query(self, card):
        cost = self.state.get("outgoing")
        if cost and cost["card"] == card:
            if not self.store.get("evidence", ["EW11", cost["operation"]]):
                return dict(state="RECONCILING", operation=cost["operation"], cost=cost,
                            next="QUERY", intent=None)
            row = cost
        else:
            row = self.state["cards"][card]
        refs = [*self.resources([card]), self.state["baseRef"],
                self.put("Request", uuid4().hex, dict(state="QUERY", **row["target"]))]
        op = queryOriginal(*self.pair("READ", refs, [card], query=row["target"]), gate=self.gate)
        return dict(operationRef=op, state=self.store.get("evidence", op)["state"], target=row["target"])

    def pending_incident(self, card, original, event, parent):
        """Bind the host originals. A12 verifies them before and after settlement."""
        s = self.state
        batch = self.plan["cards"][card]["receiptBatchId"]
        origin = s["cards"][card]["assignment"]
        previous = s["incidents"][parent]["resolution"] if parent is not None else None
        candidate = s["batches"][batch]
        pending = {}
        for key in self.plan["receiptBatches"][batch]:
            row = s["cards"][key]
            pending[key] = dict(final=self.final(row["assignment"]), target=row["target"],
                                settled=row.get("settled", False))
        snap = candidate["snapshot"]
        additional = []
        if not self.store.get("first", ["EW11.test", snap]):
            require(original["thread"] not in s["actors"], "SCOPE")
            additional = [candidate["tested"], self.put("Input", event, original)]
            snap = None
        return dict(origin=origin, snapshot=snap, previous=previous), additional, pending

    def incident(self, card, phase, event, parent=None):
        s = self.state
        action = dict(OPEN="DIAGNOSE", TRIAL="TRIAL", REVIEW="REVIEW", REPLY="REPLY",
                      CONSUME="CONSUME", CLOSE="CLOSE", BLOCK="REPORT")[phase]
        original = _event(self.ctl, event, "incident." + phase, self.actor, after=s["at"])
        require(self.managed.event(event) == original, "STALE")
        source = original["final"]
        require(source["card"] == card and source["phase"] == phase, "SCOPE")
        if phase in ("TRIAL", "CONSUME"):
            author = self.read(s["cards"][card]["original"])["thread"]
            require(original["thread"] == author, "SCOPE")
        if phase == "REVIEW":
            require(source["payload"]["thread"] == original["thread"] and
                    original["thread"] not in s["actors"], "SCOPE")
        if phase == "OPEN":
            current, additional, pending = self.pending_incident(card, original, event, parent)
        else:
            require(parent is None, "SCOPE")
            current = s["incidents"][card]
            additional = []
        refs = [*self.resources([card]), s["admissionRef"], s["baseRef"], current["origin"]]
        if current["snapshot"]:
            refs.append(current["snapshot"])
        previous = current.get("resolution", current.get("previous"))
        if previous:
            refs.append(previous)
        require(source["origin"] == current["origin"] and source["previous"] == previous, "STALE")
        refs.extend(additional)
        refs.append(self.put("Request", event, dict(phase=phase, eventId=event)))
        def observe(step, target):
            require(step == phase and target["assignmentRef"] == source["origin"]
                    and original == _event(self.ctl, event, "incident." + phase, self.actor, after=s["at"]),
                    "STALE")
            return dict(source="host-receipt", eventId=event, target=digest(target), payload=source["payload"])
        if phase == "OPEN":
            preflightIncident(*self.pair(action, refs, [card]), gate=self.gate,
                              observe=observe, settlements=pending)
            for key, item in pending.items():
                if not item["settled"]:
                    self.settle(key)
        ref = resolveIncident(*self.pair(action, refs, [card]), gate=self.gate, observe=observe)
        current["resolution"] = ref
        s["incidents"][card] = current
        if phase == "OPEN":
            if additional:
                s["actors"].append(original["thread"])
            # A subsequent repair gets a new review scope and candidate.
            s.pop("subjectRef", None)
            s.pop("candidateRef", None)
            s["reviews"].pop("join", None)
            for k in self.read(ref)["affected"]:
                batch = self.plan["cards"][k]["receiptBatchId"]
                s["reviews"].pop("batch." + batch, None)
        self.save()
        return dict(resolutionRef=ref, resolution=self.read(ref))

    def release(self):
        from bridge.recovery import _pending
        s = self.state
        require(self.parent.get("release") == dict(source="app.controller", run=self.run,
                                                   reason="closed", outstanding=[]), "PENDING")
        require(self.parent["clear"] is True and not self.parent["outstanding"] and "outgoing" not in s
                and not s.get("pendingApproval")
                and all(row.get("settled") and row.get("costClosed") for row in s["cards"].values()), "PENDING")
        self.gate.authority.resolve(s["grant"], actor=self.actor, run=self.run,
                                    baseline=s["baseline"], action="CLOSE")
        if "forecast" in s:
            require(self.managed and self.managed.report()["settled"], "PENDING")
        with self.store._tx() as tx:
            require(not _pending(tx, self.project) and not tx._db.execute(
                    "SELECT 1 FROM resource WHERE project=?", (tx.project,)).fetchone(), "PENDING")
            if s.get("approved"):
                readResolutions(tx, s["admissionRef"])
        if s.get("approved"):
            progress = self.progress()
            require(not progress["work"] and not progress["ready"], "PENDING")
            if "candidateRef" in s:
                self.managed.fence("DELIVER", self.plan["cards"])
        self.entry.save_start(self, closing=dict(source=digest(self.parent["release"]),
                              baseline=s["baseRef"], original=s["rootRef"], before=self.store.seq()))
        ref = self.entry.bind(self, s["baseRef"], "RELEASE")
        return dict(state="RELEASED", rootRef=ref, run=self.run)

    def step(self, action, data):
        live = self.live
        stop = live["stopped"] is not False or (self.ctl / "STOP").exists()
        require(self.entry is not None, "SCOPE")
        self.ctx["budgetControls"] = self.parent["budgetControls"]
        require(set(self.ctx["budgetControls"]) == {"rule", "pending", "hardLimitReached"}, "SCOPE")
        emergency = (action == "pause" or stop or not _valid_age(live) or live["authorized"] is not True
                     or bridge_entry.limit(live, self.ctx["budgetControls"]) != "CONTINUE")
        if emergency:
            self.ctx["stopped"] = stop
            if live["authorized"] is not True:
                self.ctx["budgetControls"] = dict(self.ctx["budgetControls"], pending=True)
            if _valid_age(live):
                self.capture(emergency=True)
            if self.ledger.exists():
                self.bind(emergency=True)
            return self.checkpoint()
        self.guard()
        # STOP is sticky for this run, even if the next live sample clears it.
        identity = digest(_dir(self.root))
        project = make_ref("Project", identity, dict(root=identity))
        for namespace in (None, project):
            old = self.control.get("recovery", ["latest", namespace, self.run])
            if old:
                prior = self.control.get("evidence", old)
                require(prior and digest(prior) == old["digest"], "UNKNOWN")
                require(prior["reason"] != "STOPPED", "STOPPED")
                if (namespace and prior["inputs"] and prior["reason"] in ("LOW_QUOTA", "UNKNOWN")
                        and action not in ("status", "resume", "query")):
                    raise ValueError("UNKNOWN")
        require(not (self.root / ".engineering-channel").exists(), "SCOPE")
        phase = self.entry.phase
        if phase:
            require(not data and "READ" in self.owner["scope"], "SCOPE")
            if phase == "RELEASED" or (phase == "PENDING" and self.entry.row["target"] == "RELEASED"):
                self.bind(emergency=True)
                s = self.state
                require(s and s["baseRef"] == self.entry.opening["closing"]["baseline"]
                        and s["rootRef"] == self.entry.opening["closing"]["original"], "STALE")
                self.gate.authority.resolve(s["grant"], actor=self.actor, run=self.run,
                                            baseline=s["baseline"], action="READ")
                if action == "recover" and phase == "PENDING" and self.entry.anchor:
                    require(self.entry.opening["closing"]["source"] == digest(self.parent["release"]), "SCOPE")
                    self.gate.authority.resolve(s["grant"], actor=self.actor, run=self.run,
                                                baseline=s["baseline"], action="CLOSE")
                    require(self.entry.bind(self, s["baseRef"], "RECOVER") == self.entry.anchor, "STALE")
                    self.entry.phase = "RELEASED"
                return self.entry.summary()
            if action == "status" or (phase == "PENDING" and not self.entry.anchor):
                return self.entry.summary()
            require(action == "recover", "PENDING")
            action, data = "start", dict(method=self.entry.opening["method"])
        if action != "start":
            require(self.ledger.exists(), "MISSING")
        # probeHost 本身已使用 Git。首次读取前只允许当前槽的受审程序。
        self._opa = _runtime()
        self.capture()
        if action == "start":
            self.entry.begin(self, data["method"])
            self.preparing = True
        self.bind(action=action)
        if action != "start":
            require(self.state and self.state["workIdentity"] == _dir(self.work), "STALE")
            if "userEvent" in self.state:
                require(self.read(self.state["userEvent"]) == _load(path_in(self.ctl, "approval.json")), "STALE")
        if action == "recover" and "forecast" not in self.state and not (
                self.store.get("control", ["EW12", "I04", "head", self.run])):
            require(not data, "SCOPE")
            return dict(self.status(), next="prepare")
        if action not in ("start", "query") and not (action in ("status", "release")
                                                  and "forecast" not in self.state):
            from desktop.managed import Managed
            self.managed = Managed(self)
            if action == "prepare":
                require(not data, "SCOPE")
                return self.managed.prepare()
            if action == "recover":
                require(not data, "SCOPE")
                return self.managed.recover()
            require("pendingApproval" not in self.state, "PENDING")
            self.managed.refresh()
            if "binding" in self.state:
                self.managed.verify_components()
            else:
                require(action == "release" and not self.state.get("planRef"), "MISSING")
        actions = dict(start=self.start, plan=self.compile, review=self.review, approve=self.approve,
                       dispatch=self.dispatch, collect=self.collect, test=self.test, integrate=self.integrate,
                       status=self.status, query=self.query, resume=self.resume, incident=self.incident,
                       release=self.release)
        require(action in actions, "SCOPE")
        return actions[action](**data)


def main(argv=None):
    cli = argparse.ArgumentParser(description="EW/A1 private desktop controller")
    cli.add_argument("action", choices="route modules observe publish reply start prepare plan review approve dispatch collect test integrate status pause query resume incident release recover".split())
    cli.add_argument("--control", type=Path)
    cli.add_argument("--root", type=Path)
    cli.add_argument("--method", action="append")
    args = cli.parse_args(argv)
    methods = args.method or ["auto"]
    requested = args.method or (["auto"] if args.action in ("route", "start") else [])
    if args.action in ("route", "modules", "observe", "publish", "reply"):
        installed = _source() is not None
        from desktop import extensions
        if args.action in ("modules", "route"):
            binding = bridge_entry.trial_call(BASE, args.action, requested, args.root) if installed else None
            if args.action == "modules":
                if installed and os.path.lexists(BASE / "distribution/supply-id.json"):
                    from bridge.supply import installed as current_supply
                    current_supply(BASE).recheck()
                require(not args.method, "SCOPE")
                result = extensions.catalog(BASE, installed)
            else:
                result = extensions.routes(BASE, installed, methods, *_roots(), _route)
            if binding:
                require(bridge_entry.trial_call(BASE, args.action, requested, args.root) == binding, "STALE")
            return result
        require(args.control and args.root, "SCOPE")
        data = strict_loads(read_raw(sys.stdin.buffer))
        require(type(data) is dict and data.keys() <= {"record","operation","topics"}, "SCOPE")
        read_entry = bridge_entry.Entry(BASE, args.root, args.control, read=True) if installed else None
        with bridge_entry.controller_lock(read_entry.folder if read_entry else args.control):
            if installed:
                read_entry.recheck(full=True)
                bridge_entry.trial_call(BASE, args.action, requested, args.root)
            session = extensions.ReadSession(BASE, installed, args.root, args.control, data["record"], _policy)
            result = session.run_locked(args.action, methods[0] if args.method else None,
                                        data.get("operation"), data.get("topics"),
                                        method_count=len(args.method or []))
            if read_entry and read_entry.trial:
                bridge_entry.trial_call(BASE, args.action, requested, args.root)
            return result
    require(args.control and args.root and len(methods) == 1 and
            (args.action == "start" or methods == ["auto"]), "SCOPE")
    data = strict_loads(read_raw(sys.stdin.buffer) or b"{}")
    require(type(data) is dict, "SCHEMA")
    if args.action == "start":
        require(methods[0] not in ("$team", "$windows-omx-team"), "SCOPE")
        data.update(method=methods[0])
    _policy(args.root, args.control)
    entry = bridge_entry.Entry(BASE, args.root, args.control)
    with bridge_entry.controller_lock(entry.folder):
        bridge_entry.trial_call(BASE, args.action, requested, args.root)
        entry.preflight(args.action)
        controller = Desktop(args.root, args.control, entry=entry)
        result = controller.step(args.action, data)
        entry.recheck(full=True)
        if entry.trial:
            bridge_entry.trial_call(BASE, args.action, requested, args.root)
        if entry.phase and args.action in ("status", "recover", "release") and "state" in result:
            return result
        try:
            from desktop.extensions import after_commit
        except ImportError:
            return dict(result, observations={"status":"UNAVAILABLE", "impact":"observations"})
        return after_commit(controller, args.action, result)


if __name__ == "__main__":
    try:
        result = main()
    except (OSError, KeyError, ValueError, TypeError, AttributeError, ImportError, sqlite3.Error, subprocess.SubprocessError) as exc:
        code = str(exc) if str(exc) in {"SCHEMA", "MISSING", "SCOPE", "STALE", "CONFLICT", "UNKNOWN",
                                         "STOPPED", "NEED_CAPABILITY", "PATH_LENGTH", "PENDING", "RECONCILING", "REVOKED", "HARD_LIMIT", "RESTRICTED"} else "UNKNOWN"
        if isinstance(exc, (FileNotFoundError, KeyError)):
            code = "MISSING"
        sys.stdout.buffer.write(canonical(dict(code=code, stage=sys.argv[1] if len(sys.argv)>1 else "cli")))
        sys.exit(2)
    sys.stdout.buffer.write(canonical(result))
