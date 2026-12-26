"""A10. Controller-only collection, supervised replay and I16 sealing.

Use a fresh opId and expectedSeq for each call. Include the Admission, Baseline
and union of A09 resources. TEST/collectBatch also takes every Assignment and
Delta of one receipt batch. TEST/testBatch takes that Snapshot. REVIEW/sealBatch
takes its EvidenceSubject and two EW11.Review records (code, total).

All callbacks are trusted host ports, never JSON forwarded from the project.
final(assignmentRef) authenticates assignmentRef, sentRef, operationId, route,
actor, thread, startedAt, completedAt, event FINAL, proposalDigest, selfTest,
unverified and content against the host dispatch and actual final response.
TEAM requires COMPLETED, team, task, worker and claimedAt from the bound team.
oracle(card, obligation) retrieves the independent record for that approved
catalogue: card, oracleRef, actor, argv, programDigest and cases indexed by case
ID with selector/input/output/effects. The host pins executable and reviewed
script bytes, disallows command strings and unapproved arguments.

execute(job) is the controller's supervisor. It verifies programDigest, runs
the pinned argv without a shell in job.root, enforces stop, timeout <=180s,
resource and process limits and keeps the original streams. It returns jobDigest,
exitCode, stdout/stderr (SHA256), complete, count and actual cases (caseId,
selector, input, output, effects, exitCode). Read cases from a trusted observer,
not an author result file. Expected values never go to the runner. Interrupted
attempts retain an immutable intent for reconciliation and cannot rerun in place.
I16 resolve and origins use the same contract as A08, plus UTC ISO startedAt
and completedAt. Key the C ReviewScope by subject.operationId.
"""
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from adapters.isolation import _dir
from bridge.assign import (_inputs, _inspect, _last, _materialize, _parents, _proposal, _row,
                           readAssignment, readDelta, resourceIds)
from bridge.gates import readAdmission
from bridge.host import _time
from bridge.office import _copy, _current, _fetch, _one, _refs
from bridge.protocol import FLOORS, _hash, make_ref, parse_envelope, validate_assurance, verify_ref
from core.decode import canonical, strict_loads
from core.review import sealReview
from core.store import digest, ident, natural, require


def _now():
    return datetime.now(timezone.utc)


def _entry(action):
    def wrap(fn):
        @wraps(fn)
        def call(env, decision_ref, **ports):
            env = parse_envelope(canonical(env))
            require(env["scope"] == "project" and env["action"] == action, "SCOPE")
            try:
                return fn(env, _copy(decision_ref), **ports)
            except KeyError as exc:
                raise ValueError("MISSING") from exc
            except (TypeError, AttributeError, IndexError) as exc:
                raise ValueError("SCHEMA") from exc
            except OSError as exc:
                raise ValueError("UNKNOWN") from exc
            except ValueError as exc:
                if str(exc) in {"SCHEMA", "MISSING", "SCOPE", "STALE", "STOPPED", "UNKNOWN", "CONFLICT"}:
                    raise
                raise ValueError("SCOPE") from exc
        return call
    return wrap


def _read(tx, ref, kind, project):
    body = tx.get("evidence", ref)
    require(body, "MISSING")
    return verify_ref(ref, kind, body["operationId"], body, project_ref=project)


def _save(tx, env, kind, body):
    ref = make_ref(kind, env["opId"], body, project_ref=env["projectRef"])
    tx.once("evidence", ref, body)
    return ref


def _start(tx, gate, env, decision_ref):
    ctx = _current(gate, tx, env)
    decision = gate.check(tx, env, decision_ref)
    _, plan = readAdmission(tx, env, gate=gate)
    require(not tx.previous(env["opId"], env), "CONFLICT")
    return ctx, decision, plan


def verifyRetest(tx, admission, snapshot, consumed_at):
    """Check the actual A10 intent, never a later report or seal timestamp."""
    op = tx.get("evidence", ["EW11.test", snapshot])
    require(op, "MISSING")
    row = tx._db.execute("SELECT seq,payload FROM event WHERE project=? AND op=?",
                         (tx.project, op)).fetchone()
    require(row and row[0] > natural(consumed_at) > 0, "STALE")
    request = strict_loads(row[1])["request"]
    require(request["action"] == "TEST" and request["opId"] == op
            and _one(request, "Admission") == admission and _one(request, "Snapshot") == snapshot, "STALE")


def _repair_gate(tx, project, admission, assignments, deltas, tested):
    """All intersecting holds apply, including a parent of a nested repair."""
    heads = tx.get("incident", ["EW11.heads", digest(admission)], {})
    for key, ref in heads.items():
        head = _read(tx, ref, "Resolution", project)
        if assignments.keys().isdisjoint(head["affected"]):
            continue
        require(head["state"] == "VERIFYING" and head["consumedAt"]
                and tx.get("consumption", ["EW11", key]) == head["receiptRef"], "MISSING")
        origin = _read(tx, head["origin"], "Assignment", project)
        card = origin["card"]
        if card in assignments:
            require(head["assignmentRef"] == assignments[card] and head["deltaRef"] == deltas[card], "STALE")
        if tested:
            verifyRetest(tx, admission, tested, head["consumedAt"])


def _live(tx, gate, env, ctx, decision, plan, batch, assignments, deltas, *, tested=None):
    """I22 checks in the EW11 namespace. Never infer completion from a Delta."""
    admission = _one(env, "Admission")
    members = set(plan["receiptBatches"][batch])
    require(members and members == assignments.keys() == deltas.keys(), "MISSING")
    _repair_gate(tx, env["projectRef"], admission, assignments, deltas, tested)
    current = _fetch(gate, decision["assuranceRef"])
    resources, rows, sources = set(), {}, {}
    for k in sorted(members):
        ref, dref = assignments[k], deltas[k]
        a = readAssignment(tx, ref, gate=gate)
        d = readDelta(tx, dref, gate=gate)
        op = a["operationId"]
        sent = tx.get("evidence", ["EW11.sent", op])
        row = _row(tx, tx.get("dispatch", ["EW11", op]), env["projectRef"])
        card = plan["cards"][k]
        require(sent and row["state"] in ("SENT", "CONFIRMED") and a["lease"] == row["ticket"]
                and row["author"] == card["owner"] and a["route"] == ctx["route"]
                and a["card"] == k and a["receiptBatchId"] == batch and a["writeSet"] == card["writes"]
                and a["admissionRef"] == d["admissionRef"] == admission and d["assignmentRef"] == ref
                and tx.get("delivery", ["EW11.delta", ref]) == dref
                and tx.get("attempt", ["EW11.attempt", ctx["run"], k]) ==
                dict(attempt=a["attempt"], operationId=op), "STALE")
        parent = Path(d["root"]).parent
        require(_dir(parent) == a["parentIdentity"] and gate.authority.allows_path(
            ctx["grant"], parent, actor=env["actor"], run=ctx["run"], baseline=ctx["baseline"],
            action="TEST", tx=tx), "SCOPE")
        proofs, upstream = _parents(tx, gate, admission, plan, k, dict(held=[], busy=[]))
        require(a["parentProofs"] == proofs and digest(_proposal(a, ref)) == d["proposalDigest"], "STALE")
        sources.update(upstream)
        resources.update(resourceIds(plan, k, ctx["root"]))
        floor = plan["actionFloors"][k]
        provenance = [a["assuranceRef"], sent["assuranceRef"], d["assuranceRef"]]
        for assurance, action in zip(provenance, ("DISPATCH", "DISPATCH", "WRITE")):
            old = validate_assurance(_fetch(gate, assurance), project_ref=env["projectRef"])
            require(old["actionId"] == action and old["outcome"] == "ALLOW" and old["epoch"] == tx.epoch
                    and all(old[f] == floor[f] for f in (*FLOORS, "requiredLevel")), "SCOPE")
        require(current["requiredLevel"] == floor["requiredLevel"]
                and all(current[f] >= floor[f] for f in FLOORS), "SCOPE")
        rows[k] = a, d, sent, provenance
    require(sorted(resources) == sorted(_fetch(gate, r)["id"] for r in _refs(env, "Resource")), "SCOPE")
    readAdmission(tx, env, gate=gate)
    _last(tx, gate, env, ctx, decision)
    return rows, sources


def _final(event, ref, a, d, sent, owner):
    require(event["assignmentRef"] == ref and event["sentRef"] == sent["sentRef"]
            and event["operationId"] == a["operationId"] and event["route"] == a["route"]
            and event["actor"] == owner and event["proposalDigest"] == d["proposalDigest"]
            and _time(event["startedAt"]) <= _time(event["completedAt"]) <= _now()
            and type(event["unverified"]) is list and not event["unverified"]
            and all(type(event[k]) is str and event[k].strip() for k in ("content", "selfTest")), "SCOPE")
    if a["route"] == "NATIVE":
        require(event["event"] == "FINAL", "SCOPE")
    else:
        require(a["route"] == "TEAM" and event["event"] == "COMPLETED" and ident(event["team"])
                and ident(event["task"]) and event["worker"] == owner
                and _time(event["claimedAt"]) <= _time(event["startedAt"]), "SCOPE")
    return ident(event["thread"])


def _oracle(item, k, obligation, excluded):
    ids = [name for group in ("positive", "negative", "integration") for name in obligation[group]]
    require(item["card"] == k and ident(item["actor"]) not in excluded
            and item["oracleRef"] == obligation["oracleRef"] and item["argv"] == obligation["argv"]
            and ids and len(set(ids)) == len(ids) and item["cases"].keys() == set(ids), "SCOPE")
    _hash(item["programDigest"])
    for check in item["cases"].values():
        require(type(check["selector"]) is str and check["selector"].strip()
                and {"input", "output", "effects"} <= check.keys(), "MISSING")
    return ids


@_entry("TEST")
def collectBatch(env, decision_ref, *, gate, final, oracle):
    """Collect exact members and build one controller-owned combined tree."""
    project = env["projectRef"]
    emitted = []
    with gate.authority.store._tx() as tx:
        ctx, decision, plan = _start(tx, gate, env, decision_ref)
        assignments, deltas = {}, {}
        for ref in _refs(env, "Assignment"):
            a = readAssignment(tx, ref, gate=gate)
            require(a["card"] not in assignments, "CONFLICT")
            assignments[a["card"]] = ref
        require(assignments, "MISSING")
        batch = a["receiptBatchId"]
        for ref in _refs(env, "Delta"):
            d = readDelta(tx, ref, gate=gate)
            k = readAssignment(tx, d["assignmentRef"], gate=gate)["card"]
            require(k not in deltas, "CONFLICT")
            deltas[k] = ref
        rows, sources = _live(tx, gate, env, ctx, decision, plan, batch, assignments, deltas)
        authors = {row["owner"] for row in plan["cards"].values()}
        excluded = authors | {ctx["session"], env["actor"], ctx["admission"]["user"]}
        finals, oracles, required, assurances = {}, {}, {}, {}
        for k, (a, d, sent, provenance) in rows.items():
            event = _copy(final(_copy(assignments[k])))
            thread = _final(event, assignments[k], a, d, sent, plan["cards"][k]["owner"])
            require(thread not in excluded, "SCOPE")
            excluded.add(thread)
            finals[k] = make_ref("Final", a["operationId"], event, project_ref=project)
            emitted.append((finals[k], event))
            assurances[k] = [*provenance, decision["assuranceRef"]]
            sources[k] = d
        for k in rows:
            obligation = plan["obligations"][k]
            item = _copy(oracle(k, _copy(obligation)))
            required[k] = _oracle(item, k, obligation, excluded)
            oracles[k] = make_ref("Oracle", digest([assignments[k], k]), item, project_ref=project)
            emitted.append((oracles[k], item))
        # Callbacks may be slow. Re-read all proposals and dependencies before import.
        _live(tx, gate, env, ctx, decision, plan, batch, assignments, deltas)
        token = digest([_one(env, "Admission"), batch, assignments])
        parent = Path(d["root"]).parent
        def check():
            require(_dir(parent) == a["parentIdentity"], "STALE")
            _last(tx, gate, env, ctx, decision)
        if len(rows) > 1:
            origins = _inputs(gate, ctx, plan, sources)
            candidate = _materialize(parent / ("b-" + token), origins,
                                     plan["actionFloors"][k]["requiredLevel"], check)
        else:
            candidate = d
        check()
        for r, value in emitted:
            tx.once("evidence", r, value)
        body = dict(operationId=env["opId"], receiptBatchId=batch, assignments=assignments,
                    deltaRefs=deltas, actorFinalRefs=finals, assuranceRefs=assurances,
                    collectionAssurance=decision["assuranceRef"], required=required, oracleRefs=oracles,
                    excluded=sorted(excluded), candidate=candidate, collectedAt=_now().isoformat())
        result = _save(tx, env, "Snapshot", body)
        tx.once("evidence", ["EW11.collect", token], result)
        tx.record(env["opId"], env, tx.seq)
    for r, value in emitted + [(result, body)]:
        gate.emit(r, value)
    return result

def _recheck(tx, gate, env, state, snap, *, tested=None):
    ctx, decision, plan = state
    rows, _ = _live(tx, gate, env, ctx, decision, plan, snap["receiptBatchId"],
                    snap["assignments"], snap["deltaRefs"], tested=tested)
    require(_inspect(snap["candidate"]) == snap["candidate"]["files"], "STALE")
    return rows


def _observed(job, report, expected):
    require(report["jobDigest"] == digest(job) and report["complete"] is True
            and natural(report["exitCode"]) == 0 and type(report["cases"]) is list
            and natural(report["count"]) == len(report["cases"]) == len(expected) > 0, "MISSING")
    _hash(report["stdout"])
    _hash(report["stderr"])
    seen = set()
    for row in report["cases"]:
        key = row["caseId"]
        require(key in expected and key not in seen and natural(row["exitCode"]) == 0, "SCOPE")
        seen.add(key)
        for field in ("selector", "input", "output", "effects"):
            require(canonical(row[field]) == canonical(expected[key][field]), "CONFLICT")


@_entry("TEST")
def testBatch(env, decision_ref, *, gate, execute):
    """Commit the one-shot test intent before running anything outside I03."""
    store, project, ref = gate.authority.store, env["projectRef"], _one(env, "Snapshot")
    with store._tx() as tx:
        state = _start(tx, gate, env, decision_ref)
        snap = _read(tx, ref, "Snapshot", project)
        rows = _recheck(tx, gate, env, state, snap)
        jobs = {}
        for k, (a, *_) in rows.items():
            oracle = tx.get("evidence", snap["oracleRefs"][k])
            require(digest(oracle) == snap["oracleRefs"][k]["digest"], "STALE")
            expected = oracle["cases"]
            job = dict(card=k, attempt=a["attempt"], operationId=env["opId"],
                       root=snap["candidate"]["root"], snapshot=ref, argv=oracle["argv"],
                       programDigest=oracle["programDigest"], required=snap["required"][k],
                       selectors={i: v["selector"] for i, v in expected.items()},
                       inputs={i: v["input"] for i, v in expected.items()})
            jobs[k] = job, expected
        tx.once("evidence", ["EW11.test", ref], env["opId"])
        tx.record(env["opId"], env, tx.seq)
    executed = {}
    for k, (job, expected) in jobs.items():
        with store._tx() as tx:
            _recheck(tx, gate, env, state, snap, tested=ref)
        start = _now()
        require(start >= _time(snap["collectedAt"]), "STALE")
        observed = _copy(execute(_copy(job)))
        end = _now()
        require(0 <= (end-start).total_seconds() <= 180, "UNKNOWN")
        record = dict(job=job, observation=observed, startedAt=start.isoformat(),
                      completedAt=end.isoformat())
        try:
            _observed(job, observed, expected)
        except (ValueError, TypeError, AttributeError, KeyError):
            # Keep the first rejected observation, without creating a success subject.
            with store._tx() as tx:
                _recheck(tx, gate, env, state, snap, tested=ref)
                tx.once("first", ["EW11.test", ref], record)
                tx.record(digest(["EW11.failed", env["opId"]]), digest(record), tx.seq)
            raise
        executed[k] = record
    with store._tx() as tx:
        _recheck(tx, gate, env, state, snap, tested=ref)
        body = dict(snap, operationId=env["opId"], snapshot=ref, executed=executed,
                    testAssurance=state[1]["assuranceRef"], testedAt=_now().isoformat())
        body["assuranceRefs"] = {k: [*refs, state[1]["assuranceRef"]]
                                 for k, refs in snap["assuranceRefs"].items()}
        del body["candidate"]
        result = _save(tx, env, "EvidenceSubject", body)
        tx.once("evidence", ["EW11.tested", ref], result)
        tx.record(digest(["EW11.tested", env["opId"]]), result, tx.seq)
    gate.emit(result, body)
    return result


def reviewScope(subject):
    """Build the I16 scope over the unsigned subject, before either report."""
    return dict(candidate=digest(subject), stage="implementation", action="batch",
                objects=sorted(subject["assignments"]), excluded=[], authors=subject["excluded"],
                requiredInputs=[digest(subject), digest(subject["snapshot"]),
                                *[digest(subject[k]) for k in ("assignments", "deltaRefs",
                                     "actorFinalRefs", "oracleRefs", "executed")]])


@_entry("REVIEW")
def sealBatch(env, decision_ref, *, gate, resolve, origins):
    """Validate host-backed I16 reports and publish all pass pointers atomically."""
    project, ref = env["projectRef"], _one(env, "EvidenceSubject")
    with gate.authority.store._tx() as tx:
        state = _start(tx, gate, env, decision_ref)
        ctx, decision, plan = state
        body = _read(tx, ref, "EvidenceSubject", project)
        snap = _read(tx, body["snapshot"], "Snapshot", project)
        require(tx.get("evidence", ["EW11.tested", body["snapshot"]]) == ref, "STALE")
        _recheck(tx, gate, env, state, snap, tested=body["snapshot"])
        boundary = reviewScope(body)
        scope = dict(kind="ReviewScope", key=body["operationId"], version="1.0.0", digest=digest(boundary))
        reports, seen, events = [], set(body["excluded"]), {}
        for wire in _refs(env, "Review"):
            value = _fetch(gate, wire)
            verify_ref(wire, "Review", value["lens"], value, project_ref=project)
            reports.append(dict(kind="Review", key=value["lens"], version="1.0.0", digest=wire["digest"]))

        def origin(actor, report):
            event = _copy(origins(actor, report))
            thread = ident(event["thread"])
            require({actor, thread}.isdisjoint(seen) and
                    _time(body["testedAt"]) <= _time(event["startedAt"]) <=
                    _time(event["completedAt"]) <= _now(), "SCOPE")
            seen.update((actor, thread))
            events[report["key"]] = event
            return event

        sealReview(ref["digest"], scope, required={"code": boundary["objects"]},
                   report_refs=reports, resolve=resolve, origins=origin, authority=gate.authority,
                   grant_ref=ctx["grant"], context=dict(actor=env["actor"], run=ctx["run"],
                                                        baseline=ctx["baseline"], tx=tx))
        require(_time(events["code"]["completedAt"]) <= _time(events["total"]["completedAt"]), "STALE")
        _recheck(tx, gate, env, state, snap, tested=body["snapshot"])
        _last(tx, gate, env, ctx, decision)
        evidence = dict(body, reviews=_refs(env, "Review"), result="PASS")
        result = _save(tx, env, "Evidence", evidence)
        tx.once("evidence", ["EW11.seal", ref], dict(evidenceRef=result, events=events,
                                             assuranceRef=decision["assuranceRef"], sealedAt=_now().isoformat()))
        for k in body["assignments"]:
            tx.put("delivery", ["EW11.pass", digest(_one(env, "Admission")), k], result)
        tx.record(env["opId"], env, tx.seq)
    gate.emit(result, evidence)
    return result

