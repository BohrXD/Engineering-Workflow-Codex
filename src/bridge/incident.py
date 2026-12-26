"""EW/A1 incident adapter. Only the controller reads authenticated originals.

observe(phase, target) is a read-only host lookup, never an experiment launcher.
It authenticates source, eventId and digest(target), checks the actor/thread,
pins original evidence and independently normalizes method and fact identities.
No worker-authored JSON or project callback may provide this port. No external
query or shared lesson publication runs here. Those require I41/I46 authority.

Every phase supplies Admission, Baseline, Resource, the ORIGINAL Assignment,
the failed A10 Snapshot if present, Request {phase,eventId} and (after OPEN)
the previous Resolution. Each new operation uses a fresh opId and A03 decision.
The trusted scheduler merges incidentWork into A09 work before deciding and
includes its resolutionRef in reservation inputs. A13 must call readResolutions
before freezing a join. A failed consumer opens with its own Assignment and
Snapshot plus the upstream VERIFYING head. Close the child first, then the
original head. See tests/a11/test_incident.py for a complete replay.
"""
from datetime import datetime, timezone

from bridge.assign import _last, _row, readAssignment, readDelta, resourceIds
from bridge.coverage import repair_scope
from bridge.gates import readAdmission
from bridge.host import _time
from bridge.office import _copy, _current, _fetch, _one, _refs, readOperation
from bridge.proofs import _read, _save, verifyRetest
from bridge.protocol import FLOORS, _fields, _hash, parse_envelope, validate_ref, verify_ref
from bridge.recovery import _sealed, invalidateAccepted
from core.decode import canonical, strict_loads
from core.experiments import history
from core.incidents import held_cards, release_hold
from core.store import digest, ident, require

_ACTION = dict(OPEN="DIAGNOSE", TRIAL="TRIAL", REVIEW="REVIEW", BLOCK="REPORT",
               REPLY="REPLY", CONSUME="CONSUME", CLOSE="CLOSE")


def _heads(tx, admission):
    value = tx.get("evidence", admission)
    require(value and digest(value) == admission["digest"], "STALE")
    scope = value["approvedScope"]
    validate_ref(admission, "Admission", project_ref=scope["projectRef"])
    require(scope["projectRef"]["key"] == tx.project and value["state"] == "APPROVED"
            and tx.get("approval", ["EW11", scope["run"]]) == admission, "STALE")
    return scope, tx.get("incident", ["EW11.heads", digest(admission)], {})


def _body(tx, ref, scope):
    return _read(tx, ref, "Resolution", scope["projectRef"])


def _unregistered(tx, admission):
    """A10 already journaled the failure even if the controller died before OPEN."""
    rows = tx._db.execute("SELECT body FROM projection WHERE project=? AND domain='first'", (tx.project,))
    for raw, in rows:
        record = strict_loads(raw)
        if not isinstance(record, dict) or "job" not in record:
            continue
        job = record["job"]
        if tx.get("first", ["EW11.test", job["snapshot"]]) != record:
            continue
        snap = tx.get("evidence", job["snapshot"])
        require(snap and digest(snap) == job["snapshot"]["digest"], "UNKNOWN")
        assignment = snap["assignments"][job["card"]]
        a = tx.get("evidence", assignment)
        require(a and digest(a) == assignment["digest"], "UNKNOWN")
        if a["admissionRef"] == admission and not tx.get("first", ["EW11.captured", job["snapshot"]]):
            yield from snap["assignments"]


def readResolutions(tx, admission_ref):
    """Return final immutable heads only. A pending incident blocks integration."""
    scope, heads = _heads(tx, admission_ref)
    require(not set(_unregistered(tx, admission_ref)), "MISSING")
    refs = []
    for key in sorted(heads):
        ref = heads[key]
        body = _body(tx, ref, scope)
        require(body["state"] == "RESOLVED" and body["consumedAt"]
                and body["rechecks"].keys() == set(body["affected"]), "MISSING")
        # Reopening a prior ledger must not legitimize an out-of-order seal.
        for proof_ref in body["rechecks"].values():
            proof = _sealed(tx, scope["projectRef"], proof_ref)
            verifyRetest(tx, admission_ref, proof["snapshot"], body["consumedAt"])
        refs.append(ref)
    return refs


def _ancestors(tx, scope, heads, body):
    """Only the exact pending upstream decisions may share a hold."""
    lineage = set()
    while body.get("parentResolutionRef"):
        parent = body["parentResolutionRef"]
        body = _body(tx, parent, scope)
        key = digest(["EW11.incident", body["origin"]])
        require(key not in lineage and heads.get(key) == parent and body["state"] == "VERIFYING",
                "STALE")
        lineage.add(key)
    return lineage


def _active_parents(tx, scope, heads):
    parents = set()
    for ref in heads.values():
        body = _body(tx, ref, scope)
        if body["state"] != "RESOLVED" and body.get("parentResolutionRef"):
            parents.add(digest(body["parentResolutionRef"]))
    return parents


def _other_holds(tx, run, exclude):
    holds = tx.get("scope", ["incident", run], {})
    return {card for key, cards in holds.items() if key not in exclude for card in cards}


def incidentWork(tx, admission_ref, card):
    """Trusted A09 work overlay. Never use a requester-supplied reopen token."""
    scope, heads = _heads(tx, admission_ref)
    run = scope["run"]
    pending = set(_unregistered(tx, admission_ref))
    held = set(held_cards(tx, run)) | pending
    # A child supersedes its ancestors only for its own affected candidates.
    # Other branches still use their own VERIFYING head and prior attempts.
    candidates = []
    for key, ref in heads.items():
        body = _body(tx, ref, scope)
        if body["state"] != "RESOLVED" and card in body["affected"]:
            lineage = _ancestors(tx, scope, heads, body)
            candidates.append((key, ref, body, lineage))
    work = {}
    if candidates:
        key, ref, body, lineage = max(candidates, key=lambda item: len(item[3]))
        require(all(k == key or k in lineage for k, *_ in candidates), "CONFLICT")
        parent_batch = card in body["batch"] and digest(ref) in _active_parents(tx, scope, heads)
        if not parent_batch and (body["state"] == "VERIFYING" or
                (body["state"] == "HANDOFF" and card in body["batch"])):
            held = _other_holds(tx, run, lineage | {key}) | pending
            prior = body["prior"].get(card)
            if prior:
                work.update(reopen=prior["operationId"], resolutionRef=ref)
    # The hold in I03 is already closed over affected cards. A09 should not
    # expand it back through symmetric conflicts or change ordinary freezes.
    return dict(work, held=[card] if card in held else [])


def _counterexample(tx, gate, env, a, event, previous):
    """An independent App event about this exact successful A10 subject."""
    card, project = a["card"], env["projectRef"]
    tested_ref = _one(env, "EvidenceSubject")
    tested = _read(tx, tested_ref, "EvidenceSubject", project)
    snapshot = tested["snapshot"]
    run = tested["executed"][card]
    require(tested == _fetch(gate, tested_ref)
            and tested["assignments"][card] == _one(env, "Assignment")
            and tested["deltaRefs"][card] == tx.get("delivery", ["EW11.delta", _one(env, "Assignment")])
            and tested_ref == tx.get("evidence", ["EW11.tested", snapshot])
            and not tx.get("first", ["EW11.test", snapshot])
            and run["job"]["snapshot"] == snapshot and run["job"]["card"] == card
            and run["job"]["attempt"] == a["attempt"] and run["observation"]["complete"] is True
            and run["job"]["operationId"] == tested["operationId"] ==
            tx.get("evidence", ["EW11.test", snapshot]), "STALE")
    original = _one(env, "Input")
    raw = verify_ref(original, "Input", event["eventId"], _fetch(gate, original), project_ref=project)
    payload = event["payload"]
    require(raw["source"] == "app.read_thread" and raw["task"] == "incident.OPEN"
            and raw["status"] == "completed" and raw["parent"] == env["actor"]
            and ident(raw["thread"]) not in tested["excluded"]
            and _time(tested["testedAt"]) <= _time(raw["startedAt"]) <= _time(raw["completedAt"])
            <= datetime.now(timezone.utc)
            and raw["final"] == dict(card=card, phase="OPEN", origin=_one(env, "Assignment"),
                                     previous=previous, payload=payload), "SCOPE")
    _fields(payload, ("normal", "reproduction", "invariantBreach", "actual", "expected"))
    for k in ("actual", "expected"):
        _hash(payload[k])
    require(payload["actual"] != payload["expected"], "CONFLICT")
    unique = [["EW11.reviewTurn", raw["thread"], ident(raw["turn"])],
              ["EW11.counterexample", a["admissionRef"], card, payload["reproduction"],
               payload["actual"], payload["expected"]]]
    failure = dict(snapshot=None, actual=payload["actual"], expected=payload["expected"],
                   testedRef=tested_ref, reviewRef=original)
    return snapshot, failure, unique


def _check_delivery(tx, gate, env, ctx, plan, snap, pending):
    """Re-read the batch inputs, dispatch, A10 originals and real parent links."""
    project, admission = env["projectRef"], _one(env, "Admission")
    members = set(plan["receiptBatches"][snap["receiptBatchId"]])
    require(snap["assignments"].keys() == snap["deltaRefs"].keys() == members, "STALE")
    for card in members:
        assignment = snap["assignments"][card]
        a = readAssignment(tx, assignment, gate=gate)
        op, output = a["operationId"], snap["deltaRefs"][card]
        sent = tx.get("evidence", ["EW11.sent", op])
        delta = readDelta(tx, output, gate=gate)
        final = tx.get("evidence", snap["actorFinalRefs"][card])
        require(a["admissionRef"] == admission and a["card"] == card
                and a["receiptBatchId"] == snap["receiptBatchId"]
                and tx.get("attempt", ["EW11.attempt", ctx["run"], card]) ==
                dict(attempt=a["attempt"], operationId=op)
                and sent and final and digest(final) == snap["actorFinalRefs"][card]["digest"]
                and final["assignmentRef"] == assignment and final["sentRef"] == sent["sentRef"]
                and final["actor"] == plan["cards"][card]["owner"]
                and delta["assignmentRef"] == assignment
                and tx.get("delivery", ["EW11.delta", assignment]) == output, "STALE")
        if pending is not None:
            require(pending[card]["final"] == final, "STALE")
        if pending is None or pending[card]["settled"]:
            latest = tx.get("dispatch", ["EW11", op])
            out = readOperation(tx, latest, project_ref=project)["outboxRef"]
            row = tx.get("outbox", out)
            require(row and digest(row) == out["digest"] and row["state"] == "SETTLED"
                    and row["ticket"] == a["lease"] and row["targetOpId"] == op, "STALE")
            receipt = _fetch(gate, row["receipt"])
            require(receipt["disposition"] == "confirmed" and receipt["evidence"] == digest(final),
                    "STALE")
        require(set(plan["cards"][card]["depends"]) <= a["parentProofs"].keys(), "MISSING")
        for parent, link in a["parentProofs"].items():
            ref = tx.get("delivery", ["EW11.pass", digest(admission), parent])
            require(ref and ref == link["evidenceRef"], "STALE")
            proof = _sealed(tx, project, ref)
            parent_delta = readDelta(tx, link["deltaRef"], gate=gate)
            require(proof["deltaRefs"][parent] == link["deltaRef"]
                    and parent_delta["assignmentRef"] == proof["assignments"][parent], "STALE")


def _opening(tx, gate, env, ctx, plan, heads, a, event, previous, retry, consumer, pending):
    card, project = a["card"], env["projectRef"]
    assignment = _one(env, "Assignment")
    scope = repair_scope(plan, [card])
    run, admission = ctx["run"], a["admissionRef"]
    batch = plan["receiptBatches"][a["receiptBatchId"]]
    ancestors = set()
    if retry:
        approved, _ = _heads(tx, admission)
        ancestors = _ancestors(tx, approved, heads, retry) | {digest(["EW11.incident", retry["origin"]])}
        if consumer:
            require(set(scope) <= set(retry["affected"]) and
                    readAssignment(tx, retry["assignmentRef"], gate=gate)["card"] not in scope, "CONFLICT")
        else:
            require(digest(previous) not in _active_parents(tx, approved, heads), "CONFLICT")
    # A closed head still owns its historical rechecks. Until there is a
    # re-signing contract, only the explicit active lineage may overlap.
    require(set(scope).isdisjoint(_other_holds(tx, run, ancestors)), "CONFLICT")
    for key, ref in heads.items():
        if key not in ancestors:
            head = _read(tx, ref, "Resolution", project)
            require(set(scope).isdisjoint(head["affected"]), "CONFLICT")
    if pending is not None:
        require(set(pending) == set(batch), "MISSING")
        gate.authority.resolve(ctx["grant"], actor=env["actor"], run=run,
                               baseline=ctx["baseline"], action="CLOSE", tx=tx)
    prior = {}
    for k in scope:
        attempt = tx.get("attempt", ["EW11.attempt", run, k])
        if attempt:
            current = tx.get("dispatch", ["EW11", attempt["operationId"]])
            require(current, "UNKNOWN")
            state = readOperation(tx, current, project_ref=project)["state"]
            if pending is not None and k in pending and not pending[k]["settled"]:
                require(state == "SENT", "UNKNOWN")
                row = _row(tx, current, project)
                require(row["card"] == k and row["attempt"] == attempt["attempt"] and
                        pending[k]["target"] == {f: row[f] for f in ("targetOpId", "requestHash")} and
                        sorted(_fetch(gate, r)["id"] for r in row["resourceRefs"]) ==
                        resourceIds(plan, k, ctx["root"]), "STALE")
            else:
                require(state == "SETTLED", "UNKNOWN")
            prior[k] = attempt
        passed = tx.get("delivery", ["EW11.pass", digest(admission), k])
        if passed:
            proof = _sealed(tx, project, passed)
            require(k in proof["assignments"] and proof["assignments"].keys() <= set(scope) and
                    all(tx.get("delivery", ["EW11.pass", digest(admission), m]) == passed
                        for m in proof["assignments"]), "STALE")
    require(prior.get(card) == dict(attempt=a["attempt"], operationId=a["operationId"]), "STALE")
    payload = event["payload"]
    if _refs(env, "Snapshot"):
        require(not (_refs(env, "EvidenceSubject") or _refs(env, "Input")), "CONFLICT")
        _fields(payload, ("normal", "reproduction", "invariantBreach"))
        snapshot = _one(env, "Snapshot")
        record = tx.get("first", ["EW11.test", snapshot])
        require(record and record["job"]["snapshot"] == snapshot and record["job"]["card"] == card
                and record["job"]["attempt"] == a["attempt"]
                and record["job"]["operationId"] == tx.get("evidence", ["EW11.test", snapshot])
                and not tx.get("evidence", ["EW11.tested", snapshot]), "MISSING")
        failure = dict(snapshot=snapshot, actual=digest(record), expected=None)
        unique = [["EW11.captured", snapshot]]
    else:
        require(not consumer, "STALE")
        snapshot, failure, unique = _counterexample(tx, gate, env, a, event, previous)
    snap = _read(tx, snapshot, "Snapshot", project)
    require(snap == _fetch(gate, snapshot) and snap["assignments"][card] == assignment, "STALE")
    _check_delivery(tx, gate, env, ctx, plan, snap, pending)
    if failure["snapshot"]:
        failure["expected"] = snap["oracleRefs"][card]
    if retry:
        if not consumer:
            require(retry["deltaRef"] == snap["deltaRefs"][card], "STALE")
        verifyRetest(tx, admission, snapshot, retry["consumedAt"])
    for k in ("normal", "reproduction"):
        _hash(payload[k])
    require(type(payload["invariantBreach"]) is bool, "SCHEMA")
    key = digest(["EW11.incident", assignment])
    unique.append(["EW11.incident", key])
    require(all(not tx.get("first", k) for k in unique), "CONFLICT")
    first = dict(**failure, origin=assignment, version=a["baseRef"], environment=ctx["hostRef"],
                 normal=payload["normal"], reproduction=payload["reproduction"], operationId=env["opId"])
    return scope, prior, first, unique


def _open(tx, env, ctx, plan, a, payload, validated):
    scope, prior, first, unique = validated
    run, assignment = ctx["run"], first["origin"]
    key = digest(["EW11.incident", assignment])
    ir = _save(tx, env, "Incident", first)
    for k in unique:
        tx.once("first", k, ir)
    holds = tx.get("scope", ["incident", run], {})
    holds[key] = scope
    tx.put("scope", ["incident", run], holds)
    removed = invalidateAccepted(tx, a["admissionRef"], scope)
    require(removed.keys() <= set(scope), "STALE")
    return dict(origin=assignment, incidentRef=ir, hypotheses=[], attempts=[], expertRefs=[],
                decisionRef=None, consumedAt=None, affected=scope, rechecks={}, lessonScope="PROJECT",
                state="ARCH_REVIEW" if payload["invariantBreach"] else "INVESTIGATING",
                prior=prior, batch=plan["receiptBatches"][a["receiptBatchId"]], invalidated=removed)


def resolveIncident(env, decision_ref, *, gate, observe):
    env = parse_envelope(canonical(env))
    try:
        with gate.authority.store._tx() as tx:
            ref, body = _transition(tx, env, decision_ref, gate, observe)
        gate.emit(ref, body)
        return ref
    except KeyError as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError, IndexError) as exc:
        raise ValueError("SCHEMA") from exc
    except OSError as exc:
        raise ValueError("UNKNOWN") from exc
    except ValueError as exc:
        if str(exc) in {"SCHEMA", "MISSING", "SCOPE", "STALE", "CONFLICT", "UNKNOWN", "STOPPED"}:
            raise
        raise ValueError("SCOPE") from exc


def preflightIncident(env, decision_ref, *, gate, observe, settlements):
    """Read-only OPEN validation before A06. No decision survives settlement."""
    env = parse_envelope(canonical(env))
    require(env["action"] == "DIAGNOSE" and type(settlements) is dict, "SCOPE")
    with gate.authority.store._tx() as tx:
        _transition(tx, env, decision_ref, gate, observe, pending=settlements)


def _transition(tx, env, decision_ref, gate, observe, *, pending=None):
    require(env["scope"] == "project", "SCOPE")
    ctx = _current(gate, tx, env)
    op = env["opId"]
    if tx.previous(op, env):
        require(pending is None, "CONFLICT")
        gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                               baseline=ctx["baseline"], action="READ", tx=tx)
        prior = tx.get("evidence", ["EW11.resolution", op])
        return prior, _read(tx, prior, "Resolution", env["projectRef"])
    decision = gate.check(tx, env, decision_ref)
    _, plan = readAdmission(tx, env, gate=gate)
    admission = _one(env, "Admission")
    scope, heads = _heads(tx, admission)
    assignment = _one(env, "Assignment")
    a = readAssignment(tx, assignment, gate=gate)
    require(a["admissionRef"] == admission and a["route"] == ctx["route"], "SCOPE")
    floor = plan["actionFloors"][a["card"]]
    assurance = _fetch(gate, decision["assuranceRef"])
    require(ctx["risks"] == floor["risks"] and
            all(assurance[k] == floor[k] for k in (*FLOORS, "requiredLevel")), "SCOPE")
    req = _fetch(gate, _one(env, "Request"))
    _fields(req, ("phase", "eventId"))
    phase = ident(req["phase"])
    require(env["action"] == _ACTION.get(phase), "SCOPE")
    key = digest(["EW11.incident", assignment])
    previous = heads.get(key)
    retry = None
    consumer = False
    if phase == "OPEN" and _refs(env, "Resolution"):
        # A rejected repair retains the original history, decision and earliest
        # failure. Only the exact previously consumed replacement can supersede it.
        previous = _one(env, "Resolution")
        retry = _body(tx, previous, scope)
        prior_key = digest(["EW11.incident", retry["origin"]])
        require(heads.get(prior_key) == previous and retry["state"] == "VERIFYING"
                and retry["consumedAt"] and retry["decisionRef"]
                and tx.get("consumption", ["EW11", prior_key]) == retry["receiptRef"], "STALE")
        consumer = retry["assignmentRef"] != assignment
        if consumer:
            upstream = readAssignment(tx, retry["assignmentRef"], gate=gate)
            producer = upstream["card"]
            business = {producer}
            for k in sorted(plan["cards"], key=lambda k: plan["cards"][k]["layer"]):
                if any(e["from"] in business and e["to"] == k and e["kind"] != "RESOURCE"
                       for e in plan["edges"]):
                    business.add(k)
            require(a["card"] in retry["affected"] and producer in a["parentProofs"]
                    and a["card"] in business and upstream["admissionRef"] == admission, "STALE")
            link = a["parentProofs"][producer]
            current = tx.get("delivery", ["EW11.pass", digest(admission), producer])
            require(current and current == link["evidenceRef"] and retry["deltaRef"] == link["deltaRef"],
                    "STALE")
            proof = _sealed(tx, env["projectRef"], current)
            require(proof["assignments"][producer] == retry["assignmentRef"]
                    and proof["deltaRefs"][producer] == retry["deltaRef"], "STALE")
    else:
        require(_refs(env, "Resolution") == ([previous] if previous else [])
                and (phase == "OPEN") == (previous is None), "STALE")
    target = dict(opId=op, admissionRef=admission, assignmentRef=assignment, previousRef=previous,
                  phase=phase, request=digest(env), epoch=tx.epoch)
    event = _copy(observe(phase, _copy(target)))
    _fields(event, ("source", "eventId", "target", "payload"))
    require(event["target"] == digest(target) and event["source"] == "host-receipt"
            and ident(event["eventId"]) == req["eventId"], "STALE")
    require(not tx.get("hostEvent", ["EW11.incident", req["eventId"]]), "CONFLICT")
    if phase == "OPEN":
        validated = _opening(tx, gate, env, ctx, plan, heads, a, event, previous, retry, consumer, pending)
    _last(tx, gate, env, ctx, decision)
    gate.check(tx, env, decision_ref)
    if pending is not None:
        return
    receipt = _save(tx, env, "Receipt", dict(event, operationId=op, binding=target))
    tx.once("hostEvent", ["EW11.incident", req["eventId"]], receipt)
    if consumer:
        body = _open(tx, env, ctx, plan, a, event["payload"], validated)
        body["parentResolutionRef"] = previous
    elif retry:
        release_hold(tx, ctx["run"], prior_key)
        del heads[prior_key]
        body = _open(tx, env, ctx, plan, a, event["payload"], validated)
        if retry.get("parentResolutionRef"):
            body["parentResolutionRef"] = retry["parentResolutionRef"]
        hist = history(tx, prior_key)
        rejected = hist["trials"][-1]
        hist["failed"] = sorted(set(hist["failed"]) | {rejected["route"]})
        hist["locked"] = hist["locked"] or len(hist["failed"]) >= 2
        if hist["locked"]:
            body["state"] = "ARCH_REVIEW"
        tx.put("experiment", ["history", key], hist)
        for field in ("hypotheses", "attempts", "expertRefs"):
            body[field] = retry[field]
        body["firstIncidentRef"] = retry.get("firstIncidentRef", retry["incidentRef"])
    elif previous:
        require(digest(previous) not in _active_parents(tx, scope, heads), "CONFLICT")
        body = _body(tx, previous, scope)
        _ancestors(tx, scope, heads, body)
        first = _read(tx, body["incidentRef"], "Incident", env["projectRef"])
        require(body["origin"] == assignment and body["state"] != "RESOLVED"
                and _refs(env, "Snapshot") == ([first["snapshot"]] if first["snapshot"] else []), "STALE")
        _advance(tx, env, ctx, gate, plan, body, a, receipt, event["payload"], previous, key, phase)
    else:
        body = _open(tx, env, ctx, plan, a, event["payload"], validated)
    _last(tx, gate, env, ctx, decision)
    gate.check(tx, env, decision_ref)
    body.update(operationId=op, previousRef=previous, receiptRef=receipt, assuranceRef=decision["assuranceRef"])
    result = _save(tx, env, "Resolution", body)
    heads[key] = result
    tx.put("incident", ["EW11.heads", digest(admission)], heads)
    tx.once("evidence", ["EW11.resolution", op], result)
    tx.record(op, env, tx.seq)
    return result, body


def _trial(tx, body, key, data, owner, receipt):
    _fields(data, "actor cause alternative prediction falsify method facts observation verdict".split())
    require(body["state"] == "INVESTIGATING" and data["actor"] == owner
            and data["verdict"] in ("SUPPORT", "REFUTE") and data["cause"] != data["alternative"]
            and data["prediction"] != data["falsify"] and all(type(data[k]) is str and data[k].strip()
            for k in ("cause", "alternative", "prediction", "falsify")), "SCOPE")
    method = ident(data["method"])
    _hash(data["observation"])
    facts = data["facts"]
    require(type(facts) is list and facts, "MISSING")
    for fact in facts:
        _hash(fact)
    hist = history(tx, key)
    if hist["locked"]:
        require(hist.pop("approvedNext", None) == method, "SCOPE")
    matches = [t for t in hist["trials"] if t["route"] == method]
    require(set(facts).difference(f for t in matches for f in t["facts"])
            and all(data["prediction"] != t["prediction"] for t in matches), "CONFLICT")
    require(all(t["observation"] != data["observation"] for t in hist["trials"]), "CONFLICT")
    hist["trials"].append(dict(route=method, result=receipt, verdict=data["verdict"],
                               facts=facts, prediction=data["prediction"], observation=data["observation"]))
    if data["verdict"] == "REFUTE":
        hist["failed"] = sorted(set(hist["failed"]) | {method})
        hist["locked"] = hist["locked"] or len(hist["failed"]) >= 2
        if hist["locked"]:
            body["state"] = "ARCH_REVIEW"
    else:
        body["state"] = "SUPPORTED"
    tx.put("experiment", ["history", key], hist)
    body["hypotheses"].append({k: data[k] for k in ("cause", "alternative", "prediction", "falsify")})
    body["attempts"].append(receipt)


def _consume(tx, env, gate, body, a, data, previous, owner):
    _fields(data, "assignmentRef decisionRef resolutionRef checkpoint actor applied deltaRef".split())
    require(body["state"] == "HANDOFF" and data["actor"] == owner and data["applied"] is True
            and data["decisionRef"] == body["decisionRef"] and data["resolutionRef"] == previous
            and data["checkpoint"] == body["checkpoint"], "STALE")
    ref = data["assignmentRef"]
    current = readAssignment(tx, ref, gate=gate)
    op = current["operationId"]
    require(current["attempt"] == a["attempt"] + 1 and all(current[k] == a[k] for k in
            ("admissionRef", "card", "actorRef", "route", "receiptBatchId", "baseRef"))
            and tx.get("evidence", ["EW11.sent", op]) and
            tx.get("delivery", ["EW11.delta", ref]) == data["deltaRef"], "STALE")
    delta = readDelta(tx, data["deltaRef"], gate=gate)
    require(delta["assignmentRef"] == ref and delta["changes"], "MISSING")
    row = tx._db.execute("SELECT payload FROM event WHERE project=? AND op=?", (tx.project, op)).fetchone()
    require(row, "UNKNOWN")
    reservation = strict_loads(row[0])["request"]
    require(_refs(reservation, "Resolution") == [previous] and reservation["action"] == "DISPATCH"
            and reservation["epoch"] == tx.epoch, "SCOPE")
    body.update(state="VERIFYING", consumedAt=tx.seq + 1, assignmentRef=ref, deltaRef=data["deltaRef"])


def _close(tx, env, gate, plan, body, a):
    require(body["state"] == "VERIFYING" and body["consumedAt"], "MISSING")
    admission = a["admissionRef"]
    proofs = {k: tx.get("delivery", ["EW11.pass", digest(admission), k]) for k in body["affected"]}
    require(all(proofs.values()), "MISSING")
    for k, ref in proofs.items():
        proof = _sealed(tx, env["projectRef"], ref)
        verifyRetest(tx, admission, proof["snapshot"], body["consumedAt"])
        assignment = proof["assignments"][k]
        current = readAssignment(tx, assignment, gate=gate)
        delta = readDelta(tx, proof["deltaRefs"][k], gate=gate)
        require(current["admissionRef"] == admission and current["card"] == k
                and delta["assignmentRef"] == assignment and proof["reviews"]
                and current["attempt"] > body["prior"].get(k, {}).get("attempt", 0)
                and proof["required"][k] and proof["executed"][k]["observation"]["complete"] is True,
                "STALE")
        if k == a["card"]:
            require(assignment == body["assignmentRef"] and proof["deltaRefs"][k] == body["deltaRef"], "STALE")
        for parent in plan["cards"][k]["depends"]:
            actual = current["parentProofs"][parent]
            require(actual["evidenceRef"] == tx.get("delivery", ["EW11.pass", digest(admission), parent]),
                    "STALE")
    body.update(state="RESOLVED", rechecks=proofs)


def _advance(tx, env, ctx, gate, plan, body, a, receipt, data, previous, key, phase):
    owner = plan["cards"][a["card"]]["owner"]
    if phase == "TRIAL":
        _trial(tx, body, key, data, owner, receipt)
    elif phase == "REVIEW":
        _fields(data, "actor thread contributed choice evidence nextMethod result".split())
        excluded = {ctx["session"], ctx["admission"]["user"], env["actor"],
                    *(item["owner"] for item in plan["cards"].values())}
        if _refs(env, "Snapshot"):
            snap = tx.get("evidence", _one(env, "Snapshot"))
            excluded.update(snap["excluded"])
        require(body["state"] == "ARCH_REVIEW" and data["result"] == "PASS"
                and data["choice"] in ("CONTINUE", "REPLACE", "SIMPLIFY")
                and data["contributed"] is False and
                {ident(data["actor"]), ident(data["thread"])}.isdisjoint(excluded), "SCOPE")
        _hash(data["evidence"])
        hist = history(tx, key)
        require(all(data["evidence"] not in t["facts"] + [t["observation"]]
                    for t in hist["trials"]), "CONFLICT")
        for ref in body["expertRefs"]:
            review = _read(tx, ref, "Receipt", env["projectRef"])
            require(review["binding"]["phase"] == "REVIEW"
                    and review["payload"]["evidence"] != data["evidence"], "CONFLICT")
        hist.update(locked=True, approvedNext=ident(data["nextMethod"]))
        tx.put("experiment", ["history", key], hist)
        body["expertRefs"].append(receipt)
        body["state"] = "INVESTIGATING"
    elif phase == "REPLY":
        _fields(data, ("change", "checkpoint", "compatibilityOnly"))
        _hash(data["checkpoint"])
        require(body["state"] == "SUPPORTED" and data["compatibilityOnly"] is False
                and type(data["change"]) is str and data["change"].strip(), "SCOPE")
        answer = dict(operationId=env["opId"], origin=body["origin"], incidentRef=body["incidentRef"],
                      basis=body["attempts"] + body["expertRefs"], receiptRef=receipt, **data)
        body.update(state="HANDOFF", decisionRef=_save(tx, env, "Decision", answer),
                    checkpoint=data["checkpoint"])
        tx.once("handoff", ["EW11", key], answer)
    elif phase == "CONSUME":
        _consume(tx, env, gate, body, a, data, previous, owner)
        tx.once("consumption", ["EW11", key], receipt)
    elif phase == "CLOSE":
        _fields(data, ())
        _close(tx, env, gate, plan, body, a)
        release_hold(tx, ctx["run"], key)
        tx.once("lesson", ["EW11", key], dict(scope="PROJECT", owner=tx.project, incident=body["incidentRef"],
                decision=body["decisionRef"], evidence=body["rechecks"], state="CANDIDATE"))
    elif phase == "BLOCK":
        _fields(data, "reason remaining checks alternatives".split())
        require(body["state"] in ("INVESTIGATING", "ARCH_REVIEW") and data["remaining"] == []
                and data["reason"] in ("permission", "account", "information", "product", "cost"), "SCOPE")
        _hash(data["checks"])
        _hash(data["alternatives"])
        body["blockerRef"] = receipt
    else:
        raise ValueError("SCOPE")

