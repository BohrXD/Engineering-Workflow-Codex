"""A08. Controller-owned plan review and admission. No dispatch effects.

ActionGate.current supplies admission from authenticated controller state only:
planRef, compileEnv (the A07 request), user, explicit, reviewRefs, approvalRef.
It must check goal and grant coverage for this exact plan and pin the user's
original decision when present. Never populate these from worker claims.
resolve reads I16 originals and the independent A07 Oracle. origins looks up
host review events. A09+ must still run A03 for each effect inside A06.
"""
from datetime import datetime, timezone
from pathlib import Path

from adapters.isolation import _dir
from bridge.coverage import compilePlan
from bridge.host import _time
from bridge.office import _baseline, _copy, _current, _fetch, _one, _refs
from bridge.protocol import _fields, make_ref, parse_envelope, validate_ref, verify_ref
from core.decode import canonical
from core.review import sealReview
from core.store import digest, ident, require


def reviewScope(compile_env, plan_ref, plan):
    """C ReviewScope body, keyed by A07 opId. Both lenses cover the whole plan."""
    authors = {compile_env["actor"], *(c["owner"] for c in plan["cards"].values())}
    return dict(candidate=plan_ref["digest"], stage="design", action="plan",
                objects=sorted(plan), excluded=[], authors=sorted(authors),
                requiredInputs=[digest(compile_env), digest(plan_ref),
                                *[digest(r) for r in compile_env["inputs"]]])


def _review(tx, gate, ctx, env, plan, resolve, origins):
    control = ctx["admission"]
    source, ref = control["compileEnv"], control["planRef"]
    boundary = reviewScope(source, ref, plan)
    scope = dict(kind="ReviewScope", version="1.0.0", key=source["opId"], digest=digest(boundary))
    reports = []
    for wire in control["reviewRefs"]:
        body = _fetch(gate, wire)
        verify_ref(wire, "Review", body["lens"], body, project_ref=env["projectRef"])
        reports.append(dict(kind="Review", key=body["lens"], version="1.0.0", digest=wire["digest"]))
    require(len(reports) == 2, "MISSING")
    excluded = {env["actor"], control["user"], ctx["session"]}
    seen = set()

    def origin(actor, report):
        meta = _copy(origins(actor, report))
        pair = {actor, meta["thread"]}
        require(pair.isdisjoint(excluded | seen), "SCOPE")
        seen.update(pair)
        return meta

    sealReview(ref["digest"], scope, required={"design": boundary["objects"]},
               report_refs=reports, resolve=resolve, origins=origin, authority=gate.authority,
               grant_ref=ctx["grant"], context=dict(actor=env["actor"], run=ctx["run"],
                                                     baseline=ctx["baseline"], tx=tx))


def _scope(ctx, env, plan):
    control = ctx["admission"]
    _fields(control, "planRef compileEnv user explicit reviewRefs approvalRef".split())
    require(type(control["explicit"]) is bool and type(control["reviewRefs"]) is list, "SCHEMA")
    source = parse_envelope(canonical(control["compileEnv"]))
    project = env["projectRef"]
    require(source["projectRef"] == project and source["epoch"] == env["epoch"]
            and source["actor"] == env["actor"] and source["action"] == "compilePlan", "SCOPE")
    verify_ref(control["planRef"], "Plan", source["opId"], plan, project_ref=project)
    require(ctx["plan"] == control["planRef"]["digest"] and ctx["baseline"] == plan["baseRef"]["digest"]
            and _one(env, "Baseline") == plan["baseRef"], "STALE")
    return dict(projectRef=project, actor=env["actor"], user=ident(control["user"]),
                run=ctx["run"], host=ctx["host"], account=ctx["account"], session=ctx["session"],
                route=ctx["route"], lock=ctx["lock"], baseRef=plan["baseRef"], goalHash=plan["goalHash"],
                compileHash=digest(source), batchDigest=digest(plan["receiptBatches"]),
                explicit=control["explicit"], phase="implement")


def _owner(tx, gate, env, ctx, action):
    grant, owner = gate.authority._verified(tx, ctx["grant"], env["actor"], ctx["run"],
                                            ctx["baseline"], action)
    require(owner["user"] == ctx["admission"]["user"] and owner["user"] != env["actor"], "SCOPE")
    return grant


def _authorize(tx, gate, env, ctx, common):
    control = ctx["admission"]
    ref = control["approvalRef"]
    active = tx.get("approval", ["EW11", ctx["run"]])
    if not control["explicit"]:
        # The same run cannot quietly discard an owner-mandated checkpoint.
        if active:
            last = tx.get("evidence", active)
            require(last["approvedScope"]["explicit"] is False, "SCOPE")
        require(ref is None, "SCOPE")
    elif ref is None:
        return "WAIT_APPROVAL"
    else:
        decision = _fetch(gate, ref)
        waiting = validate_ref(decision["waitingRef"], "Admission", project_ref=env["projectRef"])
        require(waiting == active, "STALE")
        prior = tx.get("evidence", waiting)
        require(prior and digest(prior) == waiting["digest"] and prior["state"] == "WAIT_APPROVAL"
                and all(prior[k] == v for k, v in common.items()), "STALE")
        require(_time(prior["validUntil"]) > datetime.now(timezone.utc), "STALE")
        expected = dict(source=decision["source"], user=control["user"], decision="APPROVE",
                        phase="implement", waitingRef=waiting, grantOrigin=ctx["grant"],
                        epoch=env["epoch"], run=ctx["run"], planRef=common["planRef"],
                        floorDigest=common["floorDigest"])
        require(decision["source"] in ("host-receipt", "owner-console")
                and canonical(decision) == canonical(expected), "SCOPE")
    _owner(tx, gate, env, ctx, "IMPLEMENT")
    _owner(tx, gate, env, ctx, "DISPATCH")
    return "APPROVED"


def _admit(tx, env, decision_ref, gate, resolve, origins):
    project, op = env["projectRef"], env["opId"]
    ctx = _current(gate, tx, env)
    control = ctx["admission"]
    ref = _one(env, "Plan")
    require(ctx["effect"] == "read" and ref == control["planRef"]
            and _refs(env, "Review") == control["reviewRefs"]
            and _refs(env, "Approval") == ([] if control["approvalRef"] is None
                                           else [control["approvalRef"]]), "SCOPE")
    previous = tx.get("evidence", ["EW11.admission", op])
    if previous:
        _owner(tx, gate, env, ctx, "READ")
        require(tx.previous(op, env) and previous["context"] == digest(ctx), "STALE")
        return previous["ref"], tx.get("evidence", previous["ref"])
    decision = gate.check(tx, env, decision_ref)
    require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"], "STALE")
    _owner(tx, gate, env, ctx, "REVIEW")
    plan = _fetch(gate, ref)
    scope = _scope(ctx, env, plan)
    provider = _fetch(gate, plan["providerRef"])
    require(ctx["lock"] == provider["lockRef"]["digest"], "STALE")
    common = dict(planRef=ref, reviewRefs=control["reviewRefs"], approvedScope=scope,
                  floorDigest=digest(plan["actionFloors"]), epoch=tx.epoch)
    state = _authorize(tx, gate, env, ctx, common)
    compiled = compilePlan(control["compileEnv"], read=gate.read, read_oracle=resolve,
                           emit=lambda *_: None)
    require(compiled == ref, "STALE")
    if control["approvalRef"] is None:
        _review(tx, gate, ctx, env, plan, resolve, origins)
    _baseline(gate, env, ctx, digest(_dir(Path(ctx["root"]))))
    gate.check(tx, env, decision_ref)
    body = dict(**common, state=state, validUntil=decision["expires"],
                userGrant=dict(receipt=ctx["grant"], approvalRef=control["approvalRef"]))
    result = make_ref("Admission", op, body, project_ref=project)
    tx.once("evidence", result, body)
    tx.once("evidence", ["EW11.admission", op], dict(ref=result, context=digest(ctx)))
    tx.put("approval", ["EW11", ctx["run"]], result)
    tx.record(op, env, env["expectedSeq"])
    return result, body


def admitPlan(env, decision_ref, *, gate, resolve, origins):
    """REVIEW with Resource, Baseline, Plan, two EW11.Review records and optional Approval.

    Lens IDs design and total are the local keys of both EW11 and C Review
    references. Explicit approval links a previously recorded WAIT_APPROVAL.
    A fresh opId is needed for that subsequent decision, not another review.
    """
    env = parse_envelope(canonical(env))
    require(env["scope"] == "project" and env["action"] == "REVIEW", "SCOPE")
    try:
        with gate.authority.store._tx() as tx:
            ref, body = _admit(tx, env, decision_ref, gate, resolve, origins)
        gate.emit(ref, body)
        return ref
    except KeyError as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError("SCHEMA") from exc
    except ValueError as exc:
        if str(exc) in {"SCHEMA", "MISSING", "STALE", "SCOPE", "CONFLICT", "UNKNOWN", "STOPPED"}:
            raise
        raise ValueError("UNKNOWN" if str(exc) in {"UNAVAILABLE", "TIMEOUT"} else "SCOPE") from exc


def readAdmission(tx, env, *, gate):
    """Inside A06, recheck the current approved plan before any card-level effects."""
    env = parse_envelope(canonical(env))
    ref = _one(env, "Admission")
    ctx = _current(gate, tx, env)
    require(ref == tx.get("approval", ["EW11", ctx["run"]]), "STALE")
    body = tx.get("evidence", ref)
    require(body and body["state"] == "APPROVED" and body["epoch"] == tx.epoch
            and digest(body) == ref["digest"], "SCOPE")
    control = ctx["admission"]
    require(body["planRef"] == control["planRef"] and body["reviewRefs"] == control["reviewRefs"]
            and body["userGrant"] == dict(receipt=ctx["grant"], approvalRef=control["approvalRef"]), "STALE")
    plan = _fetch(gate, body["planRef"])
    require(body["approvedScope"] == _scope(ctx, env, plan)
            and body["floorDigest"] == digest(plan["actionFloors"]), "STALE")
    require(_current(gate, tx, env) == ctx, "STALE")
    _owner(tx, gate, env, ctx, env["action"])
    require(_time(body["validUntil"]) > datetime.now(timezone.utc), "STALE")
    return body, plan


def admitBound(tx, *, ports, expected, event=None, capture=None):
    """Advance one I11 revision. A08 admission remains an independent transaction."""
    from bridge.obligations import bind
    return bind(tx, ports, expected, capture, mode="advance", event=event)


def readBound(tx, *, ports, expected, capture=None):
    """Recover the current I11 stage using the held project transaction."""
    from bridge.obligations import bind
    return bind(tx, ports, expected, capture, mode="read")
