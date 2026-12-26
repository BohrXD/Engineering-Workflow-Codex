"""EW/A1 trusted controller safety path. No worker callbacks or effect permit.

A PAUSE requires only the authorized control Store and a trusted gate.current
snapshot. READ rechecks one card, never dispatches. A09 gates every later
effect. The C I21 reconciler owns legacy attempts in a different namespace;
EW11 reservations can only be settled by A06 with original host receipts.
"""
from contextlib import nullcontext
from datetime import datetime, timezone

from bridge.assign import _last, _parents, _row, resourceIds
from bridge.gates import readAdmission
from bridge.budget import quotaDecision
from bridge.host import _time
from bridge.office import _copy, _fetch, _one, _refs, commitTransition, readOperation
from bridge.protocol import FLOORS, make_ref, parse_envelope, verify_ref, validate_ref
from core.decode import canonical, strict_loads
from core.store import digest, ident, require


def queryOriginal(env, decision_ref, *, gate):
    """Read the A06 receipt, with a fresh READ decision and the original pair.
    The current account cannot inherit another account's original grant.
    """
    env = parse_envelope(canonical(env))
    require(env["action"] == "READ", "SCOPE")
    with gate.authority.store._tx() as tx:
        decision = gate.check(tx, env, decision_ref)
        req = _fetch(gate, _one(env, "Request"))
        require(req["state"] == "QUERY", "SCOPE")
        ref = tx.get("evidence", ["EW11", ident(req["targetOpId"])])
        require(ref, "UNKNOWN")
        op = readOperation(tx, ref, project_ref=env.get("projectRef"))
        row = tx.get("outbox", op["outboxRef"])
        require(row and digest(row) == op["outboxRef"]["digest"] and op["state"] == "RESERVED"
                and op["requestHash"] == req["requestHash"], "STALE")
        ctx = _copy(gate.current(tx, _copy(env)))
        require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"], "STALE")
        binding = row["binding"]
        require(ctx["grant"] != binding["grant"] or all(ctx[k] == binding[k]
                for k in ("host", "account", "session")), "SCOPE")
    return commitTransition(env, decision_ref, gate=gate)


def _sealed(tx, project, ref):
    validate_ref(ref, "Evidence", project_ref=project)
    proof = tx.get("evidence", ref)
    require(proof and digest(proof) == ref["digest"] and proof["result"] == "PASS", "STALE")
    subject = tx.get("evidence", ["EW11.tested", proof["snapshot"]])
    seal = tx.get("evidence", ["EW11.seal", subject])
    require(subject and seal and seal["evidenceRef"] == ref
            and subject["digest"] == digest({k: v for k, v in proof.items() if k not in ("reviews", "result")}),
            "STALE")
    return proof


def invalidateAccepted(tx, admission_ref, affected):
    """A12 calls inside its authorized transaction and records its own event.
    Verify all affected batches before changing even one mutable pass pointer.
    """
    admission = tx.get("evidence", admission_ref)
    require(admission and digest(admission) == admission_ref["digest"], "STALE")
    project = admission["approvedScope"]["projectRef"]
    validate_ref(admission_ref, "Admission", project_ref=project)
    require(project["key"] == tx.project, "SCOPE")

    def key(card):
        return ["EW11.pass", digest(admission_ref), ident(card)]

    removed = {}
    for card in sorted(set(affected)):
        ref = tx.get("delivery", key(card))
        if not ref or card in removed:
            continue
        proof = _sealed(tx, project, ref)
        require(card in proof["assignments"] and proof["assignments"].keys() == proof["deltaRefs"].keys(),
                "STALE")
        for member, assignment in proof["assignments"].items():
            a = tx.get("evidence", assignment)
            require(a and digest(a) == assignment["digest"] and a["admissionRef"] == admission_ref
                    and a["card"] == member and a["receiptBatchId"] == proof["receiptBatchId"]
                    and tx.get("delivery", key(member)) == ref, "STALE")
            removed[member] = ref
    for member in removed:
        tx.put("delivery", key(member), None)
    return removed


def _usage(ctx, gate, env):
    limits = dict(remaining=None, observedAt=None, windows={})
    if not ctx.get("hostRef"):
        return None, limits
    probe = parse_envelope(canonical(ctx["probe"]))
    require(probe["actor"] == env["actor"] and probe["action"] == "probeHost"
            and probe["scope"] == "setup", "SCOPE")
    try:
        host = verify_ref(ctx["hostRef"], "HostFacts", probe["opId"], _fetch(gate, ctx["hostRef"]))
        key = digest([probe["opId"], "quota"])
        cap = host["observations"]["quota"]
        row = verify_ref(cap, "Capability", key, _fetch(gate, cap))
        ref = row["evidenceRef"]
        obs = verify_ref(ref, "Observation", key, _fetch(gate, ref))
    except (KeyError, OSError):
        return None, limits
    require(obs["envelopeDigest"] == digest(probe) and obs["name"] == row["name"] == "quota"
            and all(host[k] == obs[k] for k in ("account", "host", "session", "root", "validUntil"))
            and sorted(obs["windows"]) == host["windowIds"], "STALE")
    limits["observedAt"] = obs["observedAt"]
    limits["windows"] = obs["windows"]
    if not (_time(obs["observedAt"]) <= datetime.now(timezone.utc) < _time(host["validUntil"])
            and host["capabilities"]["account"] == "PROVED" and probe["epoch"] == env["epoch"]
            and all(host[k] and host[k].lower() != "unknown" and host[k] == ctx.get(k, host[k])
                    for k in ("account", "host", "session"))):
        return None, limits
    if host["capabilities"]["quota"] == row["state"] == obs["state"] == "PROVED":
        limits["remaining"] = min(obs["windows"].values())
    return dict(identity=digest([host["host"], host["account"]]), hostRef=ctx["hostRef"]), limits


def _pending(tx, project):
    rows = tx._db.execute("SELECT body FROM projection WHERE project=? AND domain='dispatch'", (tx.project,))
    pending = []
    for raw, in rows:
        ref = strict_loads(raw)
        if not isinstance(ref, dict) or ref.get("kind") != "EW11.Operation":
            continue
        op = readOperation(tx, ref, project_ref=project)
        if op["state"] != "SETTLED":
            row = _row(tx, ref, project)
            require(tx.get("dispatch", ["EW11", row["targetOpId"]]) == ref, "UNKNOWN")
            pending.append({k: row[k] for k in ("targetOpId", "requestHash", "state", "card")})
    return sorted(pending, key=lambda item: item["targetOpId"])


def _confirm_history(tx, project, before):
    for item in before["pendingOps"]:
        latest = tx.get("dispatch", ["EW11", item["targetOpId"]])
        require(latest, "UNKNOWN")
        op = readOperation(tx, latest, project_ref=project)
        row = tx.get("outbox", op["outboxRef"])
        require(row and digest(row) == op["outboxRef"]["digest"]
                and all(item[k] == row[k] for k in ("targetOpId", "requestHash", "card")), "UNKNOWN")

def _progress(tx, gate, run, project):
    """Keep compact I03 references. Never copy a grant, raw failure or workspace."""
    inputs, invalid, errors = [], [], []
    admission = tx.get("approval", ["EW11", run])
    if admission:
        a = tx.get("evidence", admission)
        require(a and digest(a) == admission["digest"] and a["approvedScope"]["projectRef"] == project,
                "STALE")
        inputs = [a["planRef"], a["approvedScope"]["baseRef"]]
        try:
            plan = _fetch(gate, a["planRef"])
        except (OSError, KeyError):
            plan = {"cards": {}}
        for card in sorted(plan["cards"]):
            ref = tx.get("delivery", ["EW11.pass", digest(admission), card], False)
            if ref is None:
                invalid.append(card)
            elif ref and ref not in inputs:
                proof = _sealed(tx, project, ref)
                require(card in proof["assignments"], "STALE")
                inputs.append(ref)
    rows = tx._db.execute("SELECT k,body FROM projection WHERE project=? AND domain='first' ORDER BY k",
                          (tx.project,))
    for key, raw in rows:
        errors.append(dict(key=key, digest=digest(strict_loads(raw))))
    return inputs, invalid, errors


def _recheck(tx, gate, env, decision_ref, ctx, before, body, prior):
    decision = gate.check(tx, env, decision_ref)
    require(ctx["effect"] == "read" and digest([gate.opa_digest, gate.profile, ctx])
            == decision["policyDigest"], "STALE")
    admission, plan = readAdmission(tx, env, gate=gate)
    require(body["inputs"] and before["inputs"][:2] == body["inputs"][:2]
            and before["cursor"] <= tx.seq and prior["lock"] == ctx["lock"]
            and prior["floor"] == admission["floorDigest"], "STALE")
    if prior["identity"] != digest([ctx["host"], ctx["account"]]):
        require(prior["grant"] != digest(ctx["grant"]), "SCOPE")
    _confirm_history(tx, env["projectRef"], before)
    card = ident(ctx["resumeCard"])
    floor = plan["actionFloors"][card]
    assurance = _fetch(gate, decision["assuranceRef"])
    require(ctx["risks"] == floor["risks"] and
            all(assurance[k] == floor[k] for k in (*FLOORS, "requiredLevel")), "SCOPE")
    ids = resourceIds(plan, card, ctx["root"])
    require(sorted(_fetch(gate, r)["id"] for r in _refs(env, "Resource")) == ids, "SCOPE")
    for key in ids:
        require(not tx._db.execute("SELECT 1 FROM resource WHERE k=?", (key,)).fetchone(), "UNKNOWN")
    held = set(body["pausedCards"]).intersection(plan["cards"])
    _parents(tx, gate, _one(env, "Admission"), plan, card, dict(held=sorted(held), busy=[]))
    _last(tx, gate, env, ctx, decision)
    gate.check(tx, env, decision_ref)


def _checkpoint(env, decision_ref, gate, control, handoff):
    project, op = env.get("projectRef"), env["opId"]
    resume = env["action"] == "READ"
    require(resume or env["action"] == "PAUSE" and not env["inputs"], "SCOPE")
    require(control is not None or not resume and callable(handoff), "SCOPE")
    if project:
        store = gate.authority.store
        require(control is None or not control.path.samefile(store.path), "SCOPE")
    with (store._tx() if project else nullcontext()) as tx, (control._tx() if control else nullcontext()) as log:
        ctx = _copy(gate.current(tx, _copy(env)))
        require(ctx["request"] == digest(env) and ctx.get("projectRef") == project, "SCOPE")
        run = ident(ctx["run"])
        cursor = tx.seq if tx else 0
        require(cursor == env["expectedSeq"] and (not tx or tx.project == project["key"]
                and tx.epoch == env["epoch"]), "STALE")
        account, limits = _usage(ctx, gate, env)
        account_ref = make_ref("Account", op, account, project_ref=project) if account else "unknown"
        pending = _pending(tx, project) if tx else []
        inputs, invalid, errors = _progress(tx, gate, run, project) if tx else ([], [], [])
        paused = {ident(k) for k in ctx.get("pausedCards", [])} | set(invalid) | {r["card"] for r in pending}
        for ref in ctx.get("firstErrors", []):
            errors.append(validate_ref(ref, project_ref=project))
        index = ["latest", project, run]
        old = log.get("recovery", index) if log else None
        previous = log.get("evidence", old) if old else None
        if old:
            require(previous and digest(previous) == old["digest"], "UNKNOWN")
        stopped = ctx["stopped"] is True or previous and previous["reason"] == "STOPPED"
        decision = quotaDecision(quota=limits["remaining"], stopped=ctx["stopped"],
                                 sameAccount=True, **ctx.get("budgetControls", dict(
                                     rule={"enabled": False}, pending=False, hardLimitReached=False)))
        reason = ("STOPPED" if stopped else "UNKNOWN" if decision == "UNKNOWN"
                  else "LOW_QUOTA" if decision == "SAVE" or ctx.get("budgetHold") == "SAVE"
                  else "PENDING" if pending else "READY")
        body = dict(accountRef=account_ref, run=run, cursor=cursor, pendingOps=pending,
                    pausedCards=sorted(paused), inputs=inputs, limits=limits, firstErrors=errors,
                    nextAction="QUERY" if reason == "PENDING" else "REAUTHORIZE" if reason == "READY"
                    else "HOLD", reason=reason)
        if resume:
            ref = _one(env, "Checkpoint")
            before = log.get("evidence", ref)
            prior = log.get("evidence", ["EW11.context", ref])
            require(before and prior and digest(before) == ref["digest"] and before["run"] == run, "STALE")
            require(not stopped and before["reason"] != "STOPPED", "STOPPED")
            require(reason in ("READY", "PENDING"), "UNKNOWN")
            if tx:
                _recheck(tx, gate, env, decision_ref, ctx, before, body, prior)
            else:
                require(env["inputs"] == [ref] and prior["hostRef"] != ctx["hostRef"], "STALE")
            body.update(reason="RECHECKED", nextAction="REAUTHORIZE")
        result = make_ref("Checkpoint", op, body, project_ref=project)
        if not log:
            handoff(dict(persisted=False, checkpointRef=result, checkpoint=body, account=account))
            return result
        context = dict(hostRef=ctx.get("hostRef"), grant=digest(ctx.get("grant")),
                       identity=account["identity"] if account else None, lock=ctx.get("lock"), floor=None)
        if tx and inputs:
            a = tx.get("evidence", tx.get("approval", ["EW11", run]))
            context.update(floor=a["floorDigest"], lock=a["approvedScope"]["lock"],
                           grant=digest(a["userGrant"]["receipt"]),
                           identity=digest([a["approvedScope"]["host"], a["approvedScope"]["account"]]))
        request = dict(envelope=digest(env), decision=decision_ref, result=result, context=digest(context))
        if log.previous(op, request):
            require(log.get("evidence", result) == body, "STALE")
            return result
        if resume:
            require(ref == old, "STALE")
        if account:
            log.once("evidence", account_ref, account)
        log.once("evidence", result, body)
        log.once("evidence", ["EW11.context", result], context)
        log.put("recovery", index, result)
        log.record(op, request, log.seq)
        return result


def reconcileCheckpoint(env, decision_ref=None, *, gate, control, handoff=None):
    """Trusted current(None, env) for setup supplies request, run, stopped,
    probe and hostRef. Project READ adds resumeCard and usual A08 context.
    Supply an independent authorized I03 Store. Without persistence permission
    use control=None and the current authorized session's handoff callback.
    """
    try:
        return _checkpoint(parse_envelope(canonical(env)), decision_ref, gate, control, handoff)
    except KeyError as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError("SCHEMA") from exc
    except OSError as exc:
        raise ValueError("UNKNOWN") from exc
    except ValueError as exc:
        if str(exc) in {"SCHEMA", "MISSING", "SCOPE", "STALE", "STOPPED", "UNKNOWN", "CONFLICT"}:
            raise
        raise ValueError("SCOPE") from exc

