"""A03 classification and verification of the controller's A02 evidence."""
from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3

from bridge.budget import budgetDecision, quotaDecision
from bridge.config_history import History, resolveAsOf
from bridge.host import REQUIRED, summarize, _time
from bridge.protocol import (LEVELS, FLOORS, make_ref, parse_envelope, validate_ref,
                             verify_ref, validate_assurance, _hash)
from bridge.registry import validateRef
from core.decode import canonical
from core.store import Transaction, digest, ident, require

_LEGACY = object()
STRICT = {"confidential", "credentials", "paid", "production", "trustRoot", "control"}


def classify(risks):
    """lowCopy attests confirmed reversible, non-sensitive, local-only effects."""
    require(type(risks) is list and all(type(r) is str for r in risks), "SCHEMA")
    if not risks or set(risks) - STRICT - {"engineering", "lowCopy"}:
        return "UNKNOWN"
    if STRICT.intersection(risks):
        return "L3"
    return "L2" if "engineering" in risks else "L1"


def reason(stop, authorized, quota, pending, floors, proved, *, rule=...,
           sameAccount=True, hardLimitReached=False):
    """Keep A03's six-argument ABI. Optional facts come from the controller."""
    if stop is True:
        return "STOP"
    if authorized is not True:
        return "DENY"
    decision = quotaDecision(quota=quota, rule={"enabled": False} if rule is ... else rule,
                             stopped=stop, pending=pending, sameAccount=sameAccount,
                             hardLimitReached=hardLimitReached)
    if decision != "CONTINUE":
        return "HOLD" if decision == "UNKNOWN" else decision
    if len(floors) != 6 or any(type(n) is not int or not 1 <= n <= 3 for n in floors):
        return "HOLD"
    return "ALLOW" if set(range(1, max(floors)+1)) <= set(proved) else "NEED_CAPABILITY"


def observe(ctx, read, project, root_id):
    """Check setup receipts before projection into the current project namespace."""
    probe = ctx["probe"]
    op = probe["opId"]
    host = verify_ref(ctx["hostRef"], "HostFacts", op, read(ctx["hostRef"]))
    identity = dict(host=ctx["host"], session=ctx["session"], account=ctx["account"], root=root_id)
    require(all(v and v.lower() != "unknown" and host[k] == v for k, v in identity.items()), "STALE")
    require(ctx["route"] in ("NATIVE", "TEAM") and host["byLevel"] == summarize(host["capabilities"])
            and host["observations"].keys() == host["capabilities"].keys(), "SCOPE")
    now = datetime.now(timezone.utc)
    rows, caps, windows = [], {}, {}
    for name, ref in host["observations"].items():
        key = digest([op, name])
        cap = verify_ref(ref, "Capability", key, read(ref))
        evidence = cap["evidenceRef"]
        obs = verify_ref(evidence, "Observation", key, read(evidence))
        common = dict(name=name, state=host["capabilities"][name], source=cap["source"],
                      observedAt=cap["observedAt"], validUntil=host["validUntil"])
        require(cap == dict(**common, evidenceRef=evidence)
                and all(obs[k] == v for k, v in dict(**common, **identity, route=ctx["route"],
                                                     envelopeDigest=digest(probe)).items()), "STALE")
        require(_time(cap["observedAt"]) <= now < _time(cap["validUntil"]), "STALE")
        if cap["state"] == "PROVED":
            _hash(obs["evidenceDigest"])
        if name == "quota":
            windows = obs["windows"]
            require(sorted(windows) == host["windowIds"], "STALE")
        if project:
            # Retain the exact setup evidence as the provenance of each projected capability.
            ref = make_ref("Capability", key, cap, project_ref=project)
            rows.append((ref, cap))
        caps[name] = ref
    host_ref = ctx["hostRef"]
    if project:
        body = dict(host, observations=caps)
        host_ref = make_ref("HostFacts", op, body, project_ref=project)
        rows.append((host_ref, body))
    quota = None
    if windows and all(type(v) is int and 0 <= v <= 100 for v in windows.values()):
        quota = min(windows.values())
    return host, host_ref, caps, quota, rows


@dataclass(frozen=True)
class BudgetContext:
    """In-process only. The controller owns the open I03 transaction and History.

    expected is this action's I28 CurrentConfig token. observed is a live
    QuotaObservation ref resolved under the same host session and authority.
    Neither a cached decision nor any part of the A1 wire can supply this port.
    """
    tx: Transaction
    history: History
    expected: dict
    observed: dict


def budgetIdentity(env, ctx):
    """Map a controller-verified A1 request to the corresponding I28 scope.

    I01 binds digest(owner.account) once, using the original host account ID.
    I28 targets the entire primary Resource ref, including its project and version.
    """
    env = parse_envelope(canonical(env))
    project = env["projectRef"]
    target = validate_ref(ctx["target"], "Resource", project_ref=project)
    require(ctx["projectRef"] == project and ctx["request"] == digest(env)
            and target in env["inputs"], "SCOPE")
    account = ident(ctx["account"])
    require(account.lower() != "unknown", "IDENTITY")
    return dict(run=ident(ctx["run"]), actor=env["actor"], epoch=env["epoch"],
                action=env["action"], target=digest(target), accountScope=digest(account))


def budgetRestriction(env, ctx, observation, *, budget):
    """Additional veto for new consumption only, before or after A03 policy.

    The controller passes the current A1 observe() result. Its original
    policy.budget must still be true independently. CONTINUE is not authority.
    STOP, QUERY, SAVE and recovery probes keep their own minimal checks and
    must not be routed through this new-spend precondition.
    """
    try:
        if ctx["stopped"] is True:
            return "STOP"
        host, _, _, quota, _ = observation
        require(type(budget) is BudgetContext and type(budget.tx) is Transaction
                and type(budget.history) is History, "SCOPE")
        tx = budget.tx
        binding = budgetIdentity(env, ctx)
        require(tx._db.in_transaction and tx.project == env["projectRef"]["key"] == host["root"]
                and tx.seq == env["expectedSeq"], "STALE")
        for field in ("host", "session", "account"):
            require(ident(ctx[field]).lower() != "unknown" and host[field] == ctx[field], "IDENTITY")
        token = validateRef(budget.expected, "EW12.CurrentConfig")
        observed = validateRef(budget.observed, "EW12.QuotaObservation")
        snapshot = canonical([env, ctx, host, token, observed])
        views = []
        current = resolveAsOf(tx, history=budget.history, expected=token, capture=views.append)
        require((current["result"], current["reason"]) == ("OK", "CURRENT"), "STALE")
        live = views[0]["context"]
        require(all(live[k] == v for k, v in binding.items()), "STALE")
        # I06 rechecks this exact token (including actor, target and scopes)
        # on both sides of the evidence read. No new transaction or permit.
        bodies = []
        check = budgetDecision(tx, history=budget.history, observed=observed,
                               expected=token, capture=bodies.append)
        if (check["result"], check["reason"]) == ("OK", "CONTINUE"):
            require(tx._db.in_transaction and tx.seq == env["expectedSeq"]
                    and snapshot == canonical([env, ctx, host, budget.expected, budget.observed]),
                    "STALE")
            # Apply the same rule to A03 too. A newer, higher reading
            # must never erase a restriction from either observation.
            stop_rule = bodies[0]["stopRule"]
            rule = {k: stop_rule[k] for k in ("enabled", "compare", "percent") if k in stop_rule}
            decision = quotaDecision(quota=quota, rule=rule, stopped=ctx["stopped"],
                                     pending=ctx["pending"], sameAccount=True, hardLimitReached=False)
            return "HOLD" if decision == "UNKNOWN" else decision
        if check["reason"] in ("SAVE", "STOP"):
            return check["reason"]
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error):
        pass
    return "HOLD"


def assess(env, ctx, observation, permitted, policy_digest, *, budget=_LEGACY):
    """Intersect A03 with the optional controller port. Omission is legacy only."""
    host, host_ref, caps, quota, _ = observation
    require(ctx["floors"].keys() == set(FLOORS[1:]), "SCHEMA")
    floors = dict(riskFloor=classify(ctx["risks"]), **ctx["floors"])
    if ctx["effect"] in ("external", "controlled") and floors["riskFloor"] != "UNKNOWN":
        floors["riskFloor"] = "L3"
    values = [LEVELS.index(f)+1 if f in LEVELS else 0 for f in floors.values()]
    level = "UNKNOWN" if 0 in values else LEVELS[max(values)-1]
    proved = [i for i, l in enumerate(LEVELS, 1) if host["byLevel"][l] == "PROVED"]
    allowed = permitted is True and (level != "L3" or ctx["separate"] is True)
    why = reason(ctx["stopped"], allowed, quota, ctx["pending"], values, proved)
    if budget is not _LEGACY and why not in ("DENY", "STOP"):
        limit = budgetRestriction(env, ctx, observation, budget=budget)
        if limit == "STOP" or (why == "ALLOW" and limit != "CONTINUE"):
            why = limit
    refs = sorted((caps[n] for n in REQUIRED.get(level, ())), key=lambda r: r["key"])
    record = dict(**floors, actionId=env["action"], epoch=env["epoch"], policyDigest=policy_digest,
                  hostRef=host_ref, requiredLevel=level, capabilityRefs=refs, reason=why,
                  outcome={"ALLOW":"ALLOW", "STOP":"DENY", "DENY":"DENY"}.get(why, "HOLD"))
    return validate_assurance(record, project_ref=env.get("projectRef"))
