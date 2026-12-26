"""EW12/I31. Controller-only accounting in the existing I03 transaction.

history is I28 History. Its resolver supplies original authenticated, normalized
evidence per round-cost.schema.json, including current limits and observations.
authorize(tx, mode, context, request) must attest the exact references, owner,
scope and source lifetimes. FORECAST and RESERVE require the one authoritative
pool controller, current window/segment and verified cap or vendor guarantee.
RESERVE additionally requires prior display of the plan and the exact action,
operation, attempt and worst-case cost. NOTIFIED checks delivery of a revised
estimate. PAY checks the separate fee grant for that action and rate. SETTLE
checks the original operation and provider evidence. REPORT and SAVE require
independent read and checkpoint rights. Callbacks are read-only, serialized
with I03, and must not reopen the database. No client-supplied authority.

Each forecast binds its own action, target and optional card, including the
current I28 token. Distinct targets register independently. New spending always
checks current eligibility, then compares the token before touching balances.
One project namespace owns a pool, across cards, runs and rounds. Never attest
a shared hard budget to two controllers. The caller must verify the same
reservation, task ticket and fresh permit together before any actual effect.
Neither a reservation nor its replay grants dispatch, purchase or retry.
"""
from datetime import datetime
from pathlib import Path
import re
import sqlite3

from bridge.budget import budgetDecision
from bridge.config_history import resolveAsOf
from bridge.registry import makeRef, readRecord, record, validateRef
from core.decode import canonical, strict_loads
from core.store import digest, ident, natural, require


_DEFS = strict_loads((Path(__file__).resolve().parents[1] /
                      "contracts/round-cost.schema.json").read_bytes())["$defs"]
_NS = ["EW12", "I31"]
_DETAIL = "EW12.CostDetail"
_ERRORS = (ValueError, TypeError, KeyError, OSError, sqlite3.Error)


def _copy(value):
    return strict_loads(canonical(value))


def _reply(result, reason, *refs):
    ok = result == "OK"
    steps = ["QUERY", "SAVE", "STOP"] if not ok else []
    if reason == "REFORECAST":
        steps.insert(0, "FORECAST")
    return dict(result=result, reason=reason, refs=list(refs), held=[] if ok else ["cost"], next=steps)


def _failure(exc):
    code = str(exc)
    if code in ("STALE", "CONFLICT"):
        return _reply(code, code)
    if code in ("SCOPE", "SCHEMA", "REVOKED", "IDENTITY"):
        return _reply("DENY", code)
    return _reply("HOLD", code if code in ("MISSING", "NOTIFIED", "FEE_GRANT") else "UNKNOWN")


def _shape(kind, data):
    spec = _DEFS[kind]
    require(type(data) is dict and set(spec["required"]) <= data.keys()
            <= spec["properties"].keys(), "SCHEMA")
    for key, value in data.items():
        desc = spec["properties"][key]
        name = desc.get("$ref", "").split("/")[-1]
        if name == "id":
            ident(value)
        elif name == "ref":
            validateRef(value)
        elif name == "u":
            natural(value)
        elif name == "text":
            require(type(value) is str and value, "SCHEMA")
        elif name == "range":
            require(value == "UNKNOWN" or (type(value) is list and len(value) == 2
                    and natural(value[0]) <= natural(value[1])), "SCHEMA")
        elif "enum" in desc:
            require(value in desc["enum"], "SCHEMA")
        elif "const" in desc:
            require(value is desc["const"], "SCHEMA")
        elif key == "accountScope":
            require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value), "SCHEMA")
        elif key == "currency":
            require(type(value) is str and re.fullmatch("[A-Z]{3}", value), "SCHEMA")
        elif key == "eta":
            if value != "UNKNOWN":
                require(type(value) is str and re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value), "SCHEMA")
                datetime.fromisoformat(value)
        elif key == "windows":
            require(type(value) is dict and value, "SCHEMA")
            for window, n in value.items():
                require(ident(window) and natural(n) <= 100, "SCHEMA")
        elif key == "stages":
            require(type(value) is dict and value.keys() == set(desc["required"]), "SCHEMA")
            for stage in value.values():
                _shape("stage", stage)
        elif key == "concurrency":
            require(natural(value) > 0, "SCHEMA")
        elif key == "paid":
            require(type(value) is bool, "SCHEMA")
        else:
            raise ValueError("SCHEMA")
    if kind == "CostLimits":
        money = data["unit"] == "MINOR"
        require(("currency" in data) == money and ("feeGrant" not in data or money), "SCHEMA")
        if "feeGrant" in data:
            validateRef(data["feeGrant"], "Evidence")
    elif kind == "CostPlan":
        require(("previous" in data) == ("reason" in data), "SCHEMA")
    elif kind == "CostReceipt":
        state, source = data["state"], data["source"]
        paid = state in ("POSTED", "CORRECTED")
        require(("amount" in data) == paid and ("previous" in data) == (state == "CORRECTED")
                and ("windows" in data) == (source == "WINDOW"), "SCHEMA")
        for key in ("unbilled", "released"):
            require((key in data) == (state == "RELEASED"), "SCHEMA")
        if paid:
            require(source in ("BILL", "VENDOR", "METER"), "SCHEMA")
        if state == "RELEASED":
            require(source in ("BILL", "VENDOR"), "SCHEMA")


def _pool(limits):
    return digest([limits[k] for k in ("accountScope", "domain", "window", "unit")]
                  + [limits.get("currency", "")])


def _load(tx, run, ref):
    env = readRecord(tx, ref, run=run, kind="RoundCost")
    row = env["body"]["ledger"]
    ptr = validateRef(row["provenance"], _DETAIL)
    facts = tx.get("evidence", [*_NS, ptr["key"]])
    require(facts is not None and digest(facts) == ptr["digest"] == ptr["key"]
            and env["expectedSeq"] < tx.seq, "STALE")
    return env, row, facts


def _head(tx, op):
    return tx.get("control", [*_NS, "head", op])


class _Session:
    def __init__(self, tx, history, authorize, mode, req):
        self.tx, self.history, self.authorize = tx, history, authorize
        self.req = _copy(req)
        self.ctx = _copy(history.current(tx))
        ctx = self.ctx
        self.run = ident(ctx["run"])
        self.round = ident(ctx["scopes"]["ROUND"])
        self.rights = [mode]
        self.check()
        root = readRecord(tx, ctx["root"], run=self.run, kind="Root")["body"]["anchor"]
        require(ctx["scopes"]["PROJECT"] == tx.project and
                root["accountScope"] == ctx["accountScope"] == ctx["scopes"]["USER"], "IDENTITY")
        self.index = [*_NS, "round", self.run, self.round, ctx["accountScope"]]
        self.inputs = [ctx["root"]]
        self.pinned = {}
        self.budget = None

    def check(self):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == self.tx.epoch
                and self.tx.get("control", ["EW12", "root"]) == ctx["root"], "STALE")
        for mode in self.rights:
            require(self.authorize(self.tx, mode, _copy(ctx), _copy(self.req)) is True,
                    {"PAY": "FEE_GRANT", "NOTIFIED": "NOTIFIED"}.get(mode, "REVOKED"))
        return True

    def source(self, ref, kind):
        ref = validateRef(ref, "EW12." + kind)
        data = self.history.resolve(self.tx, ref.copy())
        require(data is not None, "MISSING")
        data = _copy(data)
        require(digest(data) == ref["digest"], "STALE")
        _shape(kind, data)
        self.inputs.append(ref)
        return data

    def quota(self, observed):
        bodies = []
        check = budgetDecision(self.tx, history=self.history, observed=observed, capture=bodies.append)
        if check["result"] != "OK":
            return check
        self.budget, = bodies
        self.inputs.extend(check["refs"][1:])
        self.sample = _copy(self.history.resolve(self.tx, observed.copy()))
        require(digest(self.sample) == observed["digest"], "STALE")

    def read(self, ref, expected=None):
        env, row, facts = _load(self.tx, self.run, ref)
        require(env["inputs"] and row["round"] == self.round and row["accountScope"] == self.ctx["accountScope"]
                and env["inputs"][0] == self.ctx["root"], "IDENTITY")
        require(expected is None or row["state"] == expected, "SCOPE")
        return env, row, facts

    def append(self, op, row, detail, before=None, once=None):
        tx, ctx = self.tx, self.ctx
        last = tx.get("control", self.index)
        if last:
            detail["last"] = last
        revision = 1
        if before:
            prior, _, _ = self.read(before)
            revision = prior["revision"] + 1
            row["previous"] = before
        if self.budget:
            detail.update(budget=self.budget, observation=self.sample)
        key = digest(detail)
        row["provenance"] = dict(kind=_DETAIL, key=key, version="1.0.0", digest=key)
        env = dict(schema="EW12/1", project=tx.project, run=self.run, kind="RoundCost",
                   opId=op, actor=ctx["actor"], revision=revision, epoch=tx.epoch,
                   expectedSeq=tx.seq, at=ctx["at"], body=dict(ledger=row),
                   inputs=list({digest(r): r for r in self.inputs}.values()))
        ref = makeRef(env)
        if once:
            tx.once("evidence", once, ref)
        tx.once("evidence", [*_NS, key], detail)
        tx.put("control", self.index, ref)
        tx.put("control", [*_NS, "head", op], ref)

        def resolve(tx, item):
            if item == row["provenance"]:
                return tx.get("evidence", [*_NS, key])
            if digest(item) in self.pinned:
                return self.pinned[digest(item)]
            return self.history.resolve(tx, item)

        def recheck(tx, env):
            if self.budget:
                rule = self.budget["stopRule"]
                reply = budgetDecision(tx, history=self.history, observed=rule["observed"],
                                       expected=rule["until"])
                require(reply["result"] == "OK", "STALE")
            return self.check()

        return record(tx, env, before=before, resolve=resolve, authorize=recheck)


def _account(tx, pool, cutoff=None):
    """Only aggregate balances cross a round boundary, never other tickets."""
    pointer = tx.get("control", [*_NS, "pool", pool])
    last = tx.seq + 1
    while pointer:
        item = tx.get("evidence", [*_NS, "balance", pointer])
        require(item is not None and digest(item) == pointer and item["pool"] == pool
                and item["seq"] < last, "STALE")
        if cutoff is None or item["seq"] <= cutoff:
            return item["balance"]
        last, pointer = item["seq"], item.get("previous")
    require(cutoff is None, "MISSING")
    return dict(net=0, reserved=0, conflicts=0, hardPending=0)


def _save_account(tx, pool, account):
    key = [*_NS, "pool", pool]
    item = dict(pool=pool, seq=tx.seq + 1, balance=account)
    previous = tx.get("control", key)
    if previous:
        item["previous"] = previous
    pointer = digest(item)
    tx.once("evidence", [*_NS, "balance", pointer], item)
    tx.put("control", key, pointer)


def _available(account):
    return account["cap"] - account["net"] - account["reserved"]


def _estimate(session):
    tx, req = session.tx, session.req
    plan = session.source(req["plan"], "CostPlan")
    limits = session.source(req["limits"], "CostLimits")
    require(limits["project"] == tx.project and limits["accountScope"] == session.ctx["accountScope"]
            and plan["round"] == session.round and plan["limits"] == req["limits"], "IDENTITY")
    decision = session.quota(req["observed"])
    if decision:
        return decision
    require(limits["window"] in session.sample["windows"], "STALE")
    pool = _pool(limits)
    account = _account(tx, pool)
    active = account.get("limits")
    if active != req["limits"]:
        require(limits.get("supersedes") == active, "STALE")
        account["limits"] = req["limits"]
        account.pop("cap", None)
        if "cap" in limits:
            account["cap"] = limits["cap"]
    context = dict(action=session.ctx["action"], target=session.ctx["target"])
    if "CARD" in session.ctx["scopes"]:
        context["card"] = session.ctx["scopes"]["CARD"]
    op = digest([session.index, "forecast", pool, limits["segment"], context])
    prior = _head(tx, op)
    detail = dict(plan=plan, limits=limits, pool=pool, balance=account, context=context)
    if prior:
        env, old, data = session.read(prior, "ESTIMATED")
        unchanged = (env["epoch"] == tx.epoch and old["limits"] == req["limits"]
                     and data["budget"]["stopRule"]["until"] == session.budget["stopRule"]["until"]
                     and all(data["plan"][k] == plan[k] for k in
                             ("goal", "scope", "model", "effort", "concurrency")))
        if old["forecast"] == req["plan"]:
            require(unchanged, "STALE")
            session.check()
            return _reply("OK", "ESTIMATED", prior)
        if unchanged:
            detail["frozen"] = data.get("frozen", prior)
    require(plan.get("previous") == prior, "STALE")
    row = dict(round=session.round, accountScope=limits["accountScope"], forecast=req["plan"],
               limits=req["limits"], unit=limits["unit"], segment=limits["segment"],
               operation=op, state="ESTIMATED", reservation=0)
    _save_account(tx, pool, account)
    return _reply("OK", "ESTIMATED", session.append(op, row, detail, prior))


def _reserve(session):
    tx, req = session.tx, session.req
    env, row, info = session.read(req["forecast"], "ESTIMATED")
    intent = session.source(req["intent"], "CostIntent")
    require(intent["forecast"] == req["forecast"], "STALE")
    pool, limits = info["pool"], info["limits"]
    base = [*_NS, "operation", pool, row["segment"], intent["operation"]]
    op = digest([base, intent["attempt"]])
    original = tx.get("evidence", [*_NS, "reservation", op])
    if original:
        _, _, old = session.read(original, "RESERVED")
        require(old["intent"] == intent, "CONFLICT")
        session.check()
        return _reply("HOLD", "REPLAY", original, _head(tx, op))
    decision = session.quota(req["observed"])
    if decision:
        return decision
    require(env["epoch"] == tx.epoch and _head(tx, env["opId"]) == req["forecast"]
            and info["budget"]["stopRule"]["until"] == session.budget["stopRule"]["until"]
            and limits["window"] in session.sample["windows"], "STALE")
    account = _account(tx, pool)
    require(account["limits"] == row["limits"], "STALE")
    last = tx.get("control", base)
    if last:
        _, prior, data = _load(tx, last["run"], _head(tx, last["op"]))
        require(data["intent"]["attempt"] < intent["attempt"], "CONFLICT")
        if prior["state"] in ("RESERVED", "RECONCILING"):
            return _reply("HOLD", "RECONCILING")
    cost = intent["worst"]
    if account["conflicts"]:
        return _reply("HOLD", "RECONCILING")
    if "cap" in limits:
        if limits["assurance"] == "SHARED" or cost == 0:
            return _reply("HOLD", "UNPROVEN_BOUND")
        if cost > _available(account):
            return _reply("HOLD", "HARD_LIMIT")
    money = limits["unit"] == "MINOR"
    if intent["paid"] != money:
        return _reply("HOLD", "FEE_GRANT")
    if money:
        require("feeGrant" in limits and cost > 0 and limits["assurance"] != "SHARED", "FEE_GRANT")
        views = []
        current = resolveAsOf(tx, history=session.history, expected=session.budget["stopRule"]["until"],
                              capture=views.append)
        require(current["result"] == "OK" and
                limits["feeGrant"] in views[0]["effective"]["values"]["grants"], "FEE_GRANT")
        session.inputs.append(limits["feeGrant"])
        session.rights.append("PAY")
    if "previous" in info["plan"]:
        session.rights.append("NOTIFIED")
    session.check()
    key = [*_NS, "spent", env["opId"]]
    spent = tx.get("control", key, 0)
    estimate = info["plan"]["estimate"]
    if estimate != "UNKNOWN" and spent + cost > estimate[1]:
        return _reply("HOLD", "REFORECAST", req["forecast"])
    account["reserved"] = natural(account["reserved"] + cost)
    account["hardPending"] += int("cap" in limits or money)
    detail = dict(intent=intent, estimate=req["forecast"], pool=pool, balance=account)
    session.inputs.append(req["forecast"])
    row = {k: row[k] for k in ("round", "segment", "limits", "forecast", "accountScope", "unit")}
    row.update(operation=intent["operation"], state="RESERVED", reservation=cost)
    tx.put("control", key, natural(spent + cost))
    tx.put("control", base, dict(op=op, run=session.run))
    _save_account(tx, pool, account)
    ref = session.append(op, row, detail, once=[*_NS, "reservation", op])
    return _reply("OK", "RESERVED", ref)


def _outcome(ref, row, detail):
    if detail.get("conflict"):
        return _reply("CONFLICT", "RECONCILING", ref)
    if row["state"] == "RECONCILING":
        return _reply("HOLD", "RECONCILING", ref)
    return _reply("OK", row["state"], ref)


def _settle(session):
    tx, req = session.tx, session.req
    ticket = req["reservation"]
    env, reservation, origin = session.read(ticket, "RESERVED")
    op = env["opId"]
    require(ticket == tx.get("evidence", [*_NS, "reservation", op]), "STALE")
    previous = _head(tx, op)
    _, prior, old = session.read(previous)
    plan_env, _, plan = session.read(origin["estimate"], "ESTIMATED")
    limits = plan["limits"]
    if "receipt" in req:
        receipt = session.source(req["receipt"], "CostReceipt")
        require(receipt["reservation"] == ticket, "IDENTITY")
    else:
        receipt = dict(reservation=ticket, state="UNKNOWN", source="UNKNOWN", reason="MISSING")
    once = [*_NS, "receipt", op, digest(receipt)]
    duplicate = tx.get("evidence", once)
    if duplicate:
        _, row, detail = session.read(duplicate)
        session.check()
        return _outcome(duplicate, row, detail)
    state = receipt["state"]
    if state in ("POSTED", "CORRECTED"):
        require(limits["assurance"] != "SHARED" and limits["unit"] != "PERCENT", "SCOPE")
        require(limits["unit"] != "MINOR" or receipt["source"] in ("BILL", "VENDOR"), "SCOPE")
    if "windows" in receipt:
        require(limits["window"] in receipt["windows"], "IDENTITY")
    pool = origin["pool"]
    account = _account(tx, pool)
    key = [*_NS, "spent", plan_env["opId"]]
    spent = tx.get("control", key)
    prior_amount = old.get("confirmed")
    conflict = old.get("conflict", False)
    if state == "CORRECTED":
        require(receipt["previous"] == previous, "STALE")
        require(prior_amount is not None or conflict, "CONFLICT")
    elif conflict or prior["state"] in ("POSTED", "CORRECTED", "RELEASED"):
        # Retain the previously confirmed net amount, lock the pool and record
        # the conflicting original. A verified replacement must name this head.
        state = "CONFLICT"
    row = {k: reservation[k] for k in ("round", "segment", "limits", "forecast",
                                      "accountScope", "unit", "operation")}
    detail = dict(intent=origin["intent"], estimate=origin["estimate"], receipt=receipt,
                  pool=pool, balance=account, reservation=ticket)
    if "cap" in limits or origin["intent"]["paid"]:
        was_pending = prior["state"] in ("RESERVED", "RECONCILING")
        pending = state in ("UNKNOWN", "CONFLICT")
        account["hardPending"] = natural(account["hardPending"] + int(pending) - int(was_pending))
    if state in ("UNKNOWN", "CONFLICT"):
        row.update(state="RECONCILING", reservation=prior["reservation"])
        if prior_amount is not None:
            detail["confirmed"] = prior_amount
        if state == "CONFLICT":
            detail["conflict"] = True
            account["conflicts"] += int(not conflict)
    else:
        amount = receipt.get("amount", 0)
        delta = amount - old.get("confirmed", 0)
        account["net"] = natural(account["net"] + delta)
        account["reserved"] = natural(account["reserved"] - prior["reservation"])
        account["conflicts"] = natural(account["conflicts"] - int(conflict))
        spent = natural(spent + delta - prior["reservation"])
        tx.put("control", key, spent)
        row.update(state=state, reservation=0)
        if state != "RELEASED":
            row["amount"] = detail["confirmed"] = amount
            estimate = plan["plan"]["estimate"]
            if (amount > reservation["reservation"] or
                    ("cap" in account and _available(account) <= 0) or
                    (estimate != "UNKNOWN" and spent > estimate[1])):
                detail["deviation"] = receipt["reason"]
    session.inputs.append(ticket)
    # Settlement and recovery use the immutable original terms. Revocation
    # blocks spending but must not erase a liability or require a new grant.
    session.pinned = {digest(row["forecast"]): plan["plan"], digest(row["limits"]): limits}
    _save_account(tx, pool, account)
    result = session.append(op, row, detail, previous, once)
    return _outcome(result, row, detail)


def _events(session, cutoff):
    ref = session.tx.get("control", session.index)
    previous_seq = session.tx.seq + 1
    events = []
    while ref:
        env, row, data = session.read(ref)
        seq = env["expectedSeq"] + 1
        require(seq < previous_seq, "STALE")
        if seq <= cutoff:
            events.append((ref, env, row, data))
        ref = data.get("last")
        previous_seq = seq
    return reversed(events)


def _project(session, cutoff):
    sections, balances, entries, events = {}, {}, {}, []
    for ref, env, row, data in _events(session, cutoff):
        events.append(ref)
        pool = data["pool"]
        if pool not in balances:
            balances[pool] = _account(session.tx, pool, cutoff)
        identity = (pool, row["segment"])
        if row["state"] == "ESTIMATED":
            section = sections.setdefault(identity, dict(forecasts={}, entries=[],
                unknown=[], deviations=[], byStage={}, reserved=0, releasable=[]))
            targets = section["forecasts"]
            view = targets.setdefault(env["opId"], dict(original=data["plan"], context=data["context"]))
            view.update(current=data["plan"], forecast=ref, frozen=data.get("frozen", ref),
                        windows=data["observation"]["windows"])
            if len(targets) == 1 or ref == session.req["forecast"]:
                section["selected"] = env["opId"]
            section["limits"] = data["limits"]
            if "previous" in data["plan"]:
                section["deviations"].append(dict(ref=ref, reason=data["plan"]["reason"]))
        else:
            section = sections[identity]
            entry = entries.setdefault(env["opId"], dict(intent=data["intent"], history=[]))
            if row["state"] == "RESERVED":
                section["entries"].append(entry)
                entry["reservation"] = ref
            entry["history"].append(ref)
            entry.update(state=row["state"], reserved=row["reservation"])
            if "receipt" in data:
                entry["receipt"] = data["receipt"]
            if "confirmed" in data:
                entry["confirmed"] = data["confirmed"]
            if "deviation" in data:
                section["deviations"].append(dict(ref=ref, reason=data["deviation"]))
    require(events, "MISSING")
    hard_pending = False
    unknown = []
    for (pool, segment), section in sections.items():
        section.update(section["forecasts"][section.pop("selected")])
        section["forecasts"] = list(section["forecasts"].values())
        balance = balances[pool]
        section["balance"] = balance
        hard_pending |= balance["hardPending"] > 0 or balance["conflicts"] > 0
        if "cap" in balance:
            section["available"] = _available(balance)
        for item in section["entries"]:
            section["reserved"] += item["reserved"]
            if item["state"] in ("RESERVED", "RECONCILING"):
                section["unknown"].append(item["reservation"])
                hard_pending |= "cap" in section["limits"] or item["intent"]["paid"]
            if item["state"] == "RELEASED":
                section["releasable"].append(item["reservation"])
            if "confirmed" in item:
                amount = item["confirmed"]
                section["actual"] = section.get("actual", 0) + amount
                stage = item["intent"]["stage"]
                section["byStage"][stage] = section["byStage"].get(stage, 0) + amount
        # Worker time adds across attempts. For parallel work the elapsed
        # span needs comparable start offsets, otherwise show the raw times.
        timings = [item.get("receipt", {}) for item in section["entries"]]
        if timings and all("workerSeconds" in m for m in timings):
            section["workerSeconds"] = sum(m["workerSeconds"] for m in timings)
        if len(timings) == 1 and "wallSeconds" in timings[0]:
            section["wallSeconds"] = timings[0]["wallSeconds"]
        elif timings and all("startOffset" in m and "wallSeconds" in m for m in timings):
            section["wallSeconds"] = (max(m["startOffset"] + m["wallSeconds"] for m in timings)
                                      - min(m["startOffset"] for m in timings))
        unknown.extend(section["unknown"])
    return dict(round=session.round, accountScope=session.ctx["accountScope"], cutoff=cutoff,
                segments=list(sections.values()), events=events, unknown=unknown,
                settled=not unknown and not hard_pending, hardSettled=not hard_pending)


def _run(store, history, authorize, mode, callback, **request):
    try:
        with store._tx() as tx:
            return callback(_Session(tx, history, authorize, mode, request))
    except _ERRORS as exc:
        return _failure(exc)


def forecast(store, *, plan, limits, observed, history, authorize):
    """Register a version. Display reportCost before reserving any action."""
    return _run(store, history, authorize, "FORECAST", _estimate, plan=plan, limits=limits,
                observed=observed)


def reserveCost(store, *, forecast, intent, observed, history, authorize):
    """Reserve one economic attempt. A replay only points to the prior evidence."""
    return _run(store, history, authorize, "RESERVE", _reserve, forecast=forecast,
                intent=intent, observed=observed)


def settleCost(store, *, reservation, receipt, history, authorize):
    """Use the original reservation ref. None means no receipt, never zero."""
    args = {} if receipt is None else dict(receipt=receipt)
    return _run(store, history, authorize, "SETTLE", _settle, reservation=reservation, **args)


def reportCost(store, *, forecast, history, authorize, capture=None, cutoff=None, checkpoint=None):
    """Authorized as-of view. Optionally seal a stage checkpoint, never a permit."""
    result = []
    def project(session):
        tx = session.tx
        env, _, _ = session.read(session.req["forecast"], "ESTIMATED")
        seq = tx.seq if cutoff is None else natural(cutoff)
        if checkpoint is not None:
            close = session.source(session.req["checkpoint"], "CostClose")
            require(close["forecast"] == session.req["forecast"], "STALE")
            session.rights.append("SAVE")
            session.check()
            key = digest([session.index, session.req["checkpoint"]])
            existing = tx.get("evidence", [*_NS, "snapshot", key])
            if existing is not None and cutoff is None:
                seq = existing["cutoff"]
        require(env["expectedSeq"] < seq <= tx.seq, "STALE")
        report = _project(session, seq)
        refs = [report["events"][-1]]
        if checkpoint is not None:
            report["checkpoint"] = close
            session.check()
            ref = dict(kind="EW12.CostSnapshot", key=key, version="1.0.0", digest=digest(report))
            if existing is None:
                tx.once("evidence", [*_NS, "snapshot", key], report)
                tx.record(key, dict(checkpoint=session.req["checkpoint"], snapshot=ref), tx.seq)
            else:
                require(existing == report, "CONFLICT")
            refs.insert(0, ref)
        else:
            session.check()
        result.append(report)
        if not report["hardSettled"]:
            return _reply("HOLD", "RECONCILING", *refs)
        return _reply("OK", "PARTIAL" if report["unknown"] else "REPORTED", *refs)

    opts = {} if checkpoint is None else dict(checkpoint=checkpoint)
    if cutoff is not None:
        opts["cutoff"] = cutoff
    reply = _run(store, history, authorize, "REPORT", project, forecast=forecast, **opts)
    if result and reply["refs"] and capture is not None:
        capture(result[0])
    return reply
