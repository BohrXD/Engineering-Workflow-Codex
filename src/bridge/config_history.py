"""EW12/I28. One transaction owner, immutable configuration revisions.

Only a controller with access to the project Store may construct History.
current(tx) independently attests the live root ref, owner run, actor (bound
to the current host session), accountScope, epoch, UTC at, action, target,
scopes, grants and floor. Scope IDs denote *incarnations*, including a new
phase on re-entry and a distinct card attempt. The host must retain a trusted
clock floor across restarts and report unknown if its clock cannot be trusted.

authorize(tx, mode, context, item) must explicitly confirm each READ, HISTORY
or RECORD, including source class, full scope, actor, period, origin, any
supersession and the exact decision to activate. A record request is not a
confirmation. resolve(tx, ref) retrieves authorized original non-EW12 evidence.
ended(tx, endEvent, at) evaluates an immutable end predicate against durable
host events including ancestor closure (True, False, or unknown). The host
must serialize grant changes and source invalidation on this same I03 epoch
and transaction. Callbacks are read-only and must not reopen the Store.
Local rechecks detect observed drift, not arbitrary external races after
handoff. No downstream permits, host effects or client credentials here.
"""
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import re
import sqlite3
from typing import Callable

from bridge.registry import KINDS, makeRef, readRecord, record, validateRef
from core.decode import canonical, strict_loads
from core.settings import resolveSettings
from core.store import digest, ident, natural, require

_SCHEMA = strict_loads((Path(__file__).resolve().parents[1] / "contracts/config-history.schema.json").read_bytes())
_FINAL = _SCHEMA["if"]["properties"]["state"]["enum"]
_TEMP = _SCHEMA["else"]["if"]["properties"]["layer"]["properties"]["ownerScope"]["enum"]
_FACTS = {"root", "run", "actor", "accountScope", "epoch", "at", "action", "target",
          "scopes", "grants", "floor"}
_SOURCE = "EW12.ConfigSource"
_DETAIL = "EW12.ConfigDetail"
_CURRENT = "EW12.CurrentConfig"


@dataclass(frozen=True)
class History:
    current: Callable
    authorize: Callable
    resolve: Callable
    ended: Callable
    # Additional process-local fail-closed check between pure reads.
    _clock: dict = field(default_factory=dict, init=False, repr=False, compare=False)
    _closed: set = field(default_factory=set, init=False, repr=False, compare=False)


def _copy(obj):
    return strict_loads(canonical(obj))


def _time(stamp):
    # Compare UTC fractions without rounding at the end-exclusive boundary.
    require(type(stamp) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", stamp), "CLOCK")
    try:
        datetime.fromisoformat(stamp)
    except ValueError:
        raise ValueError("CLOCK") from None
    return stamp[:19], stamp[20:-1].rstrip("0")


def _reply(result, reason, refs=(), held=()):
    next_steps = ["CLARIFY"] if reason == "CONFLICT_PENDING" else (
        ["QUERY"] if result in ("HOLD", "STALE") else [])
    return dict(result=result, reason=reason, refs=list(refs), held=list(held), next=next_steps)


def _failure(error):
    if not isinstance(error, ValueError):
        return _reply("HOLD", "UNKNOWN")
    code = str(error)
    if code in ("CLOCK", "MISSING", "UNKNOWN"):
        return _reply("HOLD", code)
    if code in ("STALE", "CONFLICT"):
        return _reply(code, code)
    return _reply("DENY", code if code in ("REVOKED", "SCOPE", "IDENTITY") else "SCHEMA")


def _check(tx, host, mode, facts, item):
    require(host.authorize(tx, mode, _copy(facts), _copy(item)) is True, "REVOKED")


def _context(tx, host, mode, item):
    ctx = _copy(host.current(tx))
    require(type(ctx) is dict and ctx.keys() == _FACTS, "UNKNOWN")
    _check(tx, host, mode, ctx, item)
    for key in ("run", "actor", "action", "target"):
        ident(ctx[key])
    require(tx.epoch == natural(ctx["epoch"]) and
            ctx["root"] == tx.get("control", ["EW12", "root"]), "STALE")
    env = readRecord(tx, ctx["root"], kind="Root", run=ctx["run"])
    anchor = env["body"]["anchor"]
    require(anchor["state"] == "ACTIVE" and env["expectedSeq"] < tx.seq, "STALE")
    scopes = ctx["scopes"]
    require(type(scopes) is dict and scopes.get("PROJECT") == tx.project and
            scopes.get("USER") == ctx["accountScope"] == anchor["accountScope"], "IDENTITY")
    now = _time(ctx["at"])
    require(now >= _time(env["at"]) and now >= host._clock.get(tx.project, now), "CLOCK")
    host._clock[tx.project] = now
    return ctx, anchor


@dataclass
class _ReadSet:
    """Dependencies of one evaluation. Never supplied by a client or persisted."""

    sequence: int
    validity: list = field(default_factory=list)
    items: list = field(default_factory=list)
    sources: dict = field(default_factory=dict)

    def source(self, ref):
        self.sources[digest(ref)] = ref

    def include(self, tx, host, ctx, env, layer):
        require(env["epoch"] == ctx["epoch"], "STALE")
        subject = dict(revision=env, layer=layer)
        _check(tx, host, "READ", ctx, subject)
        self.items.append(subject)
        row = env["body"]["snapshot"]
        for ref in [row["revisionRef"], layer["origin"], *layer.get("grants", [])]:
            self.source(ref)
        if "endEvent" in row:
            self.source(row["endEvent"])

    def verify_sources(self, tx, host, ctx):
        for ref in self.sources.values():
            _original(tx, host, ctx, ref)

    def verify(self, tx, host, mode, ctx, item):
        # Resolve originals before sampling the final time. The request-level
        # right never replaces a contributing revision's own, shorter grant.
        self.verify_sources(tx, host, ctx)
        latest, _ = _context(tx, host, mode, item)
        require(latest == dict(ctx, at=latest["at"]), "STALE")
        for row, status in self.validity:
            require(_status(tx, host, latest, row) == status, "STALE")
        for subject in self.items:
            _check(tx, host, "READ", latest, subject)
        require(tx.seq == self.sequence and tx.epoch == latest["epoch"], "STALE")


def _original(tx, host, ctx, ref):
    ref = validateRef(ref)
    if ref["kind"] in KINDS:
        return readRecord(tx, ref, run=ctx["run"])
    require(ref["kind"] not in (_SOURCE, _DETAIL, _CURRENT), "SCOPE")
    raw = host.resolve(tx, ref.copy())
    require(raw is not None, "MISSING")
    require(digest(raw) == ref["digest"], "STALE")
    return raw


def _evidence(tx, kind, body):
    # Content-addressed side data stays inside the same I03 event as its owner.
    key = digest([kind, body])
    if tx.get("evidence", ["EW12", kind, key]) is None:
        tx.once("evidence", ["EW12", kind, key], body)
    return dict(kind=kind, key=key, version="1.0.0", digest=digest(body))


def _read(tx, ref, kind):
    validateRef(ref, kind)
    body = tx.get("evidence", ["EW12", kind, ref["key"]])
    require(body is not None and digest(body) == ref["digest"] and
            digest([kind, body]) == ref["key"], "STALE")
    return body


def _binding(ctx, layer):
    scope = layer["ownerScope"]
    scope_id = ident(layer["scopeId"])
    scopes = ctx["scopes"]
    require(scope in scopes and scope_id == scopes[scope], "STALE")
    ids = {scope: scope_id}
    if scope in _TEMP:
        for name in _TEMP[:_TEMP.index(scope)]:
            require(name in scopes, "SCOPE")
            ids[name] = ident(scopes[name])
    return dict(root=ctx["root"], action=ctx["action"], target=ctx["target"], scopes=ids)


def _applies(ctx, bound):
    return (bound["root"] == ctx["root"] and bound["action"] == ctx["action"] and
            bound["target"] == ctx["target"] and
            all(ctx["scopes"].get(k) == v for k, v in bound["scopes"].items()))


def _status(tx, host, ctx, row):
    if row["state"] in _FINAL:
        return row["state"]
    now = _time(ctx["at"])
    if "until" in row and now >= _time(row["until"]):
        return "EXPIRED"
    if "endEvent" in row:
        ended = host.ended(tx, row["endEvent"].copy(), ctx["at"])
        require(type(ended) is bool, "UNKNOWN")
        event = (tx.project, digest(row["endEvent"]))
        if ended:
            host._closed.add(event)
            return "EXPIRED"
        require(event not in host._closed, "STALE")
    if now < _time(row["from"]):
        return "FUTURE"
    return row["state"]


def _heads(tx, ctx):
    key = ["EW12", "I28", ctx["run"]]
    heads = tx.get("control", key, {})
    rows = {}
    for op, ref in heads.items():
        require(ref == tx.get("control", ["EW12", tx.project, ctx["run"], "Lifecycle", op]), "STALE")
        env = readRecord(tx, ref, kind="Lifecycle", run=ctx["run"])
        require(env["opId"] == op and env["expectedSeq"] < tx.seq, "STALE")
        require(_time(env["at"]) <= _time(ctx["at"]), "CLOCK")
        row = env["body"]["snapshot"]
        rows[op] = (ref, env, _read(tx, row["values"], _SOURCE))
    return key, heads, rows


def _evaluate(tx, host, ctx, anchor, rows, checks, proposed=None):
    selected, pending, excluded, deadlines, relevant = [], [], [], [], []
    layers = []
    for ref, env, source in sorted(rows.values(), key=lambda r: r[1]["expectedSeq"]):
        row = env["body"]["snapshot"]
        if not _applies(ctx, source["binding"]):
            excluded.append(dict(ref=ref, reason="OUT_OF_SCOPE"))
            continue
        relevant.append(ref)
        status = _status(tx, host, ctx, row)
        checks.validity.append((row, status))
        if status in _FINAL or status == "FUTURE":
            excluded.append(dict(ref=ref, reason=status))
            if status == "FUTURE":
                deadlines.append(row["from"])
            continue
        layer = source["layer"]
        checks.include(tx, host, ctx, env, layer)
        if "until" in row:
            deadlines.append(row["until"])
        layers.append(layer)
        if status == "ACTIVE":
            selected.append(ref)
        else:
            pending.append(ref)
    if proposed:
        layers.append(proposed["layer"])
        if "until" in proposed:
            deadlines.append(proposed["until"])
    for grant in ctx["grants"]:
        checks.source(grant)
    checks.verify_sources(tx, host, ctx)
    output = []
    result = resolveSettings(anchor, layers, scopes=ctx["scopes"], grants=ctx["grants"],
                             floor=ctx["floor"], capture=lambda *pair: output.append(pair))
    require(result["result"] in ("OK", "HOLD"), result["reason"])
    candidates, effective = output[0]
    held = result["held"]
    if pending or (proposed and proposed["state"] != "ACTIVE"):
        effective = None
        held = sorted(set(held) | {e["key"] for e in candidates["values"]["entries"]})
    view = dict(active=selected if effective else [], pending=pending, excluded=excluded,
                candidates=candidates, effective=effective, held=held,
                context=ctx, revisions=relevant)
    if deadlines:
        view["nextChange"] = min(deadlines, key=_time)
    return view


def _register(tx, host, req, expected, epoch):
    require(tx.seq == natural(expected) and tx.epoch == natural(epoch), "STALE")
    require(type(req) is dict and set(_SCHEMA["required"]) <= req.keys()
            <= _SCHEMA["properties"].keys(), "SCHEMA")
    op = ident(req["opId"])
    terminal = req["state"] in _FINAL
    branch = _SCHEMA["then" if terminal else "else"]
    require(set(branch["required"]) <= req.keys() and not
            (terminal and branch["properties"].keys() & req.keys()), "SCHEMA")
    ctx, anchor = _context(tx, host, "RECORD", req)
    proof = validateRef(req["revisionRef"])
    require(proof["kind"] not in ("Root", "Lifecycle", "Config"), "SCOPE")
    proof_key = ["EW12", "I28", proof["kind"], proof["key"], proof["version"]]
    require(tx.get("evidence", proof_key) is None, "STALE")
    index, heads, rows = _heads(tx, ctx)
    parent = heads.get(op)
    require(("parent" in req) == (parent is not None) and req.get("parent") == parent, "STALE")
    row = dict(revisionRef=proof, state=req["state"])
    revision = 1
    checks = _ReadSet(expected)
    if parent:
        _, prior, old = rows.pop(op)
        previous = prior["body"]["snapshot"]
        require(previous["state"] not in _FINAL and _applies(ctx, old["binding"]), "STALE")
        if not terminal or req["state"] == "EXPIRED":
            status = _status(tx, host, ctx, previous)
            require((status == "EXPIRED") == terminal, "STALE")
            checks.validity.append((previous, status))
        row["parent"] = parent
        revision = prior["revision"] + 1
    if terminal:
        # Terminal events never require a still-valid original business grant
        # or a successful compilation of other, potentially disputed settings.
        row.update({k: previous[k] for k in ("ownerScope", "scopeId", "from", "until",
                                             "endEvent", "values") if k in previous})
        detail = dict(context=ctx, reason=row["state"], parent=parent)
    else:
        layer = req["layer"]
        bound = _binding(ctx, layer)
        if parent:
            require(bound == old["binding"], "SCOPE")
        row.update(ownerScope=layer["ownerScope"], scopeId=layer["scopeId"])
        row.update({k: req[k] for k in ("from", "until", "endEvent") if k in req})
        require(row["ownerScope"] not in _TEMP or "endEvent" in row, "SCHEMA")
        if "endEvent" in row:
            validateRef(row["endEvent"])
        require(_status(tx, host, ctx, row) == row["state"] and row["state"] not in
                ("FUTURE", "EXPIRED"), "STALE")
        detail = _evaluate(tx, host, ctx, anchor, rows, checks, req)
        if detail["effective"] is None and row["state"] == "ACTIVE":
            row["state"] = "PENDING"
        checks.validity.append((row, row["state"]))
        row["values"] = _evidence(tx, _SOURCE, dict(layer=layer, binding=bound))
        if row["state"] == "ACTIVE":
            row["effective"] = digest([ctx, proof, row["values"], detail["effective"]])
    row["excluded"] = _evidence(tx, _DETAIL, detail)
    inputs = [ctx["root"], proof]
    if not terminal:
        inputs.extend([layer["origin"], *layer.get("grants", []), *ctx["grants"]])
    env = dict(schema="EW12/1", kind="Lifecycle", project=tx.project, run=ctx["run"],
               opId=op, actor=ctx["actor"], revision=revision, epoch=epoch,
               expectedSeq=expected, at=ctx["at"], body=dict(snapshot=row),
               inputs=list({digest(r): r for r in inputs}.values()))
    proposed = makeRef(env)
    for ref in env["inputs"][1:]:
        checks.source(ref)
    if "endEvent" in row:
        checks.source(row["endEvent"])
    heads[op] = proposed
    tx.put("control", index, heads)
    tx.once("evidence", proof_key, proposed)

    def recheck(tx, env):
        checks.verify(tx, host, "RECORD", ctx, req)
        return True

    def resolve(tx, ref):
        if ref in (row["values"], row["excluded"]):
            return _read(tx, ref, ref["kind"])
        return _original(tx, host, ctx, ref)

    result = record(tx, env, before=parent, authorize=recheck, resolve=resolve)
    if row["state"] in ("PENDING", "PROPOSED"):
        return _reply("HOLD", "CONFLICT_PENDING", [result], detail["held"])
    return _reply("OK", row["state"], [result])


def recordRevision(store, request, *, history, expectedSeq, epoch):
    """Append one revision under I03 CAS. First ref identifies the Lifecycle.

    The host supplies request fields per config-history.schema.json. Terminal
    events use only opId, state, revisionRef and parent. Reuse historical values
    under a fresh operation and freshly verified decision. A pending result can
    commit candidate evidence but has no consumable configuration.
    """
    try:
        with store._tx() as tx:
            return _register(tx, history, _copy(request), expectedSeq, epoch)
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        return _failure(exc)


def _current(tx, host, ctx, anchor, expected):
    _, _, rows = _heads(tx, ctx)
    checks = _ReadSet(tx.seq)
    view = _evaluate(tx, host, ctx, anchor, rows, checks)
    checks.verify(tx, host, "READ", ctx, None)
    if view["effective"] is None:
        return _reply("HOLD", "CONFLICT_PENDING", view["revisions"], view["held"]), view
    # A change to another card must not invalidate an independent consumer.
    # Omit the observation instant, never the scope, input versions or expiry.
    identity = {key: val for key, val in ctx.items() if key != "at"}
    basis = [identity, view["revisions"], view["active"], view["effective"]]
    token = dict(kind=_CURRENT, version="1.0.0", key=digest(basis), digest=digest(basis))
    if expected is not None:
        require(validateRef(expected) == token, "STALE")
    return _reply("OK", "CURRENT", [token, *view["active"]]), view


def _history(tx, host, ctx, ref):
    env = readRecord(tx, ref, kind="Lifecycle", run=ctx["run"])
    require(env["expectedSeq"] < tx.seq and _time(env["at"]) <= _time(ctx["at"]), "STALE")
    row = env["body"]["snapshot"]
    view = _read(tx, row["excluded"], _DETAIL)
    require(view["context"]["root"] == ctx["root"], "STALE")
    view.setdefault("revisions", []).append(ref)
    if row["state"] == "ACTIVE":
        view["active"].append(ref)
    elif row["state"] in _FINAL:
        view["excluded"] = [dict(ref=ref, reason=row["state"])]
    else:
        view["pending"].append(ref)
    view["historical"] = view.get("effective")
    view["effective"] = None
    view["revision"] = env
    view["source"] = _read(tx, row["values"], _SOURCE)
    _ReadSet(tx.seq).verify(tx, host, "HISTORY", ctx, ref)
    return _reply("OK", "HISTORY", [ref]), view


def resolveAsOf(tx, *, history, expected=None, asOf=None, capture=None):
    """Read within the caller's authorized I03 transaction. Never append.

    Only OK/CURRENT sends a Config body as view['effective'] to capture(view).
    Pass refs[0] back as expected in the actual effect transaction and recheck
    the result before using it. It is a comparison token, never a grant.
    asOf is a Lifecycle ref selecting an exact registration event (including
    contemporaneous inputs, authority and order). No wall-clock parameter can
    make a historical answer current. HOLD candidates are controller-only.
    """
    try:
        if asOf is not None:
            require(expected is None, "STALE")
            ref = validateRef(asOf, "Lifecycle")
            ctx, _ = _context(tx, history, "HISTORY", ref)
            reply, view = _history(tx, history, ctx, ref)
        else:
            ctx, anchor = _context(tx, history, "READ", None)
            reply, view = _current(tx, history, ctx, anchor, expected)
        if capture is not None:
            capture(_copy(view))
        return reply
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        return _failure(exc)
