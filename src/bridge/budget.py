"""EW12/I06. Read-only budget precondition, never a dispatch or payment grant."""
import sqlite3

from bridge.config_history import resolveAsOf
from bridge.registry import validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.store import digest, ident, require


# Ordered predicates over normalized, controller-supplied facts. The installer
# needs neither a Python runtime nor a configuration evaluator.
_TABLE = (
    ("stopped", "STOP"),
    ("unknown", "UNKNOWN"),
    ("hardLimitReached", "SAVE"),
    ("empty", "SAVE"),
    ("below", "SAVE"),
    ("inclusiveBoundary", "SAVE"),
    ("otherwise", "CONTINUE"),
)
_BINDING = {"root", "run", "epoch", "action", "target", "accountScope"}
_CONTROLS = {"stopped", "pending", "hardLimitReached"}


def installationTable():
    """Generate the fixed PowerShell decision rows, without user expressions."""
    return "\n".join(f"    if (${name}) {{ return '{decision}' }}" for name, decision in _TABLE)


def _percent(value):
    return type(value) is int and 0 <= value <= 100


def _valid(rule):
    if type(rule) is not dict:
        return False
    if rule.get("enabled") is False:
        return rule.keys() == {"enabled"}
    return (rule.keys() == {"enabled", "compare", "percent"} and rule["enabled"] is True
            and rule["compare"] in ("LT", "LE") and _percent(rule["percent"]))


def quotaDecision(*, quota, rule, stopped, pending, sameAccount, hardLimitReached):
    """Pure vector for an already scoped observation and effective rule only."""
    known = (stopped is False and pending is False and sameAccount is True
             and type(hardLimitReached) is bool and _percent(quota) and _valid(rule))
    enabled = known and rule["enabled"]
    flags = dict(stopped=stopped is True, unknown=not known,
                 hardLimitReached=hardLimitReached is True, empty=known and quota == 0,
                 below=enabled and quota < rule["percent"],
                 inclusiveBoundary=enabled and rule["compare"] == "LE" and quota == rule["percent"],
                 otherwise=True)
    return next(decision for key, decision in _TABLE if flags[key])


def _rule(view):
    entries = validatePayload("Config", view["effective"])["values"]["entries"]
    rule = {}
    for row in entries:
        if row["key"].startswith("budget."):
            key = row["key"].removeprefix("budget.")
            require(rule.setdefault(key, row["value"]) == row["value"], "CONFLICT")
    if not rule:
        return {"enabled": False}
    require(_valid(rule), "SCHEMA")
    return rule


def _sample(tx, history, ref):
    raw = history.resolve(tx, ref.copy())
    require(raw is not None, "MISSING")
    sample = strict_loads(canonical(raw))
    require(digest(sample) == ref["digest"], "STALE")
    require(type(sample) is dict and sample.keys() == _BINDING | _CONTROLS | {"windows"}, "SCHEMA")
    return sample


def _reply(result, reason, refs=(), held=(), steps=()):
    # These are suggestions for independently authorized recovery, not permits.
    recovery = [] if result == "OK" else ["STOP", "QUERY", "SAVE"]
    return dict(result=result, reason=reason, refs=list(refs), held=list(held),
                next=list(dict.fromkeys([*steps, *recovery])))


def budgetDecision(tx, *, history, observed, expected=None, capture=None):
    """Check current budget in the caller's authorized I03 transaction.

    observed is an EW12.QuotaObservation ref. history.resolve must only supply
    current, authorized host evidence bound to the session and operation, all
    applicable windows, stop/pending flags and the current hard-limit state.
    A historical observation or partial window set must not resolve. The host
    serializes changes with this transaction. expected is I28's CurrentConfig
    comparison token. The root scopes the decision. It expires on any change
    to that token or the observation. Recheck at use, never reuse a captured
    body as permission. STOP, QUERY, SAVE and recovery probes do not consume
    this new-spend precondition and have separate minimum authority checks.
    """
    try:
        ref = validateRef(observed, "EW12.QuotaObservation")
        views = []
        check = resolveAsOf(tx, history=history, expected=expected, capture=views.append)
        if (check["result"], check["reason"]) != ("OK", "CURRENT"):
            return _reply(check["result"], check["reason"], check["refs"], check["held"], check["next"])
        token = check["refs"][0]
        view, = views
        ctx = view["context"]
        rule = _rule(view)
        sample = _sample(tx, history, ref)
        require(canonical({k: sample[k] for k in _BINDING}) ==
                canonical({k: ctx[k] for k in _BINDING}), "STALE")
        windows = sample["windows"]
        quota = None
        if type(windows) is dict and windows and all(_percent(n) for n in windows.values()):
            for name in windows:
                ident(name)
            quota = min(windows.values())
        decision = quotaDecision(quota=quota, rule=rule, sameAccount=True,
                                 **{k: sample[k] for k in _CONTROLS})
        body = validatePayload("Budget", dict(stopRule=dict(**rule, scope=ctx["root"],
                               until=token, observed=ref, decision=decision)))
        # Re-verify after reading the external observation. Neither a concurrent
        # rule change nor an expired read grant may escape into the consumer.
        _sample(tx, history, ref)
        latest = resolveAsOf(tx, history=history, expected=token)
        if (latest["result"], latest["reason"]) != ("OK", "CURRENT"):
            return _reply(latest["result"], latest["reason"], latest["refs"], latest["held"], latest["next"])
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        if isinstance(exc, ValueError) and str(exc) == "STALE":
            return _reply("STALE", "STALE")
        return _reply("HOLD", "UNKNOWN")
    if capture is not None:
        capture(body)
    status = {"CONTINUE": "OK", "STOP": "DENY"}.get(decision, "HOLD")
    return _reply(status, decision, [*check["refs"], ref], [] if status == "OK" else ["budget"])
