"""EW12/1 shared codec and controller-only I03 record operations.

Validation checks structure, never provenance or permission. The controller passes
an open, authorized I03 transaction to readRecord/record. Its resolve(tx, ref)
must read original non-EW12 evidence with current scope, source, type and expiry
checks. Its authorize(tx, env) must check the actor and domain-specific evidence,
including eligibility to consume historical inputs. No defaults grant access.
"""
from datetime import datetime
from pathlib import Path
import re

from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, ident, require

_SCHEMA = strict_loads((Path(__file__).resolve().parents[1] / "contracts/ew12.schema.json").read_bytes())
_DEFS = _SCHEMA["$defs"]
KINDS = tuple(_SCHEMA["properties"]["kind"]["enum"])
_TYPES = dict(string=str, integer=int, boolean=bool, object=dict, array=list)


def _copy(value):
    return strict_loads(value if type(value) is bytes else canonical(value))


def _check(spec, value):
    """Evaluate the closed subset in the shipped schema. Never load remote refs."""
    if spec is False:
        raise ValueError("SCHEMA")
    if "$ref" in spec:
        _check(_DEFS[spec["$ref"].removeprefix("#/$defs/")], value)
    if "type" in spec:
        require(type(value) is _TYPES[spec["type"]], "SCHEMA")
    if "enum" in spec:
        require(any(type(v) is type(value) and v == value for v in spec["enum"]), "SCHEMA")
    if "const" in spec:
        require(type(spec["const"]) is type(value) and spec["const"] == value, "SCHEMA")
    if type(value) is dict:
        require(value.keys() >= set(spec.get("required", ())), "SCHEMA")
        props = spec.get("properties", {})
        if spec.get("additionalProperties") is False:
            require(value.keys() <= props.keys(), "SCHEMA")
        for key in props.keys() & value.keys():
            _check(props[key], value[key])
    elif type(value) is list:
        require(spec.get("minItems", 0) <= len(value) <= spec.get("maxItems", len(value)), "SCHEMA")
        if spec.get("uniqueItems"):
            require(len({digest(item) for item in value}) == len(value), "CONFLICT")
        if "items" in spec:
            for item in value:
                _check(spec["items"], item)
    elif type(value) is int:
        require(spec.get("minimum", value) <= value <= spec.get("maximum", value), "SCHEMA")
    elif type(value) is str:
        require(len(value) >= spec.get("minLength", 0), "SCHEMA")
        if "pattern" in spec:
            require(re.fullmatch(spec["pattern"], value), "SCHEMA")
        if spec.get("format") == "date-time":
            datetime.fromisoformat(value)
        if spec.get("format") == "relative-path":
            safe_relative(value)
            require(not re.search(r"~[0-9]", value), "SCOPE")
    for part in spec.get("allOf", ()):
        _check(part, value)
    if "if" in spec:
        try:
            _check(spec["if"], value)
        except ValueError:
            _check(spec.get("else", {}), value)
        else:
            _check(spec["then"], value)


def _references(value):
    if type(value) is dict:
        if value.keys() == {"kind", "key", "version", "digest"}:
            yield value
        else:
            for child in value.values():
                yield from _references(child)
    elif type(value) is list:
        for child in value:
            yield from _references(child)


def _unique(value):
    seen = {}
    for ref in _references(value):
        key = (ref["kind"], ref["key"], ref["version"])
        require(seen.setdefault(key, ref["digest"]) == ref["digest"], "CONFLICT")
    return seen


def validateRef(ref, kind=None):
    ref = _copy(ref)
    _check(_DEFS["ref"], ref)
    require(kind is None or ref["kind"] == kind, "SCOPE")
    return ref


def _utc_order(value):
    """After calendar validation, compare fixed-width UTC seconds and exact fractions."""
    second, _, fraction = value[:-1].partition(".")
    return second, fraction.rstrip("0")


def _body(kind, body):
    require(kind in KINDS, "SCHEMA")
    _check(_DEFS[kind], body)
    if kind == "Lifecycle":
        item = body["snapshot"]
        if "until" in item:
            require(_utc_order(item["from"]) < _utc_order(item["until"]), "STALE")
    if kind == "Recovery":
        item = body["resume"]
        if "testSeq" in item and "consumeSeq" in item:
            require(item["consumeSeq"] < item["testSeq"], "STALE")
    if kind == "Conformity":
        item = body["matrix"]
        rows = {row["verdict"] for row in item["rows"]}
        if "FAIL" in rows:
            require(item["conclusion"] == "FAIL", "CONFLICT")
        if "UNKNOWN" in rows:
            require(item["conclusion"] != "PASS", "CONFLICT")


def validatePayload(kind, body):
    body = _copy(body)
    _body(kind, body)
    _unique(body)
    return body


def validateEnvelope(env, *, project=None, run=None, epoch=None, expectedSeq=None, revision=None):
    env = _copy(env)
    _check(_SCHEMA, env)
    # The schema's oneOf discriminator is the exact payload kind.
    _body(env["kind"], env["body"])
    require(len(_unique(env["inputs"])) == len(env["inputs"]), "CONFLICT")
    _unique(env)
    for name, expected in (("project", project), ("run", run), ("epoch", epoch),
                           ("expectedSeq", expectedSeq), ("revision", revision)):
        if expected is not None:
            require(type(expected) == type(env[name]) and expected == env[name], "STALE")
    if env["kind"] == "Root":
        anchor = env["body"]["anchor"]
        require(anchor["rootId"] == env["project"] and anchor["ownerRun"] == env["run"], "SCOPE")
    if env["kind"] == "Journal":
        require(env["body"]["cursor"]["project"] == env["project"], "SCOPE")
    return env


def _logical(env):
    return ["EW12", env["project"], env["run"], env["kind"], env["opId"]]


def makeRef(env):
    env = validateEnvelope(env)
    return dict(kind=env["kind"], key=digest([*_logical(env), env["revision"]]),
                version="1.0.0", digest=digest(env))


def readRecord(tx, ref, *, run, kind=None):
    """Read immutable history in an already authorized project/run scope."""
    ref = validateRef(ref, kind)
    require(ref["kind"] in KINDS, "SCOPE")
    env = tx.get("evidence", ["EW12", ref["key"]])
    require(env is not None, "MISSING")
    env = validateEnvelope(env, project=tx.project, run=ident(run))
    require(makeRef(env) == ref, "STALE")
    return env


def record(tx, env, *, before, authorize, resolve):
    """Commit the new head, immutable envelope and event at one I03 sequence."""
    env = validateEnvelope(env, project=tx.project, epoch=tx.epoch, expectedSeq=tx.seq)
    require(authorize(tx, _copy(env)) is True, "REVOKED")
    head = _logical(env)
    previous = tx.get("control", head)
    require(before == previous, "STALE")
    last = 0
    if previous is not None:
        old = readRecord(tx, previous, run=env["run"], kind=env["kind"])
        require(_logical(old) == head, "STALE")
        last = old["revision"]
    require(env["revision"] == last + 1, "STALE")
    checked = set()
    for item in _references(env):
        if digest(item) in checked:
            continue
        if item["kind"] in KINDS:
            readRecord(tx, item, run=env["run"])
        else:
            original = resolve(tx, item.copy())
            require(original is not None and digest(original) == item["digest"], "STALE")
        checked.add(digest(item))
    require(authorize(tx, _copy(env)) is True, "REVOKED")
    require(env["epoch"] == tx.epoch and env["expectedSeq"] == tx.seq, "STALE")
    ref = makeRef(env)
    tx.once("evidence", ["EW12", ref["key"]], env)
    tx.put("control", head, ref)
    tx.record(ref["key"], dict(before=before, after=ref), env["expectedSeq"])
    return ref
