"""EW12/I03. Pure settings preflight for one already scoped action and object.

The controller supplies the current Root.anchor, live scope IDs, checked grant
ceiling and floor, and *all* applicable normalized source layers. It verifies
each origin against the original evidence, including scope, validity and source
class. A layer cannot declare itself confirmed or replace another requirement.
I28 owns history, selection as of a time and registration. This module neither
reads a ledger nor makes an authorization decision.
"""
from collections import defaultdict
from pathlib import Path
import re

from bridge.registry import validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.store import digest, ident, require


_SCHEMA = strict_loads((Path(__file__).resolve().parents[1] / "contracts/settings.schema.json").read_bytes())
_FIELDS = _SCHEMA["properties"]
_SCOPES = _FIELDS["ownerScope"]["enum"]
_SOURCES = _FIELDS["source"]["enum"]
_LEVELS = _FIELDS["floor"]["enum"]
_KEYS = _FIELDS["values"]["properties"]
_UPPER = _SCHEMA["$defs"]["upper"]
_PENDING = object()
_BUDGET = frozenset(("budget.enabled", "budget.compare", "budget.percent"))


def _closed(obj, schema):
    require(type(obj) is dict and set(schema["required"]) <= obj.keys() <= schema["properties"].keys(),
            "SCHEMA")


def _body(entries, grants, floor):
    return validatePayload("Config", dict(values=dict(entries=entries, grants=grants, floor=floor)))


def _grants(items):
    require(type(items) is list, "SCHEMA")
    checked = {canonical(validateRef(item)) for item in items}
    require(len(checked) == len(items), "SCHEMA")
    return checked


def _validate_layer(layer, scopes):
    _closed(layer, _SCHEMA)
    scope, source, values = layer["ownerScope"], layer["source"], layer["values"]
    require(scope in _SCOPES and source in _SOURCES, "SCHEMA")
    require(layer["project"] == scopes["PROJECT"], "SCOPE")
    require(scope in scopes and ident(layer["scopeId"]) == scopes[scope],
            "SCOPE" if scope == "PROJECT" else "STALE")
    require(layer.get("floor", "L1") in _LEVELS, "SCHEMA")
    validateRef(layer["origin"])
    require(type(values) is dict and values.keys() <= _KEYS.keys(), "SCHEMA")
    require(values or "grants" in layer or "floor" in layer, "SCHEMA")
    if source != "EXPLICIT":
        require(scope == "PRODUCT" and values.get("budget.enabled", False) is False, "SCOPE")

    # Never build a threshold by combining fragments from different statements.
    group = values.keys() & _BUDGET
    if group:
        require(group == {"budget.enabled"} or group == _BUDGET, "SCHEMA")
        if any(type(values[k]) is dict for k in group):
            require(all(type(values[k]) is dict for k in group), "SCHEMA")
            require(len({canonical([values[k].get("scope"), values[k].get("scopeId")])
                         for k in group}) == 1, "SCHEMA")


def _literal(key, value):
    # Shared Setting validation below enforces exact JSON types and ID syntax.
    spec = _KEYS[key]["oneOf"][0]
    if "minimum" in spec:
        require(type(value) is int and spec["minimum"] <= value <= spec["maximum"], "SCHEMA")
    if "enum" in spec:
        require(value in spec["enum"], "SCHEMA")
    if "pattern" in spec:
        require(type(value) is str and re.fullmatch(spec["pattern"], value), "SCHEMA")
    if _KEYS[key]["x-settingType"] == "IDS":
        require(type(value) is list and all(type(v) is str for v in value)
                and len(set(value)) == len(value), "SCHEMA")
        policy = _KEYS[key].get("x-listPolicy")
        require(policy in ("REPLACE", "INTERSECT"), "SCHEMA")
        if policy == "INTERSECT":
            return sorted(value)
    return value


def _select(key, rows, held):
    """Only source classes rank. Equal, explicit rows keep every origin."""
    rank = max(r for r, _ in rows)
    entries = [e for r, e in rows if r == rank]
    if _KEYS[key].get("x-listPolicy") == "INTERSECT":
        allowed = set(entries[0]["value"])
        for entry in entries[1:]:
            allowed.intersection_update(entry["value"])
        return [dict(e, value=sorted(allowed)) for e in entries]
    if any(e["value"] != entries[0]["value"] for e in entries):
        held.update(_BUDGET if key in _BUDGET else [key])
        return []
    return entries


def _expand(scope, key, value, scopes, index, held, pending):
    if type(value) is not dict:
        return _literal(key, value)
    _closed(value, _UPPER)
    upper = value["scope"]
    require(upper in _SCOPES and _SCOPES.index(upper) < _SCOPES.index(scope)
            and value["key"] == key, "SCOPE")
    require(upper in scopes and ident(value["scopeId"]) == scopes[upper], "STALE")
    # A conflict elsewhere never supplies a missing declaration at this scope.
    if (upper, key) in pending:
        return _PENDING
    rows = index.get((upper, key))
    require(rows, "STALE")
    selected = _select(key, rows, held)
    return selected[0]["value"] if selected else _PENDING


def _compile(anchor, layers, scopes, grants, floor):
    validatePayload("Root", {"anchor": anchor})
    require(anchor["state"] == "ACTIVE", "STALE")
    require(type(scopes) is dict and scopes.keys() <= set(_SCOPES)
            and scopes.get("PROJECT") == anchor["rootId"]
            and scopes.get("USER", anchor["accountScope"]) == anchor["accountScope"], "SCOPE")
    for value in scopes.values():
        ident(value)
    require(type(layers) is list and floor in _LEVELS, "SCHEMA")
    limit = _grants(grants)
    by_scope = defaultdict(list)
    origins = {}
    refs = [anchor["baseline"], *grants]
    layers = sorted(layers, key=canonical)
    context = digest([anchor, scopes, layers, grants, floor])
    for layer in layers:
        _validate_layer(layer, scopes)
        origin = layer["origin"]
        origins[canonical(origin)] = origin
        refs.extend([origin, *layer.get("grants", [])])
        by_scope[layer["ownerScope"]].append(layer)
    # Check even refs of overridden defaults and omitted grants for equivocation.
    _body([], refs, floor)

    index, groups, held = defaultdict(list), defaultdict(list), set()
    pending = set()
    candidates = []
    for scope in _SCOPES:
        inherited = limit.copy()
        for layer in by_scope[scope]:
            if "grants" in layer:
                requested = _grants(layer["grants"])
                require(requested <= inherited, "SCOPE")
                limit.intersection_update(requested)
            floor = max(floor, layer.get("floor", floor))
            rank = _SOURCES.index(layer["source"])
            for key, raw in sorted(layer["values"].items()):
                value = _expand(scope, key, raw, scopes, index, held, pending)
                if value is _PENDING:
                    pending.add((scope, key))
                    continue  # The origin remains in refs; no invented value.
                if key == "budget.enabled":
                    required = _BUDGET if value is True else {"budget.enabled"}
                    require(layer["values"].keys() & _BUDGET == required, "SCHEMA")
                entry = dict(key=key, type=_KEYS[key]["x-settingType"], value=value,
                             origin=layer["origin"])
                candidates.append(entry)
                index[scope, key].append((rank, entry))
                groups[key].append((rank, entry))
    ceiling = [strict_loads(item) for item in sorted(limit)]
    raw_body = _body(candidates, ceiling, floor)
    chosen = {key: _select(key, rows, held) for key, rows in sorted(groups.items())}
    if chosen.get("provider") and chosen.get("providers"):
        if chosen["provider"][0]["value"] not in chosen["providers"][0]["value"]:
            held.update(("provider", "providers"))
    effective = None if held else _body([item for group in chosen.values() for item in group],
                                        ceiling, floor)
    # Provisional content references are never registry-issued Config records.
    refs = [origins[k] for k in sorted(origins)]
    for kind, body in (("EW12.SettingsCandidates", raw_body), ("EW12.SettingsEffective", effective)):
        if body is not None:
            refs.append(validateRef(dict(kind=kind, key=context, version="1.0.0", digest=digest(body))))
    return refs, sorted(held), raw_body, effective


def resolveSettings(anchor, layers, *, scopes, grants, floor, capture=None):
    """Return only EW12/1 result/reason/refs/held/next. Never persist or act.

    Optional controller sink capture(candidates, effective) gets detached Config
    bodies. On a conflict effective is None. Malformed or stale inputs never
    reach the sink. No budget entries means no configured percentage threshold.
    Read-only references must name the same key and exact live upper scope ID.
    Grant lists are ceilings, not requests. A missing per-layer list inherits,
    an empty one removes everything. Equal values keep one row per source.
    """
    try:
        inputs = strict_loads(canonical([anchor, layers, scopes, grants, floor]))
        refs, held, candidates, effective = _compile(*inputs)
    except (ValueError, TypeError) as exc:
        reason = str(exc)
        if reason == "STALE":
            return dict(result="STALE", reason=reason, refs=[], held=[], next=["QUERY"])
        return dict(result="DENY", reason=reason if reason in ("SCOPE", "CONFLICT") else "SCHEMA",
                    refs=[], held=[], next=[])
    if capture is not None:
        capture(candidates, effective)
    if held:
        return dict(result="HOLD", reason="CONFLICT_PENDING", refs=refs, held=held, next=["CLARIFY"])
    return dict(result="OK", reason="RESOLVED", refs=refs, held=[], next=[])
