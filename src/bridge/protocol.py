"""EW/A1 wire contract. Structural checks never grant read or execution rights."""
from pathlib import Path
import re

from core.decode import strict_loads
from core.store import digest, ident, natural, require

_SPEC = strict_loads((Path(__file__).resolve().parents[1] / "protocol/v1.json").read_bytes())
SCHEMA, VERSION, LOCK_PATH = _SPEC["schema"], _SPEC["version"], _SPEC["lock"]
LEVELS, COMPONENTS = tuple(_SPEC["levels"]), tuple(_SPEC["components"])
FLOORS, FACTS = tuple(_SPEC["floors"]), tuple(_SPEC["facts"])
_KINDS = frozenset(_SPEC["interfaces"].values()) | frozenset(_SPEC["supportKinds"])


def _fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names), "SCHEMA")


def _hash(value):
    require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value), "SCHEMA")


def _kind(name):
    require(type(name) is str and name in _KINDS, "SCHEMA")
    return _SPEC["prefix"] + name


def _namespace(project_ref):
    if project_ref is None:
        return "setup."
    validate_ref(project_ref, "Project")
    return digest(project_ref) + "."


def validate_ref(ref, kind=None, *, project_ref=None):
    """Check the wire type and namespace. The authorized reader must also verify_ref."""
    _fields(ref, _SPEC["ref"])
    require(ref["version"] == VERSION, "STALE")
    _hash(ref["digest"])
    key = ident(ref["key"])
    wire_kind = ident(ref["kind"])
    if kind is None:
        kind = wire_kind.removeprefix(_SPEC["prefix"])
        require(kind != "Project", "SCOPE")
    require(wire_kind == _kind(kind), "SCHEMA")
    if kind == "Project":
        require(project_ref is None, "SCOPE")
    else:
        prefix = _namespace(project_ref)
        require(key.startswith(prefix), "SCOPE")
        require(re.fullmatch("[a-f0-9]{63}", key[len(prefix):]), "SCHEMA")
    return ref


def make_ref(kind, key, body, *, project_ref=None):
    """Use local IDs at the API boundary, scoped I02 IDs on the wire."""
    ident(key)
    if kind == "Project":
        require(project_ref is None, "SCOPE")
    else:
        key = _namespace(project_ref) + digest(key)[:63]
    return {"kind": _kind(kind), "key": key, "version": VERSION, "digest": digest(body)}


def verify_ref(ref, kind, key, body, *, project_ref=None):
    """Call after checking current read rights and fetching the body in that scope."""
    validate_ref(ref, kind, project_ref=project_ref)
    require(ref == make_ref(kind, key, body, project_ref=project_ref), "STALE")
    return body


def _refs(items, project_ref, kind=None):
    require(type(items) is list, "SCHEMA")
    seen = set()
    for item in items:
        validate_ref(item, kind, project_ref=project_ref)
        identity = item["kind"], item["key"]
        require(identity not in seen, "CONFLICT")
        seen.add(identity)


def parse_envelope(raw):
    try:
        env = strict_loads(raw)
    except ValueError as exc:
        raise ValueError(str(exc) if str(exc) in ("SCOPE", "CONFLICT") else "SCHEMA") from exc
    require(type(env) is dict and env.get("schema") == SCHEMA, "SCHEMA")
    scope = env.get("scope")
    require(scope in ("setup", "project"), "SCOPE")
    project_field = _SPEC["projectOnly"]
    _fields(env, _SPEC["envelope"] + ([project_field] if scope == "project" else []))
    if scope == "project":
        validate_ref(env[project_field], "Project")
    for field in ("actor", "action", "opId"):
        ident(env[field])
    natural(env["epoch"])
    natural(env["expectedSeq"])
    _refs(env["inputs"], env.get(project_field))
    return env


def decodeEnvelope(raw: bytes):
    env = parse_envelope(raw)
    return make_ref("Envelope", env["opId"], env, project_ref=env.get("projectRef"))


def validate_components(component_ids, level):
    """A04 supplies the ordered top-level component IDs from the one release lock."""
    require(level in LEVELS and type(component_ids) in (list, tuple)
            and tuple(component_ids) == COMPONENTS, "SCHEMA")
    return COMPONENTS


def validate_assurance(record, *, project_ref=None):
    """Validate the recorded invariant only. A03 owns risk, evidence and authorization."""
    _fields(record, _SPEC["assurance"] + list(FLOORS))
    ident(record["actionId"])
    ident(record["reason"])
    natural(record["epoch"])
    _hash(record["policyDigest"])
    validate_ref(record["hostRef"], "HostFacts", project_ref=project_ref)
    _refs(record["capabilityRefs"], project_ref, "Capability")
    keys = [ref["key"] for ref in record["capabilityRefs"]]
    require(keys == sorted(keys), "SCHEMA")
    floors = [record[name] for name in FLOORS]
    require(all(f in (*LEVELS, "UNKNOWN") for f in floors), "SCHEMA")
    expected = "UNKNOWN" if "UNKNOWN" in floors else max(floors, key=LEVELS.index)
    require(record["requiredLevel"] == expected and record["outcome"] in _SPEC["outcomes"], "SCHEMA")
    if record["outcome"] == "ALLOW":
        require(expected != "UNKNOWN" and record["capabilityRefs"], "SCOPE")
    return record
