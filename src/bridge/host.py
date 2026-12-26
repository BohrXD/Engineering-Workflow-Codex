"""Read-only EW/A1 setup probe. Only the controller wires read and emit."""
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess

from adapters.isolation import _dir, _git, inventory
from bridge.protocol import FACTS, LEVELS, make_ref, parse_envelope
from core.decode import canonical
from core.store import digest, ident, require

_L1 = ("launch", "final", "approval", "account", "quota", "stop", "review", "rollback")
_L2 = _L1 + ("cardCopy", "objects", "proposal", "reconcile")
_L3 = _L2 + ("enforcement", "protectedIdentity", "protectedAudit", "process", "resources")
REQUIRED = dict(zip(LEVELS, (_L1, _L2, _L3)))
_LOCAL = {"rollback", "cardCopy", "objects"}
_FIELDS = set("host account session actor route observedAt validUntil quotaSource windows facts".split())


def summarize(capabilities):
    require(type(capabilities) is dict and capabilities.keys() == set(_L3)
            and all(s in FACTS for s in capabilities.values()), "SCHEMA")
    return {level: max((capabilities[k] for k in names), key=FACTS.index)
            for level, names in REQUIRED.items()}


def _time(value):
    require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", value), "SCHEMA")
    return datetime.fromisoformat(value)


def _workspace(root, copy, peers):
    """Inspect provisioned local repositories only. Do not initialize or fetch."""
    result = dict.fromkeys(_LOCAL, ("UNKNOWN", None))
    if copy is None:
        return result
    try:
        copy = Path(copy)
        identity = _dir(copy)
        others = [root, *map(Path, peers)]
        ids = [_dir(p) for p in others]
        proof = dict(copy=identity, others=ids)
        if copy.is_relative_to(root) or root.is_relative_to(copy):
            return dict.fromkeys(_LOCAL, ("UNSUPPORTED", digest(proof)))
        # I18 rejects hardlinks, reparse points, commondir and Git alternates.
        files = inventory(copy)
        objects = _dir(copy / ".git/objects")
        require(".git/HEAD" in files, "IDENTITY")
        require(not any(n.lower() == ".git/objects/info/http-alternates"
                        or n.lower().endswith(".promisor") for n in files), "IDENTITY")
        require(Path(_git(copy, "rev-parse", "--show-toplevel")).samefile(copy), "IDENTITY")
        head = _git(copy, "--no-lazy-fetch", "rev-parse", "--verify", "HEAD^{commit}")
        _git(copy, "--no-lazy-fetch", "fsck", "--connectivity-only", "--no-reflogs", head)
        evidence = digest(dict(**proof, objects=objects, head=head))
        result["rollback"] = ("PROVED", evidence)
        shared = identity in ids or any(copy.is_relative_to(p) or p.is_relative_to(copy)
                                        for p in others[1:])
        result["cardCopy"] = ("UNSUPPORTED" if shared else "PROVED", evidence)
        object_ids = [_dir(p / ".git/objects") for p in others]
        result["objects"] = ("UNSUPPORTED" if objects in object_ids else "PROVED",
                             digest([evidence, object_ids]))
    except (OSError, subprocess.SubprocessError):
        pass
    except ValueError as exc:
        if str(exc) == "IDENTITY":
            return dict.fromkeys(_LOCAL, ("UNSUPPORTED", digest(["IDENTITY", result])))
        if str(exc) != "STALE":
            raise
    return result


def _snapshot(read, actor, now):
    require(callable(read), "SCOPE")
    try:
        raw = read()
    except OSError:
        raw = None
    if raw is None:
        return dict(host=None, account=None, session=None, actor=actor, route=None,
                    observedAt=now, validUntil=now, quotaSource=None, windows={}, facts={})
    require(type(raw) is dict and raw.keys() == _FIELDS, "SCHEMA")
    require(raw["actor"] == actor and raw["route"] in ("NATIVE", "TEAM"), "SCOPE")
    for key in ("host", "account", "session", "quotaSource"):
        if raw[key] is not None:
            ident(raw[key])
    windows = raw["windows"]
    require(type(windows) is dict, "SCHEMA")
    for key, value in windows.items():
        ident(key)
        require(value is None or (type(value) is int and 0 <= value <= 100), "SCHEMA")
    facts = raw["facts"]
    require(type(facts) is dict and facts.keys() <= set(_L3) - _LOCAL, "SCHEMA")
    for row in facts.values():
        require(type(row) is list and len(row) == 3 and row[0] in FACTS, "SCHEMA")
        ident(row[1])
        require(type(row[2]) is str and re.fullmatch("[0-9a-f]{64}", row[2]), "SCHEMA")
    return raw


def probeHost(env, *, read, root, copy=None, peers=(), emit, now=None):
    """read() returns the current trusted host snapshot, never proposal JSON.

    facts[name] = [state, source ID, original receipt SHA-256]. The host port
    authenticates receipts and binds them to one route, account and session.
    windows maps every applicable window ID to remaining percent or None.
    emit(ref, body) targets the controller's authorized setup record store.
    """
    env = parse_envelope(canonical(env))
    require(env["scope"] == "setup" and env["action"] == "probeHost" and not env["inputs"], "SCOPE")
    root = Path(root)
    root_id = digest(_dir(root))
    local = _workspace(root, copy, peers)
    now = datetime.now(timezone.utc).isoformat() if now is None else now
    raw = _snapshot(read, env["actor"], now)
    require(digest(_dir(root)) == root_id, "STALE")
    fresh = _time(raw["observedAt"]) <= _time(now) < _time(raw["validUntil"])
    identity = dict(host=raw["host"], account=raw["account"], session=raw["session"], root=root_id)
    known = all(v and v.lower() != "unknown" for v in identity.values())
    windows = raw["windows"]
    caps, refs = {}, {}
    for name in sorted(_L3):
        state, source, evidence = raw["facts"].get(name, ("UNKNOWN", "missing", None))
        observed = raw["observedAt"]
        if name in local:
            state, evidence = local[name]
            observed, source = now, "I18"
            if not fresh:
                state = "UNKNOWN"
        elif not fresh or not known:
            state = "UNKNOWN"
        elif name == "quota" and state == "PROVED" and (
                (raw["quotaSource"] or "unknown").lower() == "unknown" or not windows or None in windows.values()
                or raw["facts"].get("account", ["UNKNOWN"])[0] != "PROVED"):
            state = "UNKNOWN"
        key = digest([env["opId"], name])
        common = dict(name=name, state=state, source=source, observedAt=observed,
                      validUntil=raw["validUntil"])
        observation = dict(**common, **identity, route=raw["route"], envelopeDigest=digest(env),
                           evidenceDigest=evidence, windows=windows if name == "quota" else {})
        evidence_ref = make_ref("Observation", key, observation)
        emit(evidence_ref, observation)
        cap = dict(**common, evidenceRef=evidence_ref)
        refs[name] = make_ref("Capability", key, cap)
        emit(refs[name], cap)
        caps[name] = state
    body = dict(**identity, capabilities=caps, byLevel=summarize(caps), observations=refs,
                quotaSource=raw["quotaSource"], windowIds=sorted(windows), validUntil=raw["validUntil"])
    ref = make_ref("HostFacts", env["opId"], body)
    emit(ref, body)
    return ref
