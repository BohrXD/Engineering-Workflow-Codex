"""I02. All external data enters here, never through a JS object."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

MAX_BYTES = 4 * 1024 * 1024
SAFE = 2**53 - 1
_ROOT = Path(__file__).resolve().parents[1]
_INDEX = _ROOT / "contracts/v1/index.json"


def read_raw(stream):
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("SCOPE")
    return raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("CONFLICT")
        result[key] = value
    return result


def _invalid_number(_):
    raise ValueError("INCOMPATIBLE")


def _check(obj):
    if type(obj) is str:
        obj.encode("utf-8")  # also reject unpaired surrogates from JSON escapes
    elif type(obj) is dict:
        for key, value in obj.items():
            if type(key) is not str:
                raise ValueError("INCOMPATIBLE")
            _check(key)
            _check(value)
    elif type(obj) is list:
        for value in obj:
            _check(value)
    elif obj is not None and type(obj) is not bool:
        if type(obj) is not int or abs(obj) > SAFE:
            raise ValueError("INCOMPATIBLE")


def strict_loads(raw: bytes):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("SCOPE")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                         parse_float=_invalid_number, parse_constant=_invalid_number)
        _check(obj)
        return obj
    except RecursionError as exc:
        raise ValueError("SCOPE") from exc


def canonical(obj) -> bytes:
    """Controller encoding. Manifest callers order path arrays by UTF-8 bytes."""
    try:
        _check(obj)
        return (json.dumps(obj, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False) + "\n").encode()
    except RecursionError as exc:
        raise ValueError("SCOPE") from exc


def schema_set():
    raw = _INDEX.read_bytes()
    doc = strict_loads(raw)
    return {"schemaDigest": hashlib.sha256(raw).hexdigest(),
            "kinds": sorted(doc["$defs"]["ref"]["properties"]["kind"]["enum"]),
            "revision": doc["revision"]}


def _validate(raw, obj, kind):
    deps = Path(os.environ.get("EW_DEPS", _ROOT.parent / "deps")).resolve()
    # Trusted bootstrap settings only. Never derive the executable from input.
    node = Path(os.environ.get("EW_NODE", deps.parent.parent / "bin" / "node.exe"))
    if not node.is_absolute() or not node.is_file():
        raise ValueError("UNAVAILABLE")
    digest = hashlib.sha256(raw).hexdigest()
    env = {"EW_DEPS": str(deps)}
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    try:
        result = subprocess.run(
            [str(node), str(_ROOT / "adapters/schema.mjs"), digest, kind],
            cwd=_ROOT, env=env, input=raw, capture_output=True, timeout=120,
            check=False, shell=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("TIMEOUT") from exc
    except OSError as exc:
        raise ValueError("UNAVAILABLE") from exc
    if (result.returncode == 2 and not result.stdout
            and result.stderr in {b"CONFLICT", b"INCOMPATIBLE"}):
        raise ValueError(result.stderr.decode("ascii"))
    if result.returncode or result.stderr or result.stdout != digest.encode():
        raise ValueError("UNAVAILABLE")
    return obj


def validate_typed(raw: bytes, kind: str):
    return _validate(raw, strict_loads(raw), kind)


def validate_envelope(raw: bytes):
    return validate_typed(raw, "Envelope")


def validate_response(raw: bytes, result_kind: str):
    return validate_typed(raw, "Response." + result_kind)


def validate_worker(raw: bytes, allowed_types):
    obj = strict_loads(raw)
    if type(obj) is not dict:
        raise ValueError("INCOMPATIBLE")
    kind = "WorkNote" if "kind" in obj else "PatchProposal"
    intent = obj.get("type") if kind == "WorkNote" else kind
    if type(intent) is not str or isinstance(allowed_types, str) or intent not in allowed_types:
        raise ValueError("SCOPE")
    return _validate(raw, obj, kind)


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    reply = {"schema": "ew/1", "requestDigest": hashlib.sha256(raw).hexdigest(),
             "status": "DENY", "result": None, "reasons": [], "evidence": [], "seq": 0}
    try:
        request = strict_loads(raw)
        seq = request.get("expectedSeq") if type(request) is dict else None
        if type(seq) is int and 0 <= seq <= SAFE:
            reply["seq"] = seq
        _validate(raw, request, "Envelope")
        try:
            result = schema_set()
        except (ValueError, OSError, KeyError, TypeError) as exc:
            raise ValueError("UNAVAILABLE") from exc
        reply.update(status="OK", result=result)
    except ValueError as exc:
        code = str(exc) if str(exc) in {"CONFLICT", "UNAVAILABLE", "SCOPE", "TIMEOUT"} else "INCOMPATIBLE"
        reply["reasons"] = [code]
        if code in {"UNAVAILABLE", "TIMEOUT"}:
            reply["status"] = "ERROR"
    sys.stdout.buffer.write(canonical(reply))
    sys.exit({"OK": 0, "DENY": 2, "ERROR": 4}[reply["status"]])
