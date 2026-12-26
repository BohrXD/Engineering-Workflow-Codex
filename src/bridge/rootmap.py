"""EW12/I01. Controller-owned root routing, never a second task store.

The installer provisions one per-user Store(<private>/routes.db, 'EW12.Roots').
The current() port reads the *current* authorized EW11.Input reference from
the trusted controller, independently of the request. The controller alone
checks the installation pin, identity, host authority, protected scope, old
operations and heartbeat. clear=True attests no unresolved work for a new
binding or release. read(ref) is its scoped, immutable evidence reader.
Neither callback may call back into the locked routing or project store.

Lock order is always routes then project. A committed PENDING route precedes
creation of a ledger. A crash never gives a new owner a free slot. RECOVER
only confirms an already committed original action, never reissues it.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
from typing import Callable

from adapters.isolation import _dir
from bridge.project import verifyBaseline
from bridge.protocol import make_ref, validate_ref
from bridge.registry import makeRef, readRecord, record, validateRef
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import Store, digest, ident, natural, require
from core.tickets import _live

_ROUTES = ["EW12", "roots"]
_ACTIVE = ["EW12", "root"]
_FACTS = {"project", "run", "opId", "actor", "session", "accountScope", "registryId",
          "control", "controlId", "baseline", "expectedGen", "epoch", "expectedSeq",
          "expires", "action", "authorized", "clear"}


@dataclass(frozen=True)
class RootRegistry:
    routes: Store
    current: Callable
    read: Callable


def _directory(path):
    require(path.is_absolute() and not path.drive.startswith("\\") and path.name, "SCOPE")
    safe_relative("/".join(path.parts[1:]))
    require(not re.search(r"~[0-9]", str(path)), "IDENTITY")
    if os.name == "nt":
        from ctypes import windll
        require(windll.kernel32.GetDriveTypeW(path.anchor) == 3, "SCOPE")
    return _dir(path)


def _file(path):
    info = path.lstat()
    require(path.is_file() and info.st_nlink == 1 and path.resolve(strict=True) == path
            and not path.is_symlink() and not path.is_junction()
            and not getattr(info, "st_file_attributes", 0) & 0x400, "IDENTITY")
    return digest([str(info.st_dev), str(info.st_ino), str(getattr(info, "st_birthtime_ns", 0))])


def registryId(routes):
    """Stable installation pin for the exact pre-provisioned routing store."""
    require(routes.project == "EW12.Roots" and routes.path.name == "routes.db", "SCOPE")
    return digest([_directory(routes.path.parent), _file(routes.path)])


def _original(registry, ref):
    body = strict_loads(canonical(registry.read(ref)))
    require(type(body) is dict and digest(body) == ref["digest"], "STALE")
    return body


def _authority(registry, root, request):
    ref = validateRef(registry.current(), "EW11.Input")
    project = request["project"]
    validate_ref(ref, "Input", project_ref=make_ref("Project", project, {"root": project}))
    facts = _original(registry, ref)
    require(facts.keys() == _FACTS and facts["authorized"] is True, "REVOKED")
    require(all(canonical(facts[k]) == canonical(v) for k, v in request.items()), "STALE")
    ident(facts["session"])
    ident(facts["actor"])
    natural(facts["epoch"])
    natural(facts["expectedSeq"])
    require(re.fullmatch("[0-9a-f]{64}", facts["accountScope"]), "IDENTITY")
    require(facts["action"] in ("BIND", "LOOKUP", "RECOVER", "RELEASE"), "SCOPE")
    require(type(facts["clear"]) is bool and
            (facts["action"] == "LOOKUP" or facts["clear"]), "PENDING")
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z",
                         facts["expires"]) and _live(facts["expires"]), "STALE")
    require(digest(_directory(root)) == project and
            facts["registryId"] == registryId(registry.routes), "STALE")
    control = Path(facts["control"])
    routing = registry.routes.path.parent
    require(digest(_directory(control)) == facts["controlId"], "STALE")
    require(not any(root.is_relative_to(p) or p.is_relative_to(root) for p in (control, routing))
            and control != routing, "SCOPE")
    return ref, facts


def _check_book(tx, facts):
    require((tx.project, tx.epoch, tx.seq) ==
            (facts["project"], facts["epoch"], facts["expectedSeq"]), "STALE")


def _read_anchor(tx, route):
    active = tx.get("control", _ACTIVE)
    require(active is not None, "PENDING")
    env = readRecord(tx, active, run=route["run"], kind="Root")
    value = env["body"]["anchor"]
    require(value["registryGen"] == route["generation"] and env["opId"] == route["opId"]
            and value["accountScope"] == route["accountScope"]
            and digest(value["baseline"]) == route["baseline"], "STALE")
    return active, env


def _save(tx, table, project, row):
    old = table.get(project)
    table[project] = row
    tx.put("control", _ROUTES, table)
    tx.record(digest(["EW12", "route", project, tx.seq]),
              dict(before=digest(old), after=digest(row), project=project), tx.seq)


def _extent(path, expected):
    """Pin spelling and every ancestor. Detect moved or replaced directories."""
    require(digest(_directory(path)) == expected, "STALE")
    return str(path.resolve(strict=True)), [digest(_dir(p)) for p in path.parents]


def _route(root, facts):
    path, parents = _extent(root, facts["project"])
    control, ancestors = _extent(Path(facts["control"]), facts["controlId"])
    return dict(path=path, parents=parents, controlPath=control, controlParents=ancestors,
                owner=digest([facts["actor"], facts["session"]]),
                control=facts["controlId"], accountScope=facts["accountScope"],
                run=facts["run"], opId=facts["opId"], baseline=digest(facts["baseline"]))


def _ranges(project, row):
    # Older routes without control ancestry cannot prove a disjoint reservation.
    require({"path", "parents", "control", "controlPath", "controlParents"} <= row.keys(), "PENDING")
    result = []
    for entity, path, parents in ((project, row["path"], row["parents"]),
                                  (row["control"], row["controlPath"], row["controlParents"])):
        require(_extent(Path(path), entity) == (path, parents), "STALE")
        result.append((entity, Path(path.casefold()), parents))
    return result


def _disjoint(left, right):
    a, pa, parents_a = left
    b, pb, parents_b = right
    return (a != b and a not in parents_b and b not in parents_a
            and not pa.is_relative_to(pb) and not pb.is_relative_to(pa))


def _check_overlap(table, project, row):
    requested = _ranges(project, row)
    require(_disjoint(*requested), "CONFLICT")
    for key, old in table.items():
        if old["state"] == "RELEASED":
            continue
        occupied = _ranges(key, old)
        if key == project:
            require(requested == occupied, "CONFLICT")
        else:
            require(all(_disjoint(a, b) for a in requested for b in occupied), "CONFLICT")


def _open(path, project):
    _file(path)
    return Store(path, project)


def _bind(root, registry, request):
    project = request["project"]
    proof, facts = _authority(registry, root, request)
    action, generation = facts["action"], facts["expectedGen"]
    path = Path(facts["control"]) / "ledger.db"
    row = _route(root, facts)
    verifyBaseline(root, facts["baseline"], read=registry.read, fresh=action == "BIND")

    def recheck():
        require(_authority(registry, root, request) == (proof, facts), "STALE")
        return True

    with registry.routes._tx() as tx:
        recheck()
        table = tx.get("control", _ROUTES, {})
        _check_overlap(table, project, row)
        old = table.get(project)
        require((old["generation"] if old else 0) == generation, "STALE")
        if action == "BIND":
            require(not old or old["state"] == "RELEASED", "PENDING")
            if old:
                require(row["control"] == old["control"] and row["accountScope"] == old["accountScope"]
                        and old["book"] == _file(path), "STALE")
            if path.exists():
                with _open(path, project)._tx() as book:
                    _check_book(book, facts)
                    if old:
                        _, prior = _read_anchor(book, old)
                        require(prior["body"]["anchor"]["state"] == "RELEASED", "PENDING")
                    else:
                        require(book.get("control", _ACTIVE) is None, "PENDING")
                    require(book.get("control", ["EW12", project, row["run"], "Root", row["opId"]])
                            is None, "CONFLICT")
            else:
                require(not old and facts["epoch"] == facts["expectedSeq"] == 0, "STALE")
            route = dict(row, generation=natural(generation + 1), state="PENDING",
                         target="ACTIVE", expires=facts["expires"], proof=digest(proof),
                         book=_file(path) if path.exists() else None)
        else:
            require(old and old["state"] != "RELEASED", "STALE")
            for k, value in row.items():
                if k != "owner" or action != "LOOKUP":
                    require(old[k] == value, "CONFLICT")
            route = old
            if old["book"] is not None:
                require(_file(path) == old["book"], "STALE")
            if action != "RECOVER" and not _live(old["expires"]):
                _save(tx, table, project, dict(old, state="PENDING"))
                return _result("HOLD", "PENDING", project)
            if action != "RECOVER":
                require(old["state"] == "ACTIVE", "PENDING")
            require(path.is_file(), "PENDING")
            with _open(path, project)._tx() as book:
                _check_book(book, facts)
                active, env = _read_anchor(book, old)
                require(env["body"]["anchor"]["state"] == old["target"] and
                        digest(env["inputs"][0]) == old["proof"], "PENDING")
                recheck()
            if action == "LOOKUP":
                return _result("OK", "FOUND", project, active)
            if action == "RECOVER":
                require(old["state"] == "PENDING", "CONFLICT")
                _save(tx, table, project, dict(old, state=old["target"], expires=facts["expires"],
                                               book=_file(path)))
                return _result("OK", "RECOVERED", project, active)
            route = dict(old, state="PENDING", target="RELEASED", proof=digest(proof))
        recheck()
        _save(tx, table, project, route)

    # Orders competing sessions even while the ledger is created. A reservation
    # is durable before this transaction and remains so on any error below.
    with registry.routes._tx() as tx:
        table = tx.get("control", _ROUTES)
        require(table.get(project) == route, "STALE")
        recheck()
        _check_overlap(table, project, row)
        if route["book"] is None:
            require(not path.exists(), "CONFLICT")
            path.touch(exist_ok=False)
        else:
            require(_file(path) == route["book"], "STALE")
        file_id = _file(path)
        ledger = _open(path, project)
        with ledger._tx() as book:
            _check_book(book, facts)
            before, revision = None, 1
            if action == "RELEASE":
                before, previous = _read_anchor(book, route)
                require(previous["body"]["anchor"]["state"] == "ACTIVE", "STALE")
                revision = previous["revision"] + 1
            else:
                verifyBaseline(root, facts["baseline"], read=registry.read)
            volume, directory, _ = _directory(root)
            anchor = dict(rootId=project, volume=volume, dirId=directory, accountScope=facts["accountScope"],
                          registryGen=route["generation"], baseline=facts["baseline"],
                          ownerRun=row["run"], state=route["target"])
            env = dict(schema="EW12/1", kind="Root", project=project, run=row["run"],
                       opId=row["opId"], actor=facts["actor"], revision=revision,
                       epoch=book.epoch, expectedSeq=book.seq, inputs=[proof, facts["baseline"]],
                       body=dict(anchor=anchor), at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
            book.put("control", _ACTIVE, makeRef(env))
            active = record(book, env, before=before, authorize=lambda *_: recheck(),
                            resolve=lambda _, ref: _original(registry, ref))
        with ledger._tx() as book:
            require(_read_anchor(book, route) == (active, env) and book.epoch == facts["epoch"]
                    and book.seq == facts["expectedSeq"] + 1 and _file(path) == file_id, "STALE")
            recheck()
            _save(tx, table, project, dict(route, state=route["target"], book=file_id))
        return _result("OK", route["target"], project, active)


def _result(status, reason, project, ref=None):
    return dict(result=status, reason=reason, refs=[ref] if ref else [],
                held=[project] if project and status != "OK" else [],
                next=["QUERY"] if status == "HOLD" else [])


def bindRoot(root, *, registry, run, opId, expectedGen, baseline):
    """BIND at the prior generation (initially zero), otherwise name the current
    generation and original run/opId. Only the controller selects the action.
    """
    project = None
    try:
        root = Path(root)
        project = digest(_directory(root))
        request = dict(project=project, run=ident(run), opId=ident(opId),
                       expectedGen=natural(expectedGen), baseline=validateRef(baseline, "EW11.Baseline"))
        return _bind(root, registry, request)
    except ValueError as exc:
        reason = str(exc)
        if reason in ("PENDING", "MISSING", "UNKNOWN"):
            return _result("HOLD", reason, project)
        if reason in ("STALE", "CONFLICT"):
            return _result(reason, reason, project)
        return _result("DENY", reason if reason in ("REVOKED", "IDENTITY", "SCOPE") else "SCHEMA", project)
    except (KeyError, TypeError, OSError, AttributeError, sqlite3.Error):
        return _result("HOLD", "UNKNOWN", project)
