"""EW/A1 controller-only operations over the I03 ledger.

The trusted controller opens finite pools through TicketOffice.open_pool. Its
ActionGate.current resolves the exact envelope, physical resource IDs and
owner-authorized query or authenticated host receipt. Neither proposal JSON
nor a returned operation reference is permission to send.
"""
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from adapters.isolation import _dir
from bridge.assurance import observe
from bridge.host import _time
from bridge.project import readSnapshot
from bridge.protocol import _fields, _hash, make_ref, parse_envelope, validate_ref, verify_ref
from core.decode import canonical, strict_loads
from core.snapshot import captureSnapshot, _read
from core.store import digest, ident, natural, require
from core.tickets import _available

_ORIGIN = ("host", "account", "session", "route")
_BIND = (*_ORIGIN, "grant", "run", "baseline", "plan", "lock", "effect")
_NEXT = {"RESERVED": {"SENT", "SETTLED"}, "SENT": {"UNKNOWN", "CONFIRMED", "SETTLED"},
         "UNKNOWN": {"CONFIRMED", "SETTLED"}, "CONFIRMED": {"SETTLED"}, "SETTLED": set()}


def _copy(value):
    return strict_loads(canonical(value))


def _refs(env, kind):
    return [r for r in env["inputs"] if r["kind"] == "EW11." + kind]


def _one(env, kind):
    refs = _refs(env, kind)
    require(len(refs) == 1, "MISSING" if not refs else "CONFLICT")
    return refs[0]


def _fetch(gate, ref):
    body = _copy(gate.read(_copy(ref)))
    require(digest(body) == ref["digest"], "STALE")
    return body


def readOperation(tx, ref, *, project_ref):
    """Controller projection, only after current read authorization in tx."""
    validate_ref(ref, "Operation", project_ref=project_ref)
    body = tx.get("evidence", ref)
    require(body is not None, "MISSING")
    return verify_ref(ref, "Operation", body["opId"], body, project_ref=project_ref)


def _baseline(gate, env, ctx, root_id):
    if env["scope"] == "setup":
        lock = _one(env, "Lock")
        require(lock["digest"] == ctx["lock"], "STALE")
        _fetch(gate, lock)
        _fetch(gate, _one(env, "Preimage"))
        return
    project = env["projectRef"]
    ref = _one(env, "Baseline")
    base = _fetch(gate, ref)
    ws = base["workspace"]
    require(ref["digest"] == ctx["baseline"] and base["projectId"] == project["key"]
            and base["completeness"] == "complete" and ws["root"] == root_id, "STALE")
    _hash(ws["changes"])
    old = readSnapshot(ws["snapshotRef"], gate.read, project_ref=project)
    root = Path(ctx["root"])
    # Never read a new, unapproved file even when rechecking an existing pin.
    approved = {root, root / ".git"}
    for row in old["files"]:
        path = root / row["path"]
        require(path.is_relative_to(root) and ".." not in path.parts, "SCOPE")
        approved.add(path)
        approved.update(p for p in path.parents if p.is_relative_to(root))

    def allow(path):
        return path in approved or path.is_relative_to(root / ".git")

    live = captureSnapshot(root, old["policy"], {}, allow)
    require(all(old[k] == live[k] for k in ("files", "head", "dirty")), "STALE")
    if live["head"] != "NO_GIT":
        head = _read(root / ".git" / "HEAD", allow, True).decode("ascii").strip()
        branch = head[16:] if head.startswith("ref: refs/heads/") else "absent"
        require(branch == ws["branch"], "STALE")


def _budget(tx, row, owner):
    pool, amount = ident(row["pool"]), natural(row["cost"])
    unit = tx._db.execute("SELECT unit FROM pool WHERE k=?", (pool,)).fetchone()
    budget = owner["budget"]
    require(unit == (budget["unit"],) and 0 < amount <= _available(tx, pool), "SCOPE")
    used = tx.get("budget", row["grantKey"], 0)
    require(used + amount <= budget["limit"], "SCOPE")
    tx.put("budget", row["grantKey"], used + amount)
    tx._db.execute("INSERT INTO reservation(ticket,project,pool,amount) VALUES(?,?,?,?)",
                   (row["ticket"], tx.project, pool, amount))


def _held(tx, row):
    for key in row["keys"]:
        require(tx._db.execute("SELECT project,owner FROM resource WHERE k=?", (key,)).fetchone()
                == (tx.project, row["ticket"]), "UNKNOWN")
    require(tx._db.execute("SELECT project,pool,amount,actual FROM reservation WHERE ticket=?",
                           (row["ticket"],)).fetchone() ==
            (tx.project, row["pool"], row["cost"], None), "UNKNOWN")


def _reserve(tx, env, ctx, req, root, resources, ids):
    _fields(req, "state card attempt author pool cost".split())
    card = ident(req["card"])
    ident(req["author"])
    natural(req["attempt"])
    op = env["opId"]
    business = digest([root, ctx["run"], card, env["action"], ids])
    # I03 resource is global across project names, accounts and runs. The
    # card fence also survives a different target set or an expired lease.
    keys = ids + [digest(["EW11.card", root, card])]
    return dict(**req, ticket=digest(["EW11", tx.project, op]), businessKey=business,
                root=root, keys=keys, resourceRefs=resources, targetOpId=op,
                preimages=_refs(env, "Preimage"),
                epoch=tx.epoch, actor=env["actor"], action=env["action"],
                requestHash=digest(env), binding={k: ctx[k] for k in _BIND},
                grantKey=["EW11", digest(ctx["grant"])])


def _receipt(gate, env, ctx, row, req):
    ref = _one(env, "Receipt")
    require(ctx.get("receipt") == ref, "SCOPE")
    proof = _fetch(gate, ref)
    _fields(proof, [*_ORIGIN, "targetOpId", "requestHash", "actual", "disposition", "evidence"])
    _hash(proof["evidence"])
    require(all(proof[k] == row["binding"][k] for k in _ORIGIN)
            and all(proof[k] == row[k] for k in ("targetOpId", "requestHash")), "SCOPE")
    amount = natural(proof["actual"])
    if proof["disposition"] == "confirmed":
        require(amount <= row["cost"] and row["state"] in {"SENT", "UNKNOWN", "CONFIRMED"}, "SCOPE")
    else:
        require(proof["disposition"] == "not-sent" and amount == 0 and req["state"] == "SETTLED"
                and row["state"] != "CONFIRMED", "SCOPE")
    require(row.get("receipt", ref) == ref, "CONFLICT")
    row["receipt"] = ref
    if req["state"] == "SETTLED":
        require(natural(req["actual"]) == amount and req["disposition"] == proof["disposition"], "SCOPE")
        require(proof["disposition"] != "confirmed" or row["state"] == "CONFIRMED", "CONFLICT")


def _assignment(tx, gate, env, ctx, row):
    if env["action"] != "DISPATCH":
        return
    assignment = _fetch(gate, _one(env, "Assignment"))
    require(assignment["opRef"] == tx.get("evidence", ["EW11", row["targetOpId"]])
            and assignment["card"] == row["card"] and assignment["route"] == ctx["route"]
            and natural(assignment["attempt"]) == row["attempt"], "SCOPE")
    project = env["projectRef"]
    ref = validate_ref(assignment["actorRef"], "Actor", project_ref=project)
    actor = verify_ref(ref, "Actor", row["author"], _fetch(gate, ref), project_ref=project)
    require(actor["id"] == row["author"], "SCOPE")


def _advance(tx, gate, env, ctx, row, req):
    state = req["state"]
    require(state in _NEXT[row["state"]], "CONFLICT")
    _held(tx, row)
    if state == "SENT":
        require(row["preimages"] == _refs(env, "Preimage") and
                row["epoch"] == tx.epoch and row["actor"] == env["actor"]
                and row["action"] == env["action"] and
                all(ctx[k] == v for k, v in row["binding"].items()), "STALE")
        _assignment(tx, gate, env, ctx, row)
        require(_available(tx, row["pool"]) >= 0, "SCOPE")
    else:
        require(env["action"] == ("CLOSE" if env["scope"] == "project" else row["action"]), "SCOPE")
        if state in {"CONFIRMED", "SETTLED"}:
            _receipt(gate, env, ctx, row, req)
    row["state"] = state


def _persist(tx, env, row, req, project, owner, apply):
    op, state = env["opId"], req["state"]
    if state == "RESERVED":
        tx.claim(row["keys"], row["ticket"])
        _budget(tx, row, owner)
    elif state == "SETTLED":
        tx.release(row["keys"], row["ticket"])
        tx._db.execute("UPDATE reservation SET actual=?,disposition=? WHERE ticket=?",
                       (req["actual"], req["disposition"], row["ticket"]))
        used = tx.get("budget", row["grantKey"])
        tx.put("budget", row["grantKey"], natural(used - row["cost"] + req["actual"]))
    out = make_ref("Outbox", op, row, project_ref=project)
    tx.once("outbox", out, row)
    body = dict(opId=op, businessKey=row["businessKey"], requestHash=digest(env),
                beforeSeq=tx.seq, afterSeq=tx.seq+1, epoch=tx.epoch,
                resourceRefs=row["resourceRefs"], outboxRef=out, state=state)
    ref = make_ref("Operation", op, body, project_ref=project)
    tx.once("evidence", ref, body)
    tx.once("evidence", ["EW11", op], ref)
    tx.put("dispatch", ["EW11", row["targetOpId"]], ref)
    if apply:
        apply(tx, _copy(ref))
    require(tx.epoch == env["epoch"], "STALE")
    tx.record(op, env, env["expectedSeq"])
    return ref


def _current(gate, tx, env):
    ctx = _copy(gate.current(tx, _copy(env)))
    require(ctx["stopped"] is False, "STOPPED")
    require(tx.epoch == env["epoch"] and ctx["projectRef"] == env.get("projectRef")
            and ctx["request"] == digest(env), "STALE")
    return ctx


def _send(gate, env, decision, row, ref, send):
    # SENT is durably consumed BEFORE the external call. Never run this path
    # from a replay, even if the process died immediately after the commit.
    with gate.authority.store._tx() as tx:
        require(tx.seq == env["expectedSeq"] + 1, "UNKNOWN")
        ctx = _current(gate, tx, env)
        require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"], "STALE")
        _held(tx, row)
        _assignment(tx, gate, env, ctx, row)
        observe(ctx, gate.read, env.get("projectRef"), digest(_dir(Path(ctx["root"]))))
        # Finish blocking evidence reads before the last live source scan.
        _baseline(gate, env, ctx, row["root"])
        require(_current(gate, tx, env) == ctx, "STALE")
        gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                               baseline=ctx["baseline"], action=env["action"], tx=tx)
        require(_time(decision["expires"]) > datetime.now(timezone.utc)
                and _available(tx, row["pool"]) >= 0, "STALE")
        try:
            send(tx, _copy(ref))
        except Exception as exc:
            raise ValueError("UNKNOWN") from exc


def _commit(env, decision_ref, gate, apply, send):
    project = env.get("projectRef")
    op = env["opId"]
    with gate.authority.store._tx() as tx:
        ctx = _current(gate, tx, env)
        if tx.get("evidence", ["EW11", op]):
            # Original expectedSeq is intentionally stale. Returning the immutable
            # receipt requires live READ permission, never another execution.
            gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                                   baseline=ctx["baseline"], action="READ", tx=tx)
            require(tx.previous(op, env), "UNKNOWN")
            ref = tx.get("evidence", ["EW11", op])
            body = readOperation(tx, ref, project_ref=project)
            require(body["opId"] == op and body["requestHash"] == digest(env), "STALE")
            validate_ref(decision_ref, "Decision", project_ref=project)
            decision = _fetch(gate, decision_ref)
            require(decision["result"] == "ALLOW" and
                    digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"]
                    and _time(decision["expires"]) > datetime.now(timezone.utc), "STALE")
            observe(ctx, gate.read, project, digest(_dir(Path(ctx["root"]))))
            gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                                   baseline=ctx["baseline"], action="READ", tx=tx)
            return ref
        decision = gate.check(tx, env, decision_ref)
        require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"], "STALE")
        _, owner = gate.authority._verified(tx, ctx["grant"], env["actor"], ctx["run"],
                                            ctx["baseline"], env["action"])
        root = digest(_dir(Path(ctx["root"])))
        if project:
            verify_ref(project, "Project", tx.project, {"root": root})
        req = _fetch(gate, _one(env, "Request"))
        state = req["state"]
        require(send is None or state == "SENT", "SCOPE")
        resources = sorted(_refs(env, "Resource"), key=lambda ref: ref["key"])
        ids = sorted(_fetch(gate, r)["id"] for r in resources)
        for key in ids:
            _hash(key)
        require(ids and len(ids) == len(set(ids)), "CONFLICT")
        if state != "QUERY":
            require(ctx["effect"] != "read", "SCOPE")
        if state == "RESERVED":
            require(env["action"] != "CLOSE", "SCOPE")
        if state in {"RESERVED", "SENT"}:
            _baseline(gate, env, ctx, root)
        if state == "RESERVED":
            row = _reserve(tx, env, ctx, req, root, resources, ids)
        else:
            extra = ["actual", "disposition"] if state == "SETTLED" else []
            _fields(req, ["state", "targetOpId", "requestHash", *extra])
            target = ident(req["targetOpId"])
            _hash(req["requestHash"])
            if state == "QUERY":
                require(env["action"] == "READ" and apply is None and op != target
                        and ctx.get("query") == dict(targetOpId=target, requestHash=req["requestHash"]), "SCOPE")
            latest = tx.get("dispatch", ["EW11", target])
            require(latest, "UNKNOWN")
            out = readOperation(tx, latest, project_ref=project)["outboxRef"]
            row = tx.get("outbox", out)
            require(row and digest(row) == out["digest"] and row["root"] == root
                    and row["resourceRefs"] == resources and row["targetOpId"] == target
                    and row["requestHash"] == req["requestHash"], "SCOPE")
            if state == "QUERY":
                gate.check(tx, env, decision_ref)
                return latest
            _advance(tx, gate, env, ctx, row, req)
        # Final live check after all potentially blocking reads, before writes.
        gate.check(tx, env, decision_ref)
        ref = _persist(tx, env, row, req, project, owner, apply)
    if send is not None:
        _send(gate, env, decision, row, ref, send)
    return ref


def commitTransition(env, decision_ref, *, gate, apply=None, send=None):
    """Only authenticated controller callables. apply(tx, ref) may stage SQL
    projections only. send(tx, ref) performs the fenced one-shot external
    effect, without ledger writes. Treat SENT without confirmation as unknown.
    A new READ/QUERY resolves the latest immutable ref without writing anything.
    """
    try:
        return _commit(parse_envelope(canonical(env)), _copy(decision_ref), gate, apply, send)
    except (KeyError, FileNotFoundError) as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError("SCHEMA") from exc
    except (OSError, sqlite3.Error) as exc:
        raise ValueError("UNKNOWN") from exc
    except ValueError as exc:
        if str(exc) in {"SCOPE", "SCHEMA", "STALE", "MISSING", "UNKNOWN", "STOPPED", "CONFLICT"}:
            raise
        raise ValueError("SCOPE" if str(exc) in {"REVOKED", "IDENTITY", "BUDGET"} else "UNKNOWN") from exc
