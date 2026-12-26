"""Controller-only EW/A1 dispatch. Never execute a model or worker command here.

Gate.current.work supplies parent (exclusive, grant-covered staging directory),
actorRef (authenticated {id, eligible:true}), held and busy (other cards). For
WRITE it also pins proposalDigest after host completion checks. These values,
the Decision and the evidence store must all come from the trusted controller.

A10 seals all members in one transaction. Store the immutable Evidence by ref
in evidence and set delivery[["EW11.pass", digest(admissionRef), card]] to that
ref for each member. Evidence has result PASS, receiptBatchId and assignments
and deltaRefs keyed by exact member ID. Invalidate the mutable index on reopen.
Assignment and Delta never imply acceptance or a real host completion.
"""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import subprocess

from adapters.isolation import _commit, _dir, _git, inventory, path_in
from bridge.assurance import observe
from bridge.coverage import ready
from bridge.gates import readAdmission
from bridge.host import _time
from bridge.office import (_baseline, _copy, _current, _fetch, _held, _one, _refs,
                           commitTransition, readOperation)
from bridge.project import readSnapshot
from bridge.protocol import FLOORS, make_ref, parse_envelope, validate_ref, verify_ref
from core.decode import canonical
from core.snapshot import _read
from core.store import digest, require


def resourceIds(plan, card, root):
    """A06 Resource inputs have bodies {id: value}. Include physical aliases."""
    root = Path(root)
    identity = _dir(root)
    item = plan["cards"][card]
    ids = set(item["resources"])
    for other in item["conflicts"]:
        ids.add(digest(["EW11.conflict", identity, sorted([card, other])]))
    for name in item["writes"]:
        path = path_in(root, name)
        ids.add(digest(["EW11.path", identity, name.upper()]))
        if path.exists():
            require(path.is_file(), "SCOPE")
            stat = path.lstat()
            ids.add(digest(["EW11.file", str(stat.st_dev), str(stat.st_ino)]))
    return sorted(ids)


def _stored(tx, gate, ref, kind):
    body = tx.get("evidence", ref)
    require(body and digest(body) == ref["digest"] and _fetch(gate, ref) == body, "STALE")
    admission = tx.get("evidence", body["admissionRef"])
    require(admission and digest(admission) == body["admissionRef"]["digest"], "STALE")
    return verify_ref(ref, kind, body["operationId"], body,
                      project_ref=admission["approvedScope"]["projectRef"])


def readAssignment(tx, ref, *, gate):
    """Inside the controller's authorized transaction, return the frozen assignment."""
    return _stored(tx, gate, ref, "Assignment")


def _inspect(record):
    root = Path(record["root"])
    require(_dir(root) == record["identity"], "STALE")
    files = inventory(root)
    if record["objects"] is not None:
        require(_dir(root / ".git/objects") == record["objects"], "STALE")
    else:
        require(not (root / ".git").exists(), "SCOPE")
    require(digest({k: v for k, v in files.items() if k.startswith(".git/")}) ==
            record["metadata"], "STALE")
    return {k: v for k, v in files.items() if not k.startswith(".git/")}


def readDelta(tx, ref, *, gate):
    """Return a controller candidate only while its full tree still matches."""
    delta = _stored(tx, gate, ref, "Delta")
    require(_inspect(delta) == delta["files"], "STALE")
    return delta


def _parents(tx, gate, admission, plan, card, work):
    def passed(k):
        return tx.get("delivery", ["EW11.pass", digest(admission), k])

    require(not passed(card), "CONFLICT")
    verified, proofs, sources = set(), {}, {}
    # Include transitive producer changes exactly once, in plan order.
    pending = list(plan["cards"][card]["depends"])
    while pending:
        key = pending.pop()
        if key in proofs:
            continue
        batch = plan["cards"][key]["receiptBatchId"]
        members = set(plan["receiptBatches"][batch])
        ref = passed(key)
        require(ref and all(passed(m) == ref for m in members), "MISSING")
        evidence = tx.get("evidence", ref)
        validate_ref(ref, "Evidence", project_ref=tx.get("evidence", admission)["approvedScope"]["projectRef"])
        require(evidence and digest(evidence) == ref["digest"]
                and evidence["receiptBatchId"] == batch and evidence["result"] == "PASS"
                and evidence["assignments"].keys() == evidence["deltaRefs"].keys() == members, "STALE")
        verified.update(members)
        assignment = evidence["assignments"][key]
        a = readAssignment(tx, assignment, gate=gate)
        output = evidence["deltaRefs"][key]
        d = readDelta(tx, output, gate=gate)
        require(a["card"] == key and a["admissionRef"] == admission
                and d["assignmentRef"] == assignment
                and tx.get("delivery", ["EW11.delta", assignment]) == output, "STALE")
        proofs[key] = dict(evidenceRef=ref, deltaRef=output)
        sources[key] = d
        pending.extend(plan["cards"][key]["depends"])
    require(card in ready(plan, verified, held=work["held"], busy=work["busy"]), "SCOPE")
    return proofs, sources


def _inputs(gate, ctx, plan, sources):
    baseline = _fetch(gate, plan["baseRef"])
    snap = readSnapshot(baseline["workspace"]["snapshotRef"], gate.read, project_ref=ctx["projectRef"])
    origins = {row["path"]: (Path(ctx["root"]), row["digest"]) for row in snap["files"]}
    for key in sorted(sources, key=lambda k: (plan["cards"][k]["layer"], k)):
        source = sources[key]
        for change in source["changes"]:
            name = change["path"]
            require(origins.get(name, (None, None))[1] == change["before"], "CONFLICT")
            if change["after"] is None:
                del origins[name]
            else:
                origins[name] = (Path(source["root"]), change["after"])
    return origins


def _context(tx, gate, env, decision, card):
    _, plan = readAdmission(tx, env, gate=gate)
    ctx = _current(gate, tx, env)
    work = ctx["work"]
    # Recheck I03 for reservation, delivery and collection. The controller's
    # snapshot can go stale between planning work and taking the write lock.
    from bridge.incident import incidentWork
    incident = incidentWork(tx, _one(env, "Admission"), card)
    require(card not in incident["held"], "SCOPE")
    if env["action"] == "DISPATCH" and not _refs(env, "Assignment"):
        require(all(work.get(k) == incident.get(k) for k in ("reopen", "resolutionRef"))
                and _refs(env, "Resolution") == ([incident["resolutionRef"]]
                     if "resolutionRef" in incident else []), "STALE")
    item, limits = plan["cards"][card], plan["actionFloors"][card]
    author = item["owner"]
    project = env["projectRef"]
    actor = verify_ref(work["actorRef"], "Actor", author, _fetch(gate, work["actorRef"]),
                       project_ref=project)
    require(actor["id"] == author and actor.get("eligible") is True and author not in
            (env["actor"], ctx["session"], ctx["admission"]["user"]), "SCOPE")
    assurance = _fetch(gate, decision["assuranceRef"])
    require(assurance["outcome"] == "ALLOW" and ctx["risks"] == limits["risks"]
            and all(assurance[k] == limits[k] for k in (*FLOORS, "requiredLevel")), "SCOPE")
    parent, root = Path(work["parent"]), Path(ctx["root"])
    require(gate.authority.allows_path(ctx["grant"], parent, actor=env["actor"], run=ctx["run"],
            baseline=ctx["baseline"], action="WRITE", tx=tx) and not parent.is_relative_to(root)
            and not root.is_relative_to(parent), "SCOPE")
    _dir(parent)
    ids = sorted(_fetch(gate, r)["id"] for r in _refs(env, "Resource"))
    require(ids == resourceIds(plan, card, root), "SCOPE")
    proofs, sources = _parents(tx, gate, _one(env, "Admission"), plan, card, work)
    return ctx, plan, proofs, sources


def _last(tx, gate, env, ctx, decision):
    require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"], "STALE")
    root = digest(_dir(Path(ctx["root"])))
    observe(ctx, gate.read, env["projectRef"], root)
    _baseline(gate, env, ctx, root)
    require(ctx == _current(gate, tx, env), "STALE")
    for action in {env["action"], "WRITE", "IMPLEMENT"}:
        gate.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                               baseline=ctx["baseline"], action=action, tx=tx)
    require(_time(decision["expires"]) > datetime.now(timezone.utc), "STALE")


def _materialize(root, origins, level, check):
    """Import only pinned bytes. Git config, refs and objects are never copied."""
    files = {}
    check()
    root.mkdir()
    identity = _dir(root)
    for name, (source, expected) in sorted(origins.items()):
        src, dst = path_in(source, name), path_in(root, name)
        require(_read(src, lambda p: p == src)[0] == expected, "STALE")
        data = src.read_bytes()
        require(hashlib.sha256(data).hexdigest() == expected and _dir(root) == identity, "STALE")
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as f:
            f.write(data)
        files[name] = expected
    objects = head = None
    if level != "L1":
        check()
        _git(root, "init", "-q", "--template=", "-b", "isolated")
        objects = _dir(root / ".git/objects")
        check()
        head = _commit(root, files)
    raw = inventory(root)
    metadata = digest({k: v for k, v in raw.items() if k.startswith(".git/")})
    record = dict(root=str(root), identity=identity, files=files, objects=objects,
                  metadata=metadata, head=head)
    require(_inspect(record) == files, "STALE")
    return record


def _row(tx, ref, project):
    out = readOperation(tx, ref, project_ref=project)["outboxRef"]
    row = tx.get("outbox", out)
    require(row and digest(row) == out["digest"], "STALE")
    _held(tx, row)
    return row

def _match(tx, gate, env, decision, ref):
    a = readAssignment(tx, ref, gate=gate)
    ctx, plan, proofs, _ = _context(tx, gate, env, decision, a["card"])
    key = a["operationId"]
    row = _row(tx, tx.get("dispatch", ["EW11", key]), env["projectRef"])
    require(a["admissionRef"] == _one(env, "Admission") and a["parentProofs"] == proofs
            and a["actorRef"] == ctx["work"]["actorRef"] and a["route"] == ctx["route"]
            and a["parentIdentity"] == _dir(Path(ctx["work"]["parent"]))
            and a["lease"] == row["ticket"] and row["state"] in ("SENT", "CONFIRMED")
            and a["opRef"] == tx.get("evidence", ["EW11", key])
            and row["resourceRefs"] == sorted(_refs(env, "Resource"), key=lambda r: r["key"]), "SCOPE")
    return a, ctx


def _issue(env, decision_ref, gate, send):
    require(env["scope"] == "project" and env["action"] == "DISPATCH", "SCOPE")
    req = _fetch(gate, _one(env, "Request"))
    reserve = req["state"] == "RESERVED"
    require(reserve or (req["state"] == "SENT" and callable(send)), "SCOPE")
    op = env["opId"] if reserve else req["targetOpId"]
    index = ["EW11.assignment", op]
    decision = _fetch(gate, decision_ref)
    created = []

    def stage(tx, receipt):
        if reserve:
            card = req["card"]
            ctx, plan, _, _ = _context(tx, gate, env, decision, card)
            require(req["author"] == plan["cards"][card]["owner"] and req["attempt"] > 0
                    and not _refs(env, "Assignment"), "SCOPE")
            attempt_key = ["EW11.attempt", ctx["run"], card]
            previous = tx.get("attempt", attempt_key)
            require(req["attempt"] == (previous["attempt"] + 1 if previous else 1), "CONFLICT")
            if previous:
                require(ctx["work"]["reopen"] == previous["operationId"]
                        and ctx["work"]["resolutionRef"] in _refs(env, "Resolution"), "SCOPE")
                _fetch(gate, ctx["work"]["resolutionRef"])
            _last(tx, gate, env, ctx, decision)
            tx.put("attempt", attempt_key, dict(attempt=req["attempt"], operationId=op))
            created.append(True)
        else:
            ref = _one(env, "Assignment")
            require(tx.get("evidence", index) == ref, "SCOPE")
            a, ctx = _match(tx, gate, env, decision, ref)
            require(_inspect(a["sandbox"]) == a["sandbox"]["files"], "STALE")
            _last(tx, gate, env, ctx, decision)
            tx.once("evidence", ["EW11.sent", op], dict(sentRef=receipt,
                                                        assuranceRef=decision["assuranceRef"]))

    def intent(tx, receipt):
        ref = _one(env, "Assignment")
        a, ctx = _match(tx, gate, env, decision, ref)
        require(_inspect(a["sandbox"]) == a["sandbox"]["files"], "STALE")
        actor = _fetch(gate, a["actorRef"])
        _last(tx, gate, env, ctx, decision)
        send(dict(opId=op, assignmentRef=ref, sentRef=receipt, route=a["route"],
                  author=actor["id"], workspace=a["sandbox"]["root"], writeSet=a["writeSet"]))

    receipt = commitTransition(env, decision_ref, gate=gate, apply=stage,
                               send=None if reserve else intent)
    with gate.authority.store._tx() as tx:
        if not created:
            ref = tx.get("evidence", index)
            require(ref, "UNKNOWN")
            a = tx.get("evidence", ref)
            require(a and digest(a) == ref["digest"], "STALE")
        else:
            # Reservation was durably committed before the first filesystem effect.
            # Failure leaves the lease held. A replay never creates another copy.
            require(tx.seq == env["expectedSeq"] + 1, "UNKNOWN")
            card = req["card"]
            ctx, plan, proofs, sources = _context(tx, gate, env, decision, card)
            item = plan["cards"][card]
            row = _row(tx, receipt, env["projectRef"])
            parent = Path(ctx["work"]["parent"])
            identity = _dir(parent)
            origins = _inputs(gate, ctx, plan, sources)

            def check():
                require(_dir(parent) == identity, "STALE")
                _last(tx, gate, env, ctx, decision)

            sandbox = _materialize(parent / ("w-" + row["ticket"]), origins,
                                   plan["actionFloors"][card]["requiredLevel"], check)
            a = dict(admissionRef=_one(env, "Admission"), card=card, receiptBatchId=item["receiptBatchId"],
                     route=ctx["route"], attempt=row["attempt"], actorRef=ctx["work"]["actorRef"],
                     parentProofs=proofs, baseRef=plan["baseRef"], lease=row["ticket"],
                     writeSet=item["writes"], sandbox=sandbox, opRef=receipt, operationId=op,
                     parentIdentity=identity, assuranceRef=decision["assuranceRef"])
            ref = make_ref("Assignment", op, a, project_ref=env["projectRef"])
            check()
            tx.once("evidence", ref, a)
            tx.once("evidence", index, ref)
            tx.record(digest(index), dict(assignmentRef=ref, opRef=receipt), tx.seq)
    if reserve:
        gate.emit(_copy(ref), _copy(a))
    return ref


def issueWork(env, decision_ref, *, gate, send=None):
    """DISPATCH twice with A06 RESERVED then SENT. Refresh expectedSeq each time.
    Return AssignmentRef. send(intent) only hands one JSON intent to the bound
    host. A crash after reservation or SENT is for reconciliation, never resend.
    """
    try:
        return _issue(parse_envelope(canonical(env)), _copy(decision_ref), gate, send)
    except KeyError as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError("SCHEMA") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("UNKNOWN") from exc


def _proposal(a, ref):
    before = a["sandbox"]["files"]
    after = _inspect(a["sandbox"])
    changes = []
    for name in sorted(before.keys() | after.keys()):
        if before.get(name) == after.get(name):
            continue
        require(name in a["writeSet"], "SCOPE")
        action = "CREATE" if name not in before else "DELETE" if name not in after else "MODIFY"
        changes.append(dict(path=name, action=action, before=before.get(name), after=after.get(name)))
    require(changes, "MISSING")
    return dict(assignmentRef=ref, baseRef=a["baseRef"], attempt=a["attempt"], files=changes)


def collectProposal(assignmentRef, *, gate):
    """Controller read only. Proposal contains digests, never paths to external bytes."""
    with gate.authority.store._tx() as tx:
        a = readAssignment(tx, assignmentRef, gate=gate)
        admission = tx.get("evidence", a["admissionRef"])
        scope = admission["approvedScope"]
        require(tx.get("approval", ["EW11", scope["run"]]) == a["admissionRef"]
                and tx.get("evidence", ["EW11.sent", a["operationId"]])
                and tx.epoch == admission["epoch"], "STALE")
        gate.authority.resolve(admission["userGrant"]["receipt"], actor=scope["actor"], run=scope["run"],
                               baseline=a["baseRef"]["digest"], action="READ", tx=tx)
        return _proposal(a, assignmentRef)


def applyProposal(env, decision_ref, *, gate):
    """WRITE to a new controlled candidate. Never mutate the worker copy or master.
    Request must equal the complete live diff and the trusted host's proposalDigest.
    """
    env = parse_envelope(canonical(env))
    require(env["scope"] == "project" and env["action"] == "WRITE", "SCOPE")
    ref = _one(env, "Assignment")
    op = env["opId"]
    with gate.authority.store._tx() as tx:
        decision = gate.check(tx, env, decision_ref)
        a, ctx = _match(tx, gate, env, decision, ref)
        require(not tx.get("delivery", ["EW11.delta", ref])
                and tx.get("evidence", ["EW11.sent", a["operationId"]]), "CONFLICT")
        proposal = _fetch(gate, _one(env, "Request"))
        require(ctx["work"]["proposalDigest"] == digest(proposal)
                and canonical(_proposal(a, ref)) == canonical(proposal), "SCOPE")
        sandbox = a["sandbox"]
        root = Path(sandbox["root"])
        # Derive the exact import from the frozen tree and authorized patch.
        # A second enumeration cannot silently add an unapproved file.
        origins = {k: (root, v) for k, v in sandbox["files"].items()}
        for change in proposal["files"]:
            if change["action"] == "DELETE":
                del origins[change["path"]]
            else:
                origins[change["path"]] = (root, change["after"])
        parent = Path(ctx["work"]["parent"])

        def check():
            require(_dir(parent) == a["parentIdentity"] and _proposal(a, ref) == proposal, "STALE")
            _last(tx, gate, env, ctx, decision)

        level = _fetch(gate, decision["assuranceRef"])["requiredLevel"]
        candidate = _materialize(parent / ("c-" + a["lease"]), origins, level, check)
        check()
        delta = dict(**candidate, operationId=op, assignmentRef=ref, admissionRef=a["admissionRef"],
                     proposalDigest=digest(proposal), changes=proposal["files"],
                     assuranceRef=decision["assuranceRef"])
        result = make_ref("Delta", op, delta, project_ref=env["projectRef"])
        tx.once("evidence", result, delta)
        tx.once("delivery", ["EW11.delta", ref], result)
        tx.record(op, env, env["expectedSeq"])
    gate.emit(_copy(result), _copy(delta))
    return result
