"""I32 只准备独立数据槽。活动指针、外部授权、交换和清退均归安装控制器。

调用方持有排他锁和写前日志。authorize(query) 每次重新查实停派、账户、
授权代、完整未决清单、原号、槽归属、转换程序和所有目标。返回独立原件的
Evidence 引用及其绑定。migrate/reverse 是该控制器已审的本地转换函数，
不得取自待验包、项目或请求。转换只得到复制出的 SQLite 连接。
"""
from contextlib import closing
import os
import re
import sqlite3

from bridge.core_registry import CoreContext, selectedCore, validateCore
from bridge.protocol import parse_envelope, verify_ref
from bridge.registry import makeRef, validateRef
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, ident, natural, operation, require
from pack.build import sha
from pack.host_lock import directory, plain_read


_TABLES = ("project", "event", "projection", "resource", "pool", "reservation")


def _slot(value):
    require(type(value) is dict and value.keys() == {"slot", "artifact", "dataVersion", "schema"}, "SCHEMA")
    for key in ("schema", "artifact"):
        require(type(value[key]) is str and re.fullmatch("[0-9a-f]{64}", value[key]), "SCHEMA")
    require("/" not in safe_relative(ident(value["slot"])) and natural(value["dataVersion"]) > 0, "SCOPE")
    return strict_loads(canonical(value))


def _db(root, slot):
    return directory(root / _slot(slot)["slot"]) / "ledger.db"


def _pointer(root):
    return _slot(strict_loads(plain_read(root / "active.json")))


def _schema(db):
    return digest([list(row) for row in db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")])


def _resources(event, kind, owner):
    return sorted(key for action, key, ticket in event["changes"] if action == kind and ticket == owner)


def _changed(event, domain, key, value):
    require([domain, digest(key), digest(value)] in event["changes"], "EVIDENCE")


def _ticket(project, events, rows, key, item, charges):
    """C 的 ticket 与 outbox 在同一 key 上更新，结算依据是原号事件。"""
    require(item["status"] in {"confirmed", "not-sent"}, "PENDING")
    ticket = rows["ticket"][key]
    tid = ticket["ticketId"]
    op = operation(ticket["run"], ticket["card"], ticket["attempt"], ticket["action"], ticket["targetDigest"])
    require(tid == digest([project, op]) and key == digest(tid) and ticket["project"] == project, "EVIDENCE")
    start, opened = events[op]
    end, closed = events[digest(["settle", tid])]
    req = opened["request"]
    original = {k: v for k, v in ticket.items() if k not in {"state", "nonce", "expires"}}
    require(req["request"] == original and start < end and
            item == dict(status=item["status"], **{k: req[k] for k in ("pool", "resources", "payload")}),
            "EVIDENCE")
    require(sorted(_resources(opened, "release", tid) + req["resources"]) == _resources(opened, "claim", tid),
            "EVIDENCE")
    require(_resources(closed, "release", tid) == req["resources"], "EVIDENCE")
    _changed(opened, "outbox", tid, dict(item, status="RESERVED"))
    _changed(closed, "outbox", tid, item)
    if ticket["state"] == "USED":
        seq, consumed = events[digest(["consume", tid])]
        require(start < seq < end and consumed["request"] == dict(ticket=tid), "EVIDENCE")
        _changed(consumed, "ticket", tid, ticket)
        _changed(consumed, "outbox", tid, dict(item, status="PENDING"))
    else:
        require(ticket["state"] == "VOID" and item["status"] == "not-sent", "PENDING")
    paid = natural(closed["request"]["actual"])
    require(closed["request"] == dict(ticket=tid, actual=paid, disposition=item["status"])
            and paid <= natural(req["cost"]) and (not paid or item["status"] == "confirmed"), "EVIDENCE")
    if item["pool"] is None:
        require(not req["cost"] and not paid, "EVIDENCE")
    else:
        require(charges.pop(tid) == (item["pool"], req["cost"], paid, item["status"]), "EVIDENCE")


def _operations(project, events, rows, charges):
    """A06 保存不可变的逐步快照。按真实日志序号折叠，仅最后一个 Operation 是活动头。"""
    next_states = {None: {"RESERVED"}, "RESERVED": {"SENT", "SETTLED"},
                   "SENT": {"UNKNOWN", "CONFIRMED", "SETTLED"}, "UNKNOWN": {"CONFIRMED", "SETTLED"},
                   "CONFIRMED": {"SETTLED"}, "SETTLED": set()}
    heads, seen = {}, set()
    evidence = rows["evidence"]
    for seq, event in events.values():
        for domain, key, checksum in event["changes"]:
            if domain != "outbox":
                continue
            item = rows["outbox"][key]
            if "status" in item:
                continue
            require(key not in seen and digest(item) == checksum, "EVIDENCE")
            seen.add(key)
            env = parse_envelope(canonical(event["request"]))
            op, state, target = env["opId"], item["state"], item["targetOpId"]
            scope = env.get("projectRef")
            if scope:
                verify_ref(scope, "Project", project, dict(root=item["root"]))
            require(op == event["op"] and env["expectedSeq"] == seq - 1, "EVIDENCE")
            tid = digest(["EW11", project, target])
            refs = sorted((r for r in env["inputs"] if r["kind"] == "EW11.Resource"), key=lambda r: r["key"])
            require(item["ticket"] == tid and item["resourceRefs"] == refs and refs, "EVIDENCE")
            prior, _ = heads.get(target, ({}, None))
            require(state in next_states[prior.get("state")], "PENDING")
            if state == "RESERVED":
                req = {k: item[k] for k in ("state", "card", "attempt", "author", "pool", "cost")}
                require(op == target and item["requestHash"] == digest(env)
                        and _resources(event, "claim", tid) == sorted(item["keys"])
                        and item["businessKey"] == digest([item["root"], item["binding"]["run"],
                                                           item["card"], item["action"], item["keys"][:-1]]),
                        "EVIDENCE")
            else:
                req = dict(state=state, targetOpId=target, requestHash=item["requestHash"])
                current = dict(prior, state=state)
                if state in {"CONFIRMED", "SETTLED"}:
                    receipts = [r for r in env["inputs"] if r["kind"] == "EW11.Receipt"]
                    require(receipts == [item["receipt"]] and prior.get("receipt", item["receipt"]) ==
                            item["receipt"], "EVIDENCE")
                    current["receipt"] = item["receipt"]
                require(current == item, "EVIDENCE")
                if state == "SETTLED":
                    pool, cost, actual, disposition = charges.pop(tid)
                    require((pool, cost) == (item["pool"], item["cost"]) and natural(actual) <= natural(cost)
                            and _resources(event, "release", tid) == sorted(item["keys"]), "EVIDENCE")
                    require((prior["state"] == "CONFIRMED" and disposition == "confirmed") or
                            (prior["state"] != "CONFIRMED" and disposition == "not-sent" and actual == 0),
                            "EVIDENCE")
                    req.update(actual=actual, disposition=disposition)
            require([r["digest"] for r in env["inputs"] if r["kind"] == "EW11.Request"] == [digest(req)],
                    "EVIDENCE")
            ref = evidence[digest(["EW11", op])]
            body = evidence[digest(ref)]
            verify_ref(ref, "Operation", op, body, project_ref=scope)
            out = body["outboxRef"]
            verify_ref(out, "Outbox", op, item, project_ref=scope)
            require(key == digest(out) and body == dict(opId=op, businessKey=item["businessKey"],
                    requestHash=digest(env), beforeSeq=seq - 1, afterSeq=seq, epoch=env["epoch"],
                    resourceRefs=refs, outboxRef=out, state=state), "EVIDENCE")
            _changed(event, "evidence", ref, body)
            _changed(event, "evidence", ["EW11", op], ref)
            _changed(event, "dispatch", ["EW11", target], ref)
            heads[target] = item, ref
    for target, (row, ref) in heads.items():
        require(row["state"] == "SETTLED" and rows["dispatch"].pop(digest(["EW11", target])) == ref, "PENDING")
    return seen


def _costs(project, events, rows):
    """I31 独立计量。按原号核最新修订及池余额，不把历史预留当作待决。"""
    heads, pools = {}, set()
    evidence, control = rows["evidence"], rows["control"]
    records = [env for env in evidence.values() if type(env) is dict
               and env.get("schema") == "EW12/1" and env.get("kind") == "RoundCost"]
    for env in sorted(records, key=lambda row: row["expectedSeq"]):
        ref = makeRef(env)
        op, row = env["opId"], env["body"]["ledger"]
        seq, event = events[ref["key"]]
        require(env["project"] == project and seq == env["expectedSeq"] + 1
                and evidence[digest(["EW12", ref["key"]])] == env, "EVIDENCE")
        _changed(event, "control", ["EW12", "I31", "head", op], ref)
        previous, revision, _ = heads.get(op, (None, 0, None))
        require(previous == row.get("previous") and env["revision"] == revision + 1, "EVIDENCE")
        detail = row["provenance"]
        facts = evidence[digest(["EW12", "I31", detail["key"]])]
        require(detail["kind"] == "EW12.CostDetail" and detail["digest"] == detail["key"] == digest(facts),
                "EVIDENCE")
        pools.add(facts["pool"])
        heads[op] = ref, env["revision"], row
    for op, (ref, _, row) in heads.items():
        require(control[digest(["EW12", "I31", "head", op])] == ref, "STALE")
        require(row["state"] in {"ESTIMATED", "POSTED", "CORRECTED", "RELEASED"}
                and row["reservation"] == 0, "PENDING")
    for pool in pools:
        pointer = control[digest(["EW12", "I31", "pool", pool])]
        entry = evidence[digest(["EW12", "I31", "balance", pointer])]
        require(digest(entry) == pointer and entry["pool"] == pool, "STALE")
        require(all(entry["balance"][k] == 0 for k in ("reserved", "conflicts", "hardPending")), "PENDING")


def _settled(db, project, events):
    rows = {domain: {} for domain in ("outbox", "ticket", "dispatch", "evidence", "control", "recovery")}
    for domain, key, raw in db.execute("SELECT domain,k,body FROM projection WHERE project=?", (project,)):
        if domain in rows:
            rows[domain][key] = strict_loads(raw)
    charges = {tid: (pool, cost, actual, disposition) for tid, pool, cost, actual, disposition in db.execute(
        "SELECT ticket,pool,amount,actual,disposition FROM reservation WHERE project=?", (project,))}
    try:
        operations = _operations(project, events, rows, charges)
        for key in rows["outbox"].keys() - operations:
            _ticket(project, events, rows, key, rows["outbox"][key], charges)
        require(rows["ticket"].keys() == rows["outbox"].keys() - operations and not charges, "PENDING")
        for key, row in rows["dispatch"].items():
            ticket = rows["ticket"][digest(row["ticket"])]
            require(key == digest([ticket["run"], ticket["card"], ticket["attempt"]])
                    and ticket["targetDigest"] == row["target"] and row["state"] in {"CLOSED", "STOPPED"}
                    and rows["recovery"][key]["terminal"] is True, "PENDING")
        _costs(project, events, rows)
    except (KeyError, TypeError, IndexError) as exc:
        raise ValueError("EVIDENCE") from exc


def _status(db, slot):
    """复核全部业务行、日志链、资源与账务，保留每项目的真实高水位。"""
    require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            and not db.execute("PRAGMA foreign_key_check").fetchall(), "IDENTITY")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    require((version or 1) == slot["dataVersion"] and _schema(db) == slot["schema"], "INCOMPATIBLE")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    require(tables == set(_TABLES), "INCOMPATIBLE")
    require(not db.execute("SELECT 1 FROM resource LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM reservation WHERE actual IS NULL LIMIT 1").fetchone(), "PENDING")
    totals = {}
    for table in _TABLES:
        # 行摘要与 SQLite 存储布局无关。表名只取自固定白名单。
        rows = []
        for row in db.execute("SELECT * FROM " + table):
            rows.append(digest([["blob", sha(x)] if type(x) is bytes else x for x in row]))
        totals[table] = [len(rows), digest(sorted(rows))]
    tips, expected_rows = {}, {}
    for project, seq, epoch, tip in db.execute("SELECT * FROM project"):
        n, previous = 0, "0" * 64
        events = {}
        for i, op, payload, receipt in db.execute(
                "SELECT seq,op,payload,receipt FROM event WHERE project=? ORDER BY seq", (project,)):
            n += 1
            expected = dict(event=digest([project, n, op]), seq=n, prev=previous, body=sha(payload))
            body = strict_loads(payload)
            require(i == n and receipt == canonical(expected) and body["op"] == op
                    and body["project"] == project, "EVIDENCE")
            events[op] = n, body
            for domain, key, value in body["changes"]:
                if domain not in {"claim", "release"}:
                    expected_rows[project, domain, key] = value
            previous = digest(expected)
        require(n == seq and previous == tip, "EVIDENCE")
        tips[ident(project)] = dict(seq=n, epoch=natural(epoch), tip=tip)
        _settled(db, project, events)
    require(tips, "MISSING")
    for project, domain, key, value in db.execute("SELECT * FROM projection"):
        require(expected_rows.pop((project, domain, key), None) == sha(value), "EVIDENCE")
    require(not expected_rows, "EVIDENCE")
    return dict(tables=totals, projects=tips)


def _read(path):
    for suffix in ("-wal", "-journal", "-shm"):
        require(not os.path.lexists(str(path) + suffix), "PENDING")
    return sha(plain_read(path, 256 << 20))


def _observe(root, slot, ancestor=None):
    path = _db(root, slot)
    raw = _read(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        state = _status(db, slot)
        if ancestor:
            for project, old in ancestor["state"]["projects"].items():
                now = state["projects"].get(project)
                require(now and now["seq"] >= old["seq"] and now["epoch"] >= old["epoch"], "STALE")
                if old["seq"]:
                    receipt = db.execute("SELECT receipt FROM event WHERE project=? AND seq=?",
                                         (project, old["seq"])).fetchone()
                    require(receipt and sha(receipt[0]) == old["tip"], "STALE")
    require(_read(path) == raw, "STALE")
    return dict(raw=raw, state=state)


def _guard(authorize, query):
    proof = authorize(strict_loads(canonical(query)))
    require(type(proof) is dict and proof.keys() == {"query", "paused", "pending", "evidence"}
            and canonical(proof["query"]) == canonical(query) and proof["paused"] is True, "REVOKED")
    require(proof["pending"] == [], "PENDING")
    return validateRef(proof["evidence"], "Evidence")


def _convert(root, src, dest, snapshot, convert, check):
    require(callable(convert), "INCOMPATIBLE")
    path = _db(root, src)
    folder = root / dest["slot"]
    require(not os.path.lexists(folder), "CONFLICT")
    check()
    folder.mkdir()
    target = _db(root, dest)
    # 失败副本由原事务保留。重启核原号，绝不重发或覆盖同名槽。
    with target.open("xb"):
        pass
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(target)) as db:
            source.backup(db)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            check()
            with db:
                db.execute("BEGIN IMMEDIATE")
                convert(db)
    copy = _observe(root, dest)
    require(copy["state"] == snapshot["state"] and _observe(root, src) == snapshot, "STALE")
    check()
    require(_observe(root, dest) == copy, "STALE")
    return copy


def prepareUpgrade(root, *, operation, before, target, authorize, migrate):
    """核实当前代，高水位冻结后只在全新槽执行受审迁移。返回写前日志的候选部分。"""
    root = directory(root)
    before, target = _slot(before), _slot(target)
    require(before["artifact"] == selectedCore()["archive"] and before["dataVersion"] == 1, "SCOPE")
    require(before["slot"].casefold() != target["slot"].casefold()
            and before["artifact"] != target["artifact"], "CONFLICT")
    query = dict(action="PREPARE", root=str(root), operation=ident(operation), before=before, target=target)
    witness = _guard(authorize, query)

    def check():
        require(_guard(authorize, query) == witness and _pointer(root) == before, "STALE")

    check()
    original = _observe(root, before)
    migrated = _convert(root, before, target, original, migrate, check)
    return dict(operation=operation, root=str(root), before=before, target=target,
                original=original, migrated=migrated, preparation=witness)


def restoreCore(root, *, plan, expected, authorize, reverse=None, destination=None):
    """按控制器独立保存的预备摘要和实际指针裁决。返回值不自行交换指针。

    旧槽仍活动则无需动作。PREPARED 仅供安装方复核后交换。新写只允许全量逆迁移
    至第三槽。HELD 要求继续停派并保全两代，异常也不能解释成可回退。
    """
    root = directory(root)
    plan = strict_loads(canonical(plan))
    require(digest(plan) == expected and plan["root"] == str(root)
            and plan["before"]["artifact"] == selectedCore()["archive"], "STALE")
    before, target = _slot(plan["before"]), _slot(plan["target"])
    query = dict(action="RESTORE", root=str(root), operation=ident(plan["operation"]), plan=expected)
    if destination is not None:
        destination = _slot(destination)
        require(destination == dict(before, slot=destination["slot"]), "INCOMPATIBLE")
        query["destination"] = destination
    witness = _guard(authorize, query)
    actual = _pointer(root)

    def check():
        require(_guard(authorize, query) == witness and _pointer(root) == actual
                and _observe(root, before) == plan["original"], "STALE")

    check()
    if actual == before:
        return dict(result="UNCHANGED", slot=before)
    require(actual == target, "STALE")
    current = _observe(root, target, plan["migrated"])
    if current["raw"] == plan["migrated"]["raw"]:
        check()
        require(_observe(root, target) == plan["migrated"], "STALE")
        return dict(result="PREPARED", slot=before, data=plan["original"])
    # 无完整日志进展的不同字节不得解释为可逆的新业务。
    if reverse is None or destination is None or current["state"]["tables"]["event"] == (
            plan["migrated"]["state"]["tables"]["event"]):
        return dict(result="HELD", reason="FORWARD_RECOVERY")
    restored = _convert(root, target, destination, current, reverse, check)
    return dict(result="PREPARED", slot=destination, data=restored)
