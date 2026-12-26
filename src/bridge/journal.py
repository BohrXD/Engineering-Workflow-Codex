"""EW12/I04. A private projection of committed facts, never a work permit.

The trusted controller owns Journal, the dedicated directory, and its single
writer. History.current and resolve use the live I28 bindings and authorized
originals. authorize(tx, mode, context, request) checks the exact document
root, read scope, event source, controller and current ownership for READ_VIEW,
RECORD_VIEW and WRITE_VIEW, and attests REPORT as defined by I31. These
callbacks are read-only, serialized under I03, and must not reopen the store.

A source is an authenticated EW12.JournalEvent reference, not client text.
Each run uses a separately provisioned, authorized empty directory.
HANDOFF_VIEW attests read access to the prior run, release and absence of
unresolved effects. Only events with rollFrom naming their exact predecessor
may continue its business basis. ROLL_VIEW must independently authenticate
event and previous as a pure progress or accounting transition, also on
historical recheck. A marker from a client cannot establish that fact.
One ordered stream per run uses seq starting at 1, unique eventId, original
operation, step, affected IDs, scoped Evidence links by topic, and separate
EW12.Delivery and EW12.Design originals (including explicit EMPTY states).
Use forecast when an I31 round ledger exists. Document readers see references
and summaries only. CURRENT means the projection is fresh, even if its facts
say a decision is pending, a work item paused or an amount unknown.
"""
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Callable

from adapters.documents import (_generation, directoryId, documentEntry, filesDigest, inspectDocuments,
                                inspectInterrupted, publishDocuments)
from bridge.config_history import History, resolveAsOf
from bridge.registry import KINDS, makeRef, readRecord, record, validatePayload, validateRef
from bridge.round_cost import reportCost
from core.decode import canonical, strict_loads
from core.store import digest, ident, natural, require


@dataclass(frozen=True)
class Journal:
    directory: Path
    history: History
    authorize: Callable


_NS = ["EW12", "I04"]
_HEAD = [*_NS, "head"]  # Unpartitioned 1.2 records are read-only.
_OWNER = [*_NS, "owner"]
_EVENT = "EW12.JournalEvent"
_FIELDS = {"project", "root", "run", "round", "source", "seq", "eventId", "operation", "step",
           "delivered", "design", "paused", "facts", "affected"}
_TOPICS = {"requirements", "decisions", "architecture", "interfaces", "plan", "cards", "approvals",
           "changes", "dispatch", "firstError", "acceptance", "evidence", "unverified", "forbidden",
           "recovery", "rules", "commit"}
_ERRORS = (ValueError, TypeError, KeyError, IndexError, OSError, sqlite3.Error)


class _Changed(ValueError):
    """Only a positively observed change of applicable inputs can retire an intent."""

    def __init__(self):
        super().__init__("STALE")


def _copy(value):
    return strict_loads(canonical(value))


def _failure(exc):
    code = str(exc)
    if code in ("STALE", "CONFLICT"):
        result = code
    elif code in ("REVOKED", "SCOPE", "IDENTITY", "SCHEMA"):
        result = "DENY"
    else:
        result = "HOLD"
        if code not in ("PENDING", "MISSING", "CLOCK", "UNKNOWN"):
            code = "UNKNOWN"
    return dict(result=result, reason=code, refs=[], held=["Journal"], next=["QUERY"])


def _original(tx, journal, ref, kind):
    ref = validateRef(ref, kind)
    value = journal.history.resolve(tx, ref.copy())
    require(value is not None, "MISSING")
    value = _copy(value)
    require(digest(value) == ref["digest"], "STALE")
    return value


def _version(tx, journal, ref, kind, states):
    value = _original(tx, journal, ref, kind)
    require(type(value) is dict and value.get("state") in states, "SCHEMA")
    keys = {"project", "state"}
    if value["state"] != "EMPTY":
        ident(value["version"])
        keys.add("version")
    require(value.keys() == keys and value["project"] == tx.project, "SCOPE")
    return dict(value, ref=ref)


def _source(tx, journal, ctx, ref):
    event = _original(tx, journal, ref, _EVENT)
    require(type(event) is dict and _FIELDS <= event.keys() <= _FIELDS | {"forecast", "rollFrom"}, "SCHEMA")
    if "rollFrom" in event:
        validateRef(event["rollFrom"], "Journal")
    require(event["project"] == tx.project and event["root"] == ctx["root"] and
            event["run"] == ctx["run"], "STALE")
    if ident(event["round"]) != ident(ctx["scopes"]["ROUND"]):
        raise _Changed()
    for key in ("source", "eventId", "operation", "step"):
        ident(event[key])
    require(natural(event["seq"]) > 0 and type(event["facts"]) is dict and
            event["facts"].keys() <= _TOPICS, "SCHEMA")
    for item in event["facts"].values():
        _original(tx, journal, item, "Evidence")
    for name in ("paused", "affected"):
        items = event[name]
        require(type(items) is list and len(items) == len({digest(i) for i in items}), "SCHEMA")
    for item in event["affected"]:
        ident(item)
    return event


class _ReportReader:
    """Lend I31 the existing transaction for reportCost without checkpointing."""

    def __init__(self, tx):
        self.tx = tx

    def _tx(self):
        return nullcontext(self.tx)


def _verify_sources(tx, journal, ctx, refs):
    for proof in {digest(r): r for r in refs}.values():
        if proof["kind"] in KINDS:
            readRecord(tx, proof, run=ctx["run"])
        else:
            _original(tx, journal, proof, proof["kind"])


def _cost_terms(tx, journal, ctx, report, forecast):
    """Freeze the planning forecast and settlement boundaries, never the balance."""
    limits, selected, seen = {}, None, set()
    for section in report["segments"]:
        current = section["limits"]
        limits[digest(current)] = section["balance"]["limits"]
        for target in section["forecasts"]:
            if target["forecast"] == forecast:
                selected = target["frozen"]
    require(selected is not None, "STALE")
    # Every event is from I31's read-verified provenance chain. Check the I03
    # receipt too, including intervening forecasts not shown as the latest.
    sources = []
    for ref in report["events"]:
        env = readRecord(tx, ref, run=ctx["run"], kind="RoundCost")
        row = env["body"]["ledger"]
        receipt = tx.previous(ref["key"], dict(before=row.get("previous"), after=ref))
        require(receipt and receipt["seq"] == env["expectedSeq"] + 1, "STALE")
        # I06 forbids treating historical quota samples as live. I31 verifies
        # the committed observation in its immutable provenance at each cut.
        sources.extend(r for r in env["inputs"][1:] if r["kind"] != "EW12.QuotaObservation")
        if row["state"] == "ESTIMATED":
            seen.add(digest(row["limits"]))
    _verify_sources(tx, journal, ctx, sources)
    # A refreeze can legitimately retain settled history under older limits.
    # No further boundary may appear, even transiently, across a roll.
    return dict(frozen=selected, limits=limits, history=seen)


def _cost(tx, journal, ctx, event, cutoff=None, terms=None):
    head = tx.get("control", ["EW12", "I31", "round", ctx["run"], event["round"], ctx["accountScope"]])
    if "forecast" not in event:
        if head is not None:
            raise _Changed()
        return dict(state="UNOBSERVED"), []
    forecast = validateRef(event["forecast"], "RoundCost")
    reports = []
    result = reportCost(_ReportReader(tx), forecast=forecast, history=journal.history,
                        authorize=journal.authorize, capture=reports.append, cutoff=cutoff)
    require(result["result"] == "OK" or result["reason"] == "RECONCILING", result["reason"])
    require(len(reports) == 1, "STALE")
    report = reports[0]
    if cutoff is not None:
        head = report["events"][-1]
    require(result["refs"] == [head], "STALE")
    if not any(row["forecast"] == forecast for section in report["segments"]
               for row in section["forecasts"]):
        raise _Changed()
    if terms is not None:
        terms.append(_cost_terms(tx, journal, ctx, report, forecast))
    segments = []
    for section in report["segments"]:
        limits = section["limits"]
        item = {k: limits[k] for k in ("segment", "unit", "window", "currency") if k in limits}
        item.update({k: section[k] for k in ("actual", "reserved", "available") if k in section})
        segments.append(item)
    return dict(state=result["reason"], forecast=forecast, latest=head, segments=segments,
                unknown=report["unknown"], settled=report["settled"]), [forecast, head]


def _configuration(tx, journal, ctx):
    views = []
    result = resolveAsOf(tx, history=journal.history, capture=views.append)
    require(result["result"] == "OK" or result["reason"] == "CONFLICT_PENDING", result["reason"])
    view, = views
    require(view["context"] == dict(ctx, at=view["context"]["at"]), "STALE")
    summary = {k: view[k] for k in ("active", "pending", "held", "revisions", "excluded", "nextChange")
               if k in view}
    summary["state"] = result["reason"]
    if result["result"] == "OK":
        summary.update(token=result["refs"][0], effective=digest(validatePayload("Config", view["effective"])))
    return summary


def _exclusions(tx, journal, ctx, config, cutoff):
    """Replay the exact side revisions at cutoff, retaining all applicable inputs."""
    require(config["state"] == "CURRENT", "STALE")
    excluded = []
    for item in config["excluded"]:
        ref = item["ref"]
        if item["reason"] != "OUT_OF_SCOPE":
            env = readRecord(tx, ref, run=ctx["run"], kind="Lifecycle")
            excluded.append((env["expectedSeq"], item))
            continue
        end = tx.seq
        while ref:
            views = []
            reply = resolveAsOf(tx, history=journal.history, asOf=ref, capture=views.append)
            require(reply["result"] == "OK", reply["reason"])
            view, = views
            env, source = view["revision"], view["source"]
            bound = source["binding"]
            row = env["body"]["snapshot"]
            receipt = tx.previous(ref["key"], dict(before=row.get("parent"), after=ref))
            require(receipt and receipt["seq"] == env["expectedSeq"] + 1 and
                    env["expectedSeq"] < end and env["epoch"] == tx.epoch and
                    bound["root"] == ctx["root"] and
                    bound["scopes"][row["ownerScope"]] == row["scopeId"] and
                    (bound["action"] != ctx["action"] or bound["target"] != ctx["target"] or
                     any(ctx["scopes"].get(k) != v for k, v in bound["scopes"].items())), "STALE")
            proofs = [*env["inputs"][1:], source["layer"]["origin"], *source["layer"].get("grants", [])]
            if "endEvent" in row:
                proofs.append(row["endEvent"])
            _verify_sources(tx, journal, ctx, proofs)
            end = env["expectedSeq"]
            if end < cutoff:
                excluded.append((end, dict(ref=ref, reason="OUT_OF_SCOPE")))
                break
            ref = row.get("parent")
    return dict(config, excluded=[item for _, item in sorted(excluded)])


def _pages(tx, journal, ctx, source, generation, seq, *, cutoff=None, terms=None):
    event = _source(tx, journal, ctx, source)
    root = readRecord(tx, ctx["root"], run=ctx["run"], kind="Root")["body"]["anchor"]
    delivered = _version(tx, journal, event["delivered"], "EW12.Delivery", {"EMPTY", "DELIVERED"})
    design = _version(tx, journal, event["design"], "EW12.Design", {"EMPTY", "PROPOSED", "IN_REVIEW"})
    paused = [_version(tx, journal, item, "EW12.Design", {"PAUSED"}) for item in event["paused"]]
    cost, cost_refs = _cost(tx, journal, ctx, event, cutoff, terms)
    config = _configuration(tx, journal, ctx)
    if cutoff is not None:
        config = _exclusions(tx, journal, ctx, config, cutoff)
    current = dict(schema="EW12/1", project=tx.project, root=ctx["root"], baseline=root["baseline"],
                   run=ctx["run"], round=event["round"], generation=generation, sourceSeq=seq,
                   delivered=delivered, design=design)
    status = dict(source=event["source"], seq=event["seq"], epoch=ctx["epoch"], eventId=event["eventId"],
                  event=source, affected=event["affected"], facts=event["facts"], paused=paused,
                  config=config, cost=cost)
    recovery = "QUERY"
    if config["state"] == "CONFLICT_PENDING":
        recovery = "CLARIFY"
    elif cost.get("settled") is False:
        recovery = "RECONCILE"
    handoff = dict(step=event["step"], operation=event["operation"], recovery=recovery,
                   delivered=delivered, design=design)
    inputs = [ctx["root"], source, *config["revisions"], *cost_refs, event["delivered"],
              event["design"], *event["paused"], *event["facts"].values()]
    pages = dict(current=current, status=status, handoff=handoff)
    return pages, list({digest(item): item for item in inputs}.values())


class _Session:
    def __init__(self, tx, journal, requested=None):
        self.tx, self.journal = tx, journal
        self.ctx = _copy(journal.history.current(tx))
        self.request = dict(directory=str(journal.directory))
        if requested is not None:
            self.request["event"] = validateRef(requested, _EVENT)
        self.check("READ_VIEW")
        ctx = self.ctx
        env = readRecord(tx, ctx["root"], run=ctx["run"], kind="Root")
        root = env["body"]["anchor"]
        require(root["state"] == "ACTIVE" and env["expectedSeq"] < tx.seq, "STALE")
        require(ctx["scopes"]["PROJECT"] == tx.project and
                ctx["accountScope"] == root["accountScope"] == ctx["scopes"]["USER"], "IDENTITY")
        self.rootId = directoryId(journal.directory)
        run = ctx["run"]
        self.key = [*_HEAD, run]
        owner = tx.get("control", _OWNER)
        self.legacy = owner is None
        if self.legacy:
            head = tx.get("control", _HEAD)
            if head is not None:
                # The unpartitioned pointer has no run label. Use its immutable
                # envelope only to locate the owner, then verify in that scope.
                raw = tx.get("evidence", ["EW12", head["ref"]["key"]])
                require(raw is not None, "MISSING")
                owner = ident(raw["run"])
        else:
            head = tx.get("control", [*_HEAD, ident(owner)])
            require(head is not None, "MISSING")
        if self.legacy or owner != run:
            # A missing or rolled-back routing projection cannot prove there
            # is no in-flight writer. Consult only this project's latest I03
            # Journal registration, including intents awaiting publication.
            latest = tx._db.execute(
                "SELECT op FROM event WHERE project=? AND "
                "json_extract(CAST(payload AS TEXT), '$.request.after.kind')='Journal' "
                "ORDER BY seq DESC LIMIT 1", (tx.project,)).fetchone()
            require(latest == ((head["ref"]["key"],) if head is not None else None), "PENDING")
        if owner is not None and owner != run:
            self.handoff(owner, head, env)
            head = None
        self.head = head
        if head is not None:
            require(head["rootId"] == self.rootId, "IDENTITY")
            self.request["current"] = head["ref"]
        else:
            require(tx.get("control", self.key) is None and
                    tx.get("control", ["EW12", tx.project, run, "Journal", "documents"]) is None, "PENDING")
        self.check("READ_VIEW")

    def handoff(self, owner, head, active):
        tx, ctx = self.tx, self.ctx
        self.request["archive"] = dict(run=owner, journal=head["ref"])
        self.check("HANDOFF_VIEW")
        old, entry = self.registered(head["ref"], head["prior"], owner)
        receipt, done = self.completion(head["ref"])
        require(head["rootId"] != self.rootId and receipt["published"] and receipt["entry"] == entry and
                head["ref"] == tx.get("control", ["EW12", tx.project, owner, "Journal", "documents"]),
                "PENDING")
        pages = tx.get("evidence", [*_NS, "intent", head["ref"]["key"]])
        cost = pages["status"]["cost"]
        index = ["EW12", "I31", "round", owner, pages["current"]["round"], ctx["accountScope"]]
        require(cost.get("latest") == tx.get("control", index) and
                (cost == {"state": "UNOBSERVED"} or cost["settled"] is True), "PENDING")
        prior = old["inputs"][0]
        root = readRecord(tx, prior, run=owner, kind="Root")
        released = tx.get("control", ["EW12", tx.project, owner, "Root", root["opId"]])
        release = readRecord(tx, released, run=owner, kind="Root")
        anchor = root["body"]["anchor"]
        new = active["body"]["anchor"]
        require(anchor["state"] == "ACTIVE" and release["body"]["anchor"] == dict(anchor, state="RELEASED")
                and done <= release["expectedSeq"] < active["expectedSeq"] and
                new["registryGen"] > anchor["registryGen"] and
                all(new[k] == anchor[k] for k in ("volume", "dirId", "accountScope")), "PENDING")
        pins = []
        for ref, env, before, action in ((released, release, prior, "RELEASE"),
                                         (ctx["root"], active, None, "BIND")):
            rec = tx.previous(ref["key"], dict(before=before, after=ref))
            require(rec and rec["seq"] == env["expectedSeq"] + 1, "STALE")
            proof = _original(tx, self.journal, env["inputs"][0], "EW11.Input")
            require(proof["authorized"] is True and proof["clear"] is True and proof["action"] == action and
                    all(proof[k] == env[k] for k in ("project", "run", "opId", "actor", "epoch", "expectedSeq"))
                    and proof["baseline"] == env["body"]["anchor"]["baseline"] and
                    proof["accountScope"] == ctx["accountScope"], "PENDING")
            pins.append([proof[k] for k in ("control", "controlId", "registryId")])
        require(pins[0] == pins[1], "IDENTITY")
        self.check("HANDOFF_VIEW")

    def check(self, mode, **extra):
        tx = self.tx
        ctx = _copy(self.journal.history.current(tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == tx.epoch and
                ctx["root"] == tx.get("control", ["EW12", "root"]), "STALE")
        require(self.journal.authorize(tx, mode, ctx, _copy(dict(self.request, **extra))) is True, "REVOKED")

    def registered(self, ref, prior, run):
        tx = self.tx
        env = readRecord(tx, ref, run=run, kind="Journal")
        cursor = env["body"]["cursor"]
        receipt = tx.previous(ref["key"], dict(before=prior, after=ref))
        require(len(env["inputs"]) >= 2 and receipt and
                receipt["seq"] == cursor["sourceSeq"] == env["expectedSeq"] + 1 <= tx.seq and
                env["opId"] == "documents" and cursor["generation"] == env["revision"] and
                cursor.get("previous") == (prior["digest"] if prior else None), "STALE")
        pages = tx.get("evidence", [*_NS, "intent", ref["key"]])
        require(pages is not None and filesDigest(pages) == cursor["files"], "MISSING")
        status = pages["status"]
        prefix = [*_NS, "event"] if self.legacy else [*_NS, "event", run]
        require(tx.get("evidence", [*prefix, status["source"], status["eventId"]]) ==
                status["event"] == env["inputs"][1], "STALE")
        return env, documentEntry(cursor, ref)

    def load(self):
        tx, head = self.tx, self.head
        require(head is not None, "MISSING")
        run = self.ctx["run"]
        require(head["ref"] == tx.get("control", ["EW12", tx.project, run, "Journal", "documents"]),
                "STALE")
        if not self.legacy:
            link = tx.get("evidence", [*_NS, "link", head["ref"]["key"]])
            require(link == dict(rootId=self.rootId, prior=head["prior"]), "STALE")
        return self.registered(head["ref"], head["prior"], run)

    def completion(self, ref):
        key = [*_NS, "completed", ref["key"]]
        receipt = self.tx.get("evidence", key)
        require(receipt is not None, "PENDING")
        done = self.tx.previous(digest(key), dict(journal=ref, receipt=receipt))
        require(done and done["seq"] <= self.tx.seq, "STALE")
        return receipt, done["seq"]

    def revalidate(self, env, *, historical=False, terms=None):
        cursor = env["body"]["cursor"]
        require(env["epoch"] == self.tx.epoch and env["inputs"][0] == self.ctx["root"] and
                (not historical or env["actor"] == self.ctx["actor"]), "STALE")
        self.check("READ_VIEW")
        pages, inputs = _pages(self.tx, self.journal, self.ctx, env["inputs"][1],
                               cursor["generation"], cursor["sourceSeq"],
                               cutoff=env["expectedSeq"] if historical else None, terms=terms)
        require(cursor["step"] == pages["handoff"]["step"] and
                all(cursor[k] == pages["current"][k]["ref"] for k in ("delivered", "design")), "STALE")
        if inputs != env["inputs"] or cursor["files"] != filesDigest(pages):
            raise _Changed()
        return pages

    def completed(self):
        return self.tx.get("evidence", [*_NS, "completed", self.head["ref"]["key"]])

    def predecessor(self, event, source, generation, cutoff, terms):
        """Prove one exact transition. No ordinary generation is traversable."""
        tx, ctx = self.tx, self.ctx
        require("rollFrom" in event, "STALE")
        ref = event["rollFrom"]
        self.check("ROLL_VIEW", event=source, previous=ref)
        link = tx.get("evidence", [*_NS, "link", ref["key"]])
        require(link is not None and link["rootId"] == self.rootId, "MISSING")
        old, entry = self.registered(ref, link["prior"], ctx["run"])
        receipt, done = self.completion(ref)
        require(old["revision"] + 1 == generation and old["expectedSeq"] + 1 < done <= cutoff and
                receipt["published"] is True and receipt["entry"] == entry, "STALE")
        require(directoryId(self.journal.directory) == self.rootId, "IDENTITY")
        pages, ids = _generation(Path(self.journal.directory) / entry["directory"], entry)
        require(digest(ids) == receipt["archive"], "IDENTITY")
        earlier = _source(tx, self.journal, ctx, old["inputs"][1])
        require(event["seq"] == earlier["seq"] + 1 and
                all(earlier[k] == event[k] for k in _FIELDS - {"seq", "eventId"}), "STALE")
        old_terms = []
        exact = self.revalidate(old, historical=True, terms=old_terms)
        require(terms == old_terms and pages == exact, "STALE")
        return old, earlier, dict(cursor=old["body"]["cursor"], **exact)

    def basis(self, expected):
        expected = validateRef(expected, "Journal")
        if self.head is None or expected == self.head["ref"]:
            return self.read(expected)
        env, _ = self.load()
        require(self.completed() is not None, "PENDING")
        steps = []
        terms = []
        self.revalidate(env, historical=True, terms=terms)
        source = env["inputs"][1]
        event = _source(self.tx, self.journal, self.ctx, source)
        ref = self.head["ref"]
        while ref != expected:
            require(event.get("rollFrom") and env["body"]["cursor"].get("previous") ==
                    event["rollFrom"]["digest"], "STALE")
            ref = event["rollFrom"]
            steps.append((source, ref))
            env, event, original = self.predecessor(event, source, env["revision"], env["expectedSeq"], terms)
            source = env["inputs"][1]
        self.read(self.head["ref"])
        for source, ref in steps:
            self.check("ROLL_VIEW", event=source, previous=ref)
        return expected, original

    def commit(self, expected, epoch):
        tx, ctx, head = self.tx, self.ctx, self.head
        require(natural(epoch) == tx.epoch, "STALE")
        self.check("RECORD_VIEW")
        source = self.request["event"]
        event = _source(tx, self.journal, ctx, source)
        previous, before = None, None
        generation = 1
        if head:
            require(not self.legacy, "STALE")
            old, _ = self.load()
            prior = old["inputs"][1]
            if prior == source:
                require(self.completed() is not None, "PENDING")
                return head["ref"]
            require(head["source"] == event["source"] and head["seq"] + 1 == event["seq"], "CONFLICT")
            receipt = self.completed()
            require(receipt is not None, "PENDING")
            previous = receipt["entry"]
            before = inspectDocuments(self.journal.directory, self.rootId, previous)[2]
            require(receipt["image"] == before, "CONFLICT")
            generation = old["revision"] + 1
        else:
            require(event["seq"] == 1, "CONFLICT")
            require(not any(Path(self.journal.directory).iterdir()), "CONFLICT")
        require(natural(expected) == tx.seq, "STALE")
        event_key = [*_NS, "event", ctx["run"], event["source"], event["eventId"]]
        require(tx.get("evidence", event_key) is None, "CONFLICT")
        terms = [] if "rollFrom" in event else None
        pages, inputs = _pages(tx, self.journal, ctx, source, generation, tx.seq + 1, terms=terms)
        if terms is not None:
            require(head is not None and event["rollFrom"] == head["ref"], "STALE")
            self.predecessor(event, source, generation, tx.seq, terms)
        cursor = dict(project=tx.project, generation=generation, sourceSeq=tx.seq + 1,
                      files=filesDigest(pages), step=event["step"],
                      delivered=event["delivered"], design=event["design"])
        if head:
            cursor["previous"] = head["ref"]["digest"]
        env = dict(schema="EW12/1", kind="Journal", project=tx.project, run=ctx["run"], opId="documents",
                   actor=ctx["actor"], revision=generation, epoch=tx.epoch, expectedSeq=tx.seq,
                   inputs=inputs, at=ctx["at"], body=dict(cursor=cursor))
        ref = makeRef(env)
        tx.once("evidence", event_key, source)
        # The logical predecessor and the on-disk preimage diverge when an
        # interrupted intent expires before its atomic pointer switch.
        tx.once("evidence", [*_NS, "intent", ref["key"]], pages)
        link = dict(rootId=self.rootId, prior=head["ref"] if head else None)
        tx.once("evidence", [*_NS, "link", ref["key"]], link)
        tx.put("control", self.key, dict(link, ref=ref, previous=previous, before=before,
                                         source=event["source"], seq=event["seq"]))
        if not head:
            tx.put("control", _OWNER, ctx["run"])

        def confirm(tx, candidate):
            self.check("RECORD_VIEW")
            if "rollFrom" in event:
                self.check("ROLL_VIEW", previous=event["rollFrom"])
            if "archive" in self.request:
                self.check("HANDOFF_VIEW")
            return True

        return record(tx, env, before=head["ref"] if head else None,
                      authorize=confirm, resolve=self.journal.history.resolve)

    def publish(self, expected, *, recover):
        env, entry = self.load()
        head = self.head
        require(expected is None or head["ref"] == expected, "STALE")
        if self.completed() is not None:
            return head["ref"]
        require(not self.legacy, "PENDING")
        self.check("WRITE_VIEW")
        pages = self.tx.get("evidence", [*_NS, "intent", head["ref"]["key"]])
        require(pages is not None and filesDigest(pages) == entry["files"], "STALE")

        def check():
            self.check("WRITE_VIEW")
            self.revalidate(env)
            source = env["inputs"][1]
            event = _source(self.tx, self.journal, self.ctx, source)
            if "rollFrom" in event:
                self.check("ROLL_VIEW", event=source, previous=event["rollFrom"])

        try:
            check()
        except _Changed:
            if not recover:
                raise
            # Positive change, never an authorization, clock or evidence failure.
            # Preserve history and the actual pointer without publishing old data.
            pointer, image = inspectInterrupted(self.journal.directory, self.rootId, head["previous"],
                                                head["before"], entry)
            self.check("READ_VIEW")
            self.check("WRITE_VIEW")
            receipt = dict(published=False, entry=pointer, image=image)
        else:
            image = publishDocuments(self.journal.directory, self.rootId, head["previous"], head["before"],
                                     entry, pages, check=check)
            _, ids = _generation(Path(self.journal.directory) / entry["directory"], entry)
            check()
            receipt = dict(published=True, entry=entry, image=image, archive=digest(ids))
        key = [*_NS, "completed", head["ref"]["key"]]
        self.tx.once("evidence", key, receipt)
        self.tx.record(digest(key), dict(journal=head["ref"], receipt=receipt), self.tx.seq)
        return head["ref"]

    def read(self, expected):
        env, entry = self.load()
        receipt, done = self.completion(self.head["ref"])
        require(receipt["published"] is True and receipt["entry"] == entry and
                done > env["expectedSeq"] + 1, "STALE")
        ref = self.head["ref"]
        require(expected is None or validateRef(expected, "Journal") == ref, "STALE")
        self.revalidate(env)
        _, pages, image = inspectDocuments(self.journal.directory, self.rootId, entry)
        require(image == receipt["image"], "CONFLICT")
        # Time and end predicates can change during the final page read.
        self.revalidate(env)
        return ref, dict(cursor=env["body"]["cursor"], **pages)


def readJournal(tx, *, journal, expected=None, capture=None):
    """Cold read or recheck refs[0] inside the consumer's authorized I03 transaction."""
    try:
        ref, view = _Session(tx, journal).read(expected)
    except _ERRORS as exc:
        return _failure(exc)
    if capture is not None:
        capture(_copy(view))
    return dict(result="OK", reason="CURRENT", refs=[ref], held=[], next=[])


def readBasis(tx, *, journal, expected, capture=None):
    """Recheck a registered I05/I09 input, returning only its original view.

    Never use this view for budget, action or progress. Query readJournal and
    I31/I06 for live observations. New business writes require readJournal.
    """
    try:
        ref, view = _Session(tx, journal).basis(expected)
    except _ERRORS as exc:
        return _failure(exc)
    if capture is not None:
        capture(_copy(view))
    return dict(result="OK", reason="BASIS", refs=[ref], held=[], next=[])


def projectView(store, *, journal, event=None, expectedSeq=None, epoch=None, recover=False,
                expected=None, capture=None):
    """No event means read only. recover=True reconciles the original intent only.

    With an authorized event reference, expectedSeq and epoch, first commit
    that event and the projection intent together. Another I03 transaction
    serializes the file switch and records completion. A crash between those
    commits leaves every ordinary reader on HOLD, regardless of the pointer.
    On an observed change a verified recovery preserves the historical intent,
    returns STALE and admits the next ordered event against the real preimage.
    """
    try:
        require(type(recover) is bool, "SCHEMA")
        if event is not None:
            require(not recover and expected is None, "SCHEMA")
            with store._tx() as tx:
                expected = _Session(tx, journal, event).commit(expectedSeq, epoch)
        else:
            require(expectedSeq is None and epoch is None, "SCHEMA")
        if event is not None or recover:
            with store._tx() as tx:
                expected = _Session(tx, journal).publish(expected, recover=recover)
        with store._tx() as tx:
            return readJournal(tx, journal=journal, expected=expected, capture=capture)
    except _ERRORS as exc:
        return _failure(exc)
