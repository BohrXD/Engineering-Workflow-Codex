"""EW12/I09. Controller-only clarification, with no activation or grant path.

The caller supplies the existing I04 Journal. Its authorization callback must
also attest READ_INTENT and RECORD_INTENT for the actual parent, the current
complete draft (Journal facts.requirements), all referenced user originals,
their semantic binding, and the exact latest user event. History.resolve
returns authenticated, access-checked originals, never client fields. As in
I28, the host serializes revocation and changes under the same I03 epoch.
No text matcher can establish that an interpretation reflects human intent.

facts.requirements is an Evidence body {quote, engine, fields}. quote and
event.message name EW12.UserQuote originals with exact Unicode text. A field
names a zero-based, end-exclusive span, impact, alternatives and dependencies
(see intent_view). Only explicit unconditional prohibitions are RESTRICT.
An EW12.IntentDecision is either ANSWERS for current question refs or a
separate CONFIRM_RULES for the displayed digest. No defaults or permissions.
"""
import sqlite3

from bridge.config_history import resolveAsOf
from bridge.intent_view import checkExpiry, projectQuestions
from bridge.journal import readBasis, readJournal
from bridge.registry import makeRef, readRecord, record, validateRef
from core.decode import canonical, strict_loads
from core.settings import resolveSettings
from core.store import digest, ident, natural, require


_OPERATION = "clarify"
_ERRORS = (ValueError, KeyError, TypeError, OSError, sqlite3.Error)


def _copy(value):
    return strict_loads(canonical(value))


def _failed(error):
    reason = str(error)
    if reason in ("STALE", "CONFLICT"):
        result = reason
    elif reason in ("SCHEMA", "REVOKED", "SCOPE", "IDENTITY"):
        result = "DENY"
    else:
        result = "HOLD"
        if reason not in ("UNKNOWN", "CLOCK", "MISSING", "PENDING"):
            reason = "UNKNOWN"
    return dict(result=result, reason=reason, refs=[], held=["Intent"], next=["QUERY"])


def _reply(ref, view):
    pending = view["frontier"]["unresolved"]
    if view["configPending"] or pending:
        reason = "CONFIRM_PENDING" if pending == ["confirm"] else "CONFLICT_PENDING"
        return dict(result="HOLD", reason=reason, refs=[ref], held=view["held"], next=["CLARIFY"])
    return dict(result="OK", reason="CURRENT", refs=[ref], held=[], next=[])


def _material(tx, ref):
    body = tx.get("evidence", ["EW12", "I09", ref["key"]])
    require(body is not None and digest(body) == ref["digest"] and
            digest([ref["kind"], body]) == ref["key"], "STALE")
    return body


def _literals(anchor, ctx, layer, current):
    """Normalize each revision's literal declarations through I03, never its effective settings.

    Preserve whole literal groups. I28 has already resolved the complete set
    of layers and checked every upper link. Links are shown separately.
    """
    values = {key: v for key, v in layer["values"].items() if type(v) is not dict}
    if not values:
        return {}
    entries = []
    result = resolveSettings(anchor, [dict(layer, values=values)], scopes=ctx["scopes"],
                             grants=ctx["grants"], floor=ctx["floor"],
                             capture=lambda body, _: entries.extend(body["values"]["entries"]))
    require(result["result"] in ("OK", "HOLD"), result["reason"])
    require(all(canonical(e) in current for e in entries), "CONFLICT")
    return {e["key"]: e for e in entries}


def _candidates(tx, history, config, fields):
    """Carry both sides, applicability and original provenance, never install them."""
    require(type(fields) is list and all(type(f) is dict for f in fields), "SCHEMA")
    requested = {k for f in fields for k in f.get("settings", [])}
    if not requested:
        return []
    ctx = config["context"]
    anchor = readRecord(tx, ctx["root"], run=ctx["run"], kind="Root")["body"]["anchor"]
    current = {canonical(e) for e in config["candidates"]["values"]["entries"]}
    rows = []
    for ref in config["revisions"]:
        if any(excluded["ref"] == ref for excluded in config["excluded"]):
            continue
        views = []
        reply = resolveAsOf(tx, history=history, asOf=ref, capture=views.append)
        require(reply["result"] == "OK", reply["reason"])
        layer = views[0]["source"]["layer"]
        snapshot = views[0]["revision"]["body"]["snapshot"]
        keys = requested.intersection(layer["values"])
        if not keys:
            continue
        literals = _literals(anchor, ctx, layer, current)
        limits = {k: snapshot[k] for k in ("ownerScope", "scopeId", "from", "until", "endEvent")
                  if k in snapshot}
        for key in sorted(keys):
            raw = layer["values"][key]
            if type(raw) is dict:
                rows.append(dict(key=key, origin=layer["origin"], revision=ref, upper=raw, **limits))
            else:
                rows.append(dict(literals[key], revision=ref, **limits))
    return rows


class _Intent:
    def __init__(self, tx, journal, writing, expected, event=None):
        self.tx, self.journal, self.writing = tx, journal, writing
        self.history = journal.history
        self.ctx = _copy(self.history.current(tx))
        self.request = {}
        self.originals, self.materials = {}, {}
        self.eventRef = validateRef(event, "EW12.IntentDecision") if event is not None else None
        if self.eventRef:
            self.request["event"] = self.eventRef
        self.check()
        self.run = ident(self.ctx["run"])
        self.head = tx.get("control", ["EW12", tx.project, self.run, "Intent", _OPERATION])
        self.prior = {}
        if self.head:
            self.request["current"] = self.head
            self.check()
            env = readRecord(tx, self.head, run=self.run, kind="Intent")
            require(len(env["inputs"]) >= 4, "SCHEMA")
            detail = _material(tx, validateRef(env["inputs"][3], "EW12.IntentDetail"))
            receipt = tx.previous(self.head["key"], dict(before=detail.get("before"), after=self.head))
            self.prior = detail["view"]
            require(receipt and receipt["seq"] == env["expectedSeq"] + 1 <= tx.seq and
                    env["opId"] == _OPERATION and self.prior["frontier"] == env["body"]["frontier"],
                    "STALE")
            self.env = env
        if writing:
            self.cursor = validateRef(expected, "Journal")
        else:
            require(self.head is not None, "MISSING")
            require(validateRef(expected, "Intent") == self.head, "STALE")
            self.cursor = self.env["inputs"][1]
        self.request["journal"] = self.cursor
        pages = []
        self.check_journal(capture=pages.append)
        self.draftRef = validateRef(pages[0]["status"]["facts"]["requirements"], "Evidence")
        self.request["requirements"] = self.draftRef
        self.check()
        self.draft = self.source(self.draftRef, "Evidence")
        self.quote = self.message(self.draft["quote"])
        views = []
        result = resolveAsOf(tx, history=self.history, capture=views.append)
        require(result["result"] == "OK" or result["reason"] == "CONFLICT_PENDING", result["reason"])
        self.config = views[0]
        ctx = self.config["context"]
        require(ctx == dict(self.ctx, at=ctx["at"]), "STALE")
        self.ctx = ctx
        self.candidates = _candidates(tx, self.history, self.config, self.draft["fields"])

    def check_journal(self, *, capture=None):
        # Only cold reads take their cursor from the registered Intent.
        reader = readJournal if self.writing else readBasis
        reply = reader(self.tx, journal=self.journal, expected=self.cursor, capture=capture)
        require(reply["result"] == "OK", reply["reason"])

    def check(self):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == self.tx.epoch and
                ctx["root"] == self.tx.get("control", ["EW12", "root"]), "STALE")
        modes = ("READ_INTENT", "RECORD_INTENT") if self.writing else ("READ_INTENT",)
        for mode in modes:
            require(self.journal.authorize(self.tx, mode, _copy(ctx), _copy(self.request)) is True, "REVOKED")
        return ctx

    def source(self, ref, kind):
        ref = validateRef(ref, kind)
        raw = self.history.resolve(self.tx, ref.copy())
        require(raw is not None, "MISSING")
        require(type(raw) is dict and digest(raw) == ref["digest"], "STALE")
        self.originals[digest(ref)] = ref
        return _copy(raw)

    def message(self, ref):
        q = self.source(ref, "EW12.UserQuote")
        scope = {"root", "run", "accountScope", "epoch", "scopes", "action", "target"}
        require(q.keys() == scope | {"project", "eventId", "speaker", "text"}, "SCHEMA")
        ident(q["eventId"])
        require(q["speaker"] == "USER" and type(q["text"]) is str and q["text"].strip()
                and q["project"] == self.tx.project and natural(q["epoch"]) == self.tx.epoch
                and all(q[k] == self.ctx[k] for k in scope), "SCOPE")
        return q

    def decision(self, ref, *, new=False):
        raw = self.source(ref, "EW12.IntentDecision")
        require(raw["type"] in ("ANSWERS", "CONFIRM_RULES"), "SCOPE")
        field = "answers" if raw["type"] == "ANSWERS" else "rendering"
        require(raw.keys() == {"type", "before", "message", field}, "SCHEMA")
        if field == "answers":
            require(type(raw[field]) is list and raw[field], "SCHEMA")
        msg = self.message(raw["message"])
        require(msg["eventId"] != self.quote["eventId"], "SCOPE")
        key = ["EW12", "I09", "message", self.run, msg["eventId"]]
        if new:
            require(self.head and raw["before"] == self.head and self.env["inputs"][1] == self.cursor
                    and self.env["epoch"] == self.tx.epoch, "STALE")
            require(self.tx.get("evidence", key) is None, "CONFLICT")
            self.tx.once("evidence", key, ref)
        else:
            require(self.tx.get("evidence", key) == ref, "STALE")
        return raw

    def evidence(self, label, body):
        kind = "EW12." + label
        key = digest([kind, body])
        ref = dict(kind=kind, key=key, digest=digest(body), version="1.0.0")
        self.materials[key] = (ref, body)
        return ref

    def build(self):
        event = self.decision(self.eventRef, new=True) if self.eventRef else None
        view = projectQuestions(draft=self.draft, quote=self.quote, ctx=self.ctx, candidates=self.candidates,
                                prior=self.prior, event=event, eventRef=self.eventRef, evidence=self.evidence,
                                pendingSettings=(self.config["held"] or ["Config"])
                                if self.config["effective"] is None else [])
        for item in view["items"]:
            answer = item.get("answer", {})
            if "decision" in answer:
                source = self.decision(answer["decision"])
                require(source["type"] == "ANSWERS" and answer["message"] == source["message"] and
                        dict(question=item["questionRef"], value=answer["value"]) in source["answers"],
                        "STALE")
        if "confirmation" in view:
            source = self.decision(view["frontier"]["confirmed"])
            require(source == view["confirmation"] and source["type"] == "CONFIRM_RULES"
                    and source["rendering"] == view["frontier"]["rendering"], "STALE")
        self.request["sources"] = list(self.originals.values())
        self.request["frontier"] = view["frontier"]
        self.view = view

    def recheck(self):
        for ref in list(self.originals.values()):
            self.source(ref, ref["kind"])
        self.check_journal()
        ctx = self.check()
        # Absolute limits on authored questions are also end-exclusive.
        checkExpiry(self.draft["fields"], ctx["at"])
        return True

    def read(self):
        self.build()
        require(self.env["epoch"] == self.tx.epoch and self.view == self.prior and
                self.env["inputs"][:3] == [self.ctx["root"], self.cursor, self.draftRef], "STALE")
        for ref, body in self.materials.values():
            require(_material(self.tx, ref) == body, "STALE")
        self.recheck()
        return self.head, self.view

    def commit(self, expectedSeq, epoch):
        tx = self.tx
        require(natural(expectedSeq) == tx.seq and natural(epoch) == tx.epoch, "STALE")
        self.build()
        if self.prior == self.view and self.env["inputs"][1] == self.cursor:
            return self.read()
        detail = dict(view=self.view)
        if self.head:
            detail["before"] = self.head
        detailRef = self.evidence("IntentDetail", detail)
        inputs = [self.ctx["root"], self.cursor, self.draftRef, detailRef,
                  *self.config["revisions"], *self.originals.values()]
        env = dict(schema="EW12/1", kind="Intent", project=tx.project, run=self.run, opId=_OPERATION,
                   actor=self.ctx["actor"], revision=self.env["revision"] + 1 if self.head else 1,
                   epoch=epoch, expectedSeq=expectedSeq, at=self.ctx["at"],
                   body=dict(frontier=self.view["frontier"]),
                   inputs=list({digest(ref): ref for ref in inputs}.values()))
        makeRef(env)
        for key, (ref, body) in self.materials.items():
            address = ["EW12", "I09", key]
            if tx.get("evidence", address) is None:
                tx.once("evidence", address, body)
            else:
                require(_material(tx, ref) == body, "STALE")

        def resolve(tx, ref):
            if ref["key"] in self.materials and self.materials[ref["key"]][0] == ref:
                return _material(tx, ref)
            return self.source(ref, ref["kind"])

        accepted = record(tx, env, before=self.head, authorize=lambda *_: self.recheck(), resolve=resolve)
        return accepted, self.view


def projectIntent(store, *, journal, expectedJournal, expectedSeq, epoch, event=None, capture=None):
    """Register a draft or one original event against its displayed predecessor.

    A successful projection returns refs[0] even on HOLD. The private capture
    includes immediate restrictions and the local held set, not an approval.
    After changes first refresh the draft without passing an event.
    """
    try:
        with store._tx() as tx:
            ref, view = _Intent(tx, journal, True, expectedJournal, event).commit(expectedSeq, epoch)
    except _ERRORS as exc:
        return _failed(exc)
    if capture is not None:
        capture(_copy(view))
    return _reply(ref, view)


def readIntent(tx, *, journal, expected, capture=None):
    """Compare refs[0] and recompute on current sources in the consuming I03 transaction.

    HOLD with a view permits clarification and enforcing explicit constraints
    only. A stale input or missing right never returns a view. Only frontier.confirmed indicates
    a rule confirmation. No result here is a permit.
    """
    try:
        ref, view = _Intent(tx, journal, False, expected).read()
    except _ERRORS as exc:
        return _failed(exc)
    if capture is not None:
        capture(_copy(view))
    return _reply(ref, view)
