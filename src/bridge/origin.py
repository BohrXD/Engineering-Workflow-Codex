"""EW12/I29. Controller-only, atomic classification of the whole I09 frontier.

Reuse Assets.journal and its History. READ_ORIGIN and RECORD_ORIGIN must
check scope and the complete current set of decisions. VERIFY_PRODUCT must
independently attest the exact user event, its product-specific meaning,
version, requirement, applicability and absence of supersession. The reader
must resolve only authenticated originals. These are the same read-only,
serialized host boundaries as I09/I10. Text matching never grants authority.

The only source of fragments, spans and selected scopes is readIntent.
A promotion ADDS a product obligation pointing back to an existing PROCESS
record. No permission or temporary setting is projected into a requirement.
Neither confirmation nor classification authorizes an action or a build.
"""
from pathlib import Path
import sqlite3

from bridge.assets import readAsset
from bridge.intent import readIntent
from bridge.registry import readRecord, record, validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.rules import readRules
from core.store import digest, ident, natural, require


_DEFS = strict_loads((Path(__file__).resolve().parents[1] / "contracts/origin.schema.json").read_bytes())["$defs"]
_ERRORS = (ValueError, KeyError, TypeError, OSError, sqlite3.Error)


def _copy(obj):
    return strict_loads(canonical(obj))


def _failure(exc):
    code = str(exc)
    if code in ("STALE", "CONFLICT"):
        result = code
    elif code in ("SCOPE", "SCHEMA", "REVOKED", "IDENTITY"):
        result = "DENY"
    else:
        result = "HOLD"
        if code not in ("MISSING", "UNKNOWN", "CLOCK"):
            code = "UNKNOWN"
    return dict(result=result, reason=code, refs=[], held=["IntentScope"], next=["QUERY"])


def _reply(view, capture):
    if capture is not None:
        capture(_copy(view))
    held = view["held"]
    return dict(result="HOLD" if held else "OK", reason="CONFLICT_PENDING" if held else "CURRENT",
                refs=[link["ref"] for link in view["links"]], held=held, next=["CLARIFY"] if held else [])


def _closed(value, kind):
    schema = _DEFS[kind]
    require(set(schema["required"]) <= value.keys() <= schema["properties"].keys(), "SCHEMA")


def _unique(items):
    require(type(items) is list and len({digest(i) for i in items}) == len(items), "SCHEMA")
    return items


class _Origin:
    def __init__(self, tx, assets, request=None):
        self.tx, self.assets = tx, assets
        self.journal = assets.journal
        self.history = self.journal.history
        self.ctx = _copy(self.history.current(tx))
        self.run = ident(self.ctx["run"])
        self.writing = request is not None
        self.index = ["EW12", "I29", self.run]
        self.current = tx.get("control", self.index)
        require(self.writing or self.current, "MISSING")
        self.request = _copy(request if self.writing else self.current)
        self.check()
        self.base = {k: validateRef(self.request[k], k.title()) for k in ("asset", "intent", "rules")}
        self.sources = {}
        self.messages = {}
        self.confirmations = []

    def check(self, *_):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == self.tx.epoch
                and ctx["root"] == self.tx.get("control", ["EW12", "root"]), "STALE")
        for mode in (("READ_ORIGIN", "RECORD_ORIGIN") if self.writing else ("READ_ORIGIN",)):
            require(self.journal.authorize(self.tx, mode, _copy(ctx), _copy(self.request)) is True, "REVOKED")
        return True

    def verifyUser(self, request):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]), "STALE")
        require(self.journal.authorize(self.tx, "VERIFY_PRODUCT", ctx, _copy(request)) is True, "REVOKED")

    def source(self, ref, kind):
        ref = validateRef(ref, kind)
        original = self.history.resolve(self.tx, ref.copy())
        require(original is not None, "MISSING")
        require(type(original) is dict and digest(original) == ref["digest"], "STALE")
        self.sources[digest(ref)] = ref
        return _copy(original)

    def message(self, ref):
        # One user event can confirm multiple decisions. It cannot name
        # different originals, even across answer and confirmation purposes.
        raw = self.source(ref, "EW12.UserQuote")
        event = ident(raw["eventId"])
        require(self.messages.setdefault(event, ref) == ref, "CONFLICT")
        return raw

    def upstream(self):
        inventory, intents, policies = [], [], []
        asset = readAsset(self.tx, assets=self.assets, expected=self.base["asset"], capture=inventory.append)
        require(asset["result"] == "OK", asset["reason"])
        intent = readIntent(self.tx, journal=self.journal, expected=self.base["intent"], capture=intents.append)
        require(intents and intent["result"] in ("OK", "HOLD"), intent["reason"])
        rules = readRules(self.tx, journal=self.journal, expected=self.base["rules"], capture=policies.append)
        require(policies and rules["result"] in ("OK", "HOLD"), rules["reason"])
        view, policy = intents[0], policies[0]
        require(policy["intent"] == self.base["intent"] and policy["domain"]["quote"] == view["frontier"]["quote"],
                "STALE")
        self.runtime = [x["source"] for x in inventory[0]["role"]["items"] if x["path"] in inventory[0]["runtime"]]
        self.held = set(intent["held"] + rules["held"])
        self.pending = intent["result"] != "OK" or rules["result"] != "OK"
        self.message(view["frontier"]["quote"])
        for item in view["items"]:
            if "decision" in item.get("answer", {}):
                self.message(item["answer"]["message"])
        if "confirmation" in view:
            self.message(view["confirmation"]["message"])
        return view["items"]

    def decisions(self):
        byQuestion = {}
        for ref in _unique(self.request["decisions"]):
            require(not self.pending, "SCOPE")
            d = self.source(ref, "EW12.ProductDecision")
            _closed(d, "decision")
            require(d["type"] in _DEFS["decision"]["properties"]["type"]["enum"]
                    and ("promotion" in d) == (d["type"] == "PROMOTE_PROCESS"), "SCHEMA")
            require(all(d[k] == value for k, value in self.base.items())
                    and ident(d["version"]) == self.ctx["scopes"]["PRODUCT"], "STALE")
            if "promotion" in d:
                # The cited work record must predate this transaction's writes.
                old = readRecord(self.tx, d["promotion"], run=self.run, kind="IntentScope")
                require(old["body"]["origin"]["subject"] == "PROCESS" and old["expectedSeq"] < self.tx.seq,
                        "SCOPE")
            token = digest(validateRef(d["question"], "EW12.IntentQuestion"))
            require(token not in byQuestion, "CONFLICT")
            byQuestion[token] = (ref, d)
        return byQuestion

    def confirm(self, ref, d, item, process):
        q, answer = item["question"], item["answer"]
        require(d["quote"] == q["quote"] and d["answer"] == item["answerRef"], "STALE")
        require((process is not None) == ("promotion" in d) and d.get("promotion") == process, "SCOPE")
        req = self.source(d["productRequirement"], "EW12.ProductRequirement")
        _closed(req, "requirement")
        require(ident(req["version"]) == d["version"] and ident(req["id"]) and ident(req["revision"])
                and type(req["statement"]) is str and req["statement"].strip(), "SCHEMA")
        require(_unique(req["affected"]) and all(ident(x) for x in req["affected"]), "SCHEMA")
        require(all(validateRef(s, "EW12.AssetSource") in self.runtime for s in _unique(req["sources"])), "SCOPE")
        if process is None:
            require(req["id"] == q["requirement"] and req["revision"] == q["version"]
                    and req["affected"] == q["impact"] and req["statement"] == answer["choice"]["meaning"],
                    "SCOPE")
        else:
            require(req["id"] != q["requirement"], "SCOPE")
        message = self.message(d["message"])
        event = message["eventId"]
        require(type(message["text"]) is str and message["text"].strip()
                and message == dict(project=self.tx.project, speaker="USER", eventId=event, text=message["text"],
                                    **{k: self.ctx[k] for k in ("root", "run", "accountScope", "epoch",
                                                              "scopes", "action", "target")})
                and natural(message["epoch"]) == self.tx.epoch, "SCOPE")
        request = dict(decision=ref, original=d, requirement=req)
        self.verifyUser(request)
        self.confirmations.append(request)
        # Pin this event to one original and one reviewed input version.
        # Each approved fragment additionally binds its own exact decision.
        key = [*self.index, "event", event]
        scope = dict(self.base, message=d["message"], version=d["version"])
        for address, value in ((key, scope), ([*key, "product", item["key"]], ref)):
            bound = self.tx.get("evidence", address)
            if self.writing and bound is None:
                self.tx.once("evidence", address, value)
            else:
                require(bound == value, "CONFLICT")
        return req

    def row(self, item, origin, extra=()):
        tx = self.tx
        op = digest([item["key"], "promotion" in origin])
        head = tx.get("control", ["EW12", tx.project, self.run, "IntentScope", op])
        old = readRecord(tx, head, run=self.run, kind="IntentScope") if head else None
        inputs = [self.ctx["root"], *self.base.values(), *extra]
        body = validatePayload("IntentScope", dict(origin=origin))
        if old and old["inputs"] == inputs and old["body"] == body:
            require(old["opId"] == op and old["epoch"] == tx.epoch and old["actor"] == self.ctx["actor"]
                    and old["expectedSeq"] < tx.seq, "STALE")
            ref = head
        else:
            require(self.writing, "STALE")
            env = dict(schema="EW12/1", kind="IntentScope", project=tx.project, run=self.run,
                       actor=self.ctx["actor"], epoch=tx.epoch, at=self.ctx["at"], expectedSeq=tx.seq,
                       revision=old["revision"] + 1 if old else 1, opId=op, inputs=inputs, body=body)
            ref = record(tx, env, before=head, authorize=self.check, resolve=self.history.resolve)
        link = dict(ref=ref, question=item["questionRef"], span=item["question"]["span"])
        if "answerRef" in item:
            link["answer"] = item["answerRef"]
        self.view["links"].append(link)
        self.view["origins"].append(origin)
        return ref

    def build(self):
        items = self.upstream()
        decisions = self.decisions()
        if self.writing and self.current != self.request:
            if self.current and all(self.current[k] == v for k, v in self.base.items()):
                require(all(d in self.request["decisions"] for d in self.current["decisions"]), "STALE")
            self.tx.put("control", self.index, self.request)
        self.view = dict(self.base, origins=[], links=[], products=[])
        for item in items:
            if item["status"] == "NA":
                continue
            q, answer = item["question"], item.get("answer", {})
            approval = decisions.pop(digest(item["questionRef"]), None)
            common = dict(quote=q["quote"], fragment=item["key"], purpose=q["field"])
            process = None
            if answer and answer["scope"] != "PRODUCT":
                origin = dict(common, subject="PROCESS", affected=q["impact"])
                if "decision" in answer:
                    origin["decision"] = answer["decision"]
                process = self.row(item, origin)
            if approval:
                require(answer, "SCOPE")
                ref, d = approval
                requirement = self.confirm(ref, d, item, process)
                origin = dict(common, subject="PRODUCT", decision=ref, productRequirement=d["productRequirement"],
                              affected=requirement["affected"])
                if process:
                    origin["promotion"] = process
                self.row(item, origin, [ref, d["message"], d["productRequirement"], *requirement["sources"]])
                self.view["products"].append(requirement)
            elif process is None:
                self.row(item, dict(common, subject="UNRESOLVED", affected=q["impact"]))
                self.held.update(q["impact"])
        require(not decisions and self.view["links"], "SCOPE")
        if self.pending and not self.held:
            self.held.add("Intent")
        self.view["held"] = sorted(self.held)
        if self.held:
            self.view["products"] = []
        result = readRules(self.tx, journal=self.journal, expected=self.base["rules"])
        require(result["refs"] == [self.base["rules"]], result["reason"])
        for ref in list(self.sources.values()):
            self.source(ref, ref["kind"])
        for request in self.confirmations:
            self.verifyUser(request)
        self.check()
        return _copy(self.view)


def partitionIntent(store, *, assets, expectedAsset, expectedIntent, expectedRules,
                    expectedSeq, epoch, decisions=None, capture=None):
    """Project all applicable I09 items, using only authenticated product decision refs.

    Pass the entire set, retaining any existing decisions for these inputs.
    A HOLD exposes trace links for clarification only. No product list on HOLD.
    """
    try:
        request = dict(asset=expectedAsset, intent=expectedIntent, rules=expectedRules,
                       decisions=[] if decisions is None else sorted(_unique(decisions), key=digest))
        with store._tx() as tx:
            require(natural(expectedSeq) == tx.seq and natural(epoch) == tx.epoch, "STALE")
            view = _Origin(tx, assets, request).build()
    except _ERRORS as exc:
        return _failure(exc)
    return _reply(view, capture)


def _read(tx, assets, expected, promotion, capture):
    try:
        require(_unique(expected), "MISSING")
        for ref in expected:
            validateRef(ref, "IntentScope")
        view = _Origin(tx, assets).build()
        require(expected == [link["ref"] for link in view["links"]], "STALE")
        if promotion is not None:
            require(any(x.get("promotion") == promotion for x in view["origins"]), "SCOPE")
    except _ERRORS as exc:
        return _failure(exc)
    return _reply(view, capture)


def readOrigin(tx, *, assets, expected, capture=None):
    """Recheck the complete ordered refs in the consuming transaction, without writes."""
    return _read(tx, assets, expected, None, capture)


def verifyPromotion(tx, *, assets, expected, promotion, capture=None):
    """Recheck the product change citing this exact original PROCESS IntentScope."""
    try:
        ref = validateRef(promotion, "IntentScope")
    except _ERRORS as exc:
        return _failure(exc)
    return _read(tx, assets, expected, ref, capture)
