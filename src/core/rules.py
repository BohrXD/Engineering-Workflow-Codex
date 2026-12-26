"""EW12/I10. Compile restrictions over one live I09/I28 domain. No permits.

The controller supplies the same Journal as I09. Its authorize callback must
attest READ_RULES and (on mutation) RECORD_RULES against authenticated source
events, including the exact translation, reviewed cases, applicability, any
exception and the parent's explicit confirmation of the displayed digest.
The I09 rendering alone is insufficient. Both confirmations can be projections
of the same explicit message. Never infer the semantics of natural language.

EVALUATE_RULES additionally attests complete normalized observations of this
operation and the provenance, independence and relevance of any evidence.
As in I28, originals, clock, expiry and revocation are host responsibilities
serialized on the I03 epoch. No caller-supplied executable, policy or time.
"""
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import subprocess

from bridge.config_history import resolveAsOf
from bridge.intent import readIntent
from bridge.registry import makeRef, readRecord, record, validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.store import digest, ident, natural, require


_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE = _ROOT / "policy/managed.rego"
_GRAMMAR = _ROOT / "contracts/rules.schema.json"
_TEMPLATE_SHA = "af0df7aa30929fe357e84e04d49df8d2471ea04b8ce4679d02ee8f4ec2e7cbcb"
_GRAMMAR_SHA = "11642180d9e0b987b5983db94591e77f4afaf1c2fa0adbed52415822ea3317ff"
_OPA_SHA = "1e437b6baad831479e3a87a269095cfd2886c1e0c2fe50b017137e25beee650e"
_VERSION = dict(compiler="EW12.I10.v1", template=_TEMPLATE_SHA, grammar=_GRAMMAR_SHA, opa=_OPA_SHA)
_OPERATION = "restrictions"
_ERRORS = (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError)


def _copy(value):
    return strict_loads(canonical(value))


def _reply(result, reason, refs=(), held=(), next_steps=()):
    return dict(result=result, reason=reason, refs=list(refs), held=list(held), next=list(next_steps))


def _failure(exc):
    code = str(exc)
    if code in ("CONFLICT", "STALE", "UNSUPPORTED"):
        return _reply(code, code, held=["Rules"], next_steps=["CLARIFY" if code == "CONFLICT" else "QUERY"])
    if code in ("SCHEMA", "SCOPE", "REVOKED", "IDENTITY", "INCOMPATIBLE"):
        return _reply("DENY", code, held=["Rules"])
    reason = code if code in ("CLOCK", "UNKNOWN", "MISSING", "ENGINE", "CONFIRM_PENDING") else "UNKNOWN"
    return _reply("HOLD", reason, held=["Rules"], next_steps=["QUERY"])


def _time(value):
    require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value), "CLOCK")
    datetime.fromisoformat(value)
    # Lexicographic order of exact UTC instants, including sub-microsecond fractions.
    return value[:19] + "." + value[20:-1].rstrip("0")


def _pinned(path, expected):
    require(path.is_absolute() and path.is_file() and not path.is_symlink()
            and not path.is_junction() and path.stat().st_nlink == 1, "IDENTITY")
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected, "STALE")


def _policy():
    _pinned(_TEMPLATE, _TEMPLATE_SHA)
    _pinned(_GRAMMAR, _GRAMMAR_SHA)
    return strict_loads(_GRAMMAR.read_bytes())


def confirmationDigest(draft, config, rendering):
    """Pre-confirmation material. Bind the reviewed draft to I28 CURRENT refs[0]
    and the displayed I09 rendering, excluding subsequent acknowledgment events.
    """
    require(type(rendering) is str and re.fullmatch("[0-9a-f]{64}", rendering), "SCHEMA")
    return digest([_VERSION, validateRef(draft, "EW12.RuleDraft"),
                   validateRef(config, "EW12.CurrentConfig"), rendering])


def _ids(items, limit=32):
    require(type(items) is list and len(items) <= limit and
            len({ident(v) for v in items}) == len(items), "SCHEMA")
    return items


def _closed(obj, schema):
    require(type(obj) is dict and set(schema["required"]) <= obj.keys(), "SCHEMA")
    require(obj.keys() <= schema["properties"].keys(), "UNSUPPORTED")


def _source(tx, journal, ref, kind):
    ref = validateRef(ref, "EW12." + kind)
    raw = journal.history.resolve(tx, ref.copy())
    require(raw is not None, "MISSING")
    require(type(raw) is dict and digest(raw) == ref["digest"], "STALE")
    return _copy(raw)


def _domain(ctx):
    return dict(actor=ctx["actor"], action=ctx["action"], target=ctx["target"],
                phase=ctx["scopes"].get("PHASE"), version=ctx["scopes"].get("PRODUCT"))


def _definition(row, schema, subject):
    defs = schema["$defs"]
    spec = defs["restriction"]
    _closed(row, spec)
    ident(row["id"])
    validateRef(row["answer"], "EW12.IntentAnswer")
    require(row["effect"] in spec["properties"]["effect"]["enum"], "SCOPE")
    when = row["when"]
    _closed(when, defs["condition"])
    _ids(when["all"])
    for key in subject.keys() & when.keys():
        require(ident(when[key]) == subject[key], "SCOPE")
    for key in ("from", "before"):
        if key in when:
            _time(when[key])
    exception = row.get("except", {})
    if "except" in row:
        _closed(exception, defs["exception"])
        _ids(exception["all"])
        ident(exception["proof"])
    for name in ("positive", "negative"):
        sample = row[name]
        _closed(sample, defs["case"])
        _ids(sample["tags"])
        _ids(sample["proofs"])
        require(all(p == exception.get("proof") for p in sample["proofs"]), "SCOPE")
    if exception:
        # An exception must actually be exercised. It cannot be an untested
        # alternate bypass hidden behind a positive out-of-scope example.
        positive = row["positive"]
        require(positive["proofs"] == [exception["proof"]] and
                set(when["all"] + exception["all"]) <= set(positive["tags"]), "CONFLICT")


def _window(rule):
    when = rule["when"]
    start = _time(when["from"]) if "from" in when else ""
    limits = (when.get("before"), rule.get("until"))
    return start, min((_time(x) for x in limits if x is not None), default="~")


def _predicate(rule):
    # _definition has already checked every explicit equality against the
    # same live subject. Only membership tests are sets. Never rewrite the
    # reviewed rows, sample order, evidence or confirmation material.
    required = frozenset(rule["when"]["all"])
    exception = rule.get("except")
    if exception:
        exception = (exception["proof"], frozenset(exception["all"]) - required)
    return rule["effect"], required, exception


def _restrictions(ctx, view, draft, schema):
    """One complete reviewed mapping per applicable answer. Never generalize
    an unconditional RESTRICT, or use a mere descriptive FACT as a decision.
    """
    rows, seen, output, windows = {}, set(), [], []
    if draft is not None:
        _closed(draft, schema)
        require(draft["rendering"] == view["frontier"]["rendering"], "STALE")
        require(type(draft["rules"]) is list and
                len(draft["rules"]) <= schema["properties"]["rules"]["maxItems"], "SCOPE")
        for row in draft["rules"]:
            _definition(row, schema, _domain(ctx))
            key = digest(row["answer"])
            require(key not in rows and row["id"] not in seen, "CONFLICT")
            seen.add(row["id"])
            rows[key] = row
    for item in view["items"]:
        q = item["question"]
        if item["key"] in view["immediate"]:
            require(item["key"] not in seen, "CONFLICT")
            row = dict(id=ident(item["key"]), answer=item["answerRef"], effect="DENY",
                       when=dict(all=[]), positive=dict(tags=[], proofs=[]),
                       negative=dict(tags=[], proofs=[]))
        elif draft is not None and item["status"] == "ANSWERED":
            row = rows.pop(digest(item["answerRef"]), None)
            require(row is not None, "MISSING")
        else:
            continue
        answer = item["answer"]
        scenario = item["scenarios"][q["choices"].index(answer["choice"])]
        rule = dict(row, question=item["questionRef"], quote=q["quote"], version=q["version"],
                    scope=answer["scope"], scopeId=answer["scopeId"], impact=q["impact"],
                    scenario=scenario, immediate=q["mode"] == "RESTRICT")
        if "until" in q:
            rule["until"] = q["until"]
        start, end = _window(rule)
        require(start < end, "CONFLICT")
        require(_time(ctx["at"]) < end, "STALE")
        impact, predicate = set(rule["impact"]), _predicate(rule)
        for left, right, affected, other in windows:
            if max(start, left) < min(end, right) and not impact.isdisjoint(affected):
                require(predicate == other, "CONFLICT")
        windows.append((start, end, impact, predicate))
        output.append(rule)
    require(not rows, "SCOPE")
    return output


def _evaluate(view, cases):
    # Project only typed selectors, scopes and checked evidence labels.
    # The parent and resolver never send message text or originals to OPA.
    subject = view["domain"]["subject"]
    rows = []
    for rule in view["restrictions"]:
        when = rule["when"]
        start, end = _window(rule)
        selector = {"all": when["all"], "from": start, "before": end}
        row = dict(id=rule["id"], impact=rule["impact"], effect=rule["effect"],
                   domain=subject, when=selector)
        if "except" in rule:
            row["except"] = rule["except"]
        rows.append(row)
    raw = canonical(dict(domain=subject, rules=rows, held=view["held"], cases=cases))
    require(len(raw) <= 4194304, "SCOPE")
    opa = Path(os.environ.get("EW_DEPS", _ROOT.parent / "deps")) / "opa/opa.exe"
    _pinned(opa, _OPA_SHA)
    _pinned(_TEMPLATE, _TEMPLATE_SHA)
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
    result = subprocess.run([str(opa), "eval", "--stdin-input", "--strict-builtin-errors",
                             "--format=raw", "--data", str(_TEMPLATE), "data.ew_managed.decisions"],
                            input=raw, cwd=_ROOT, env=env, timeout=5, capture_output=True, shell=False)
    require(not result.returncode and not result.stderr and result.stdout, "ENGINE")
    _pinned(_TEMPLATE, _TEMPLATE_SHA)
    decoded = strict_loads(result.stdout)
    require(type(decoded) is list and len(decoded) == len(cases), "ENGINE")
    for answer in decoded:
        require(type(answer) is dict and answer.keys() == {"deny", "hold", "pending"}
                and all(type(group) is list for group in answer.values()), "ENGINE")
    return decoded


def _test_policy(view, at):
    cases = []
    for row in view["restrictions"]:
        for name in ("positive", "negative"):
            sample = row[name]
            unconditional = not row["when"]["all"] and "except" not in row
            impacts = [] if unconditional and name == "positive" else row["impact"]
            instant = _time(row["when"].get("from", at))
            # Test the complete policy with a separate hypothetical witness
            # for each applicable equivalent clause. Runtime proofs remain
            # bound to one rule and one request in _observation.
            proofs = []
            if sample["proofs"]:
                for candidate in view["restrictions"]:
                    start, end = _window(candidate)
                    if (start <= instant < end and not set(impacts).isdisjoint(candidate["impact"])
                            and candidate.get("except", {}).get("proof") in sample["proofs"]):
                        proofs.append([candidate["id"], candidate["except"]["proof"]])
            cases.append(dict(impacts=impacts, tags=sample["tags"], at=instant, proofs=proofs))
    answers = _evaluate(view, cases)
    for n, rule in enumerate(view["restrictions"]):
        positive, negative = answers[2*n:2*n+2]
        require(not positive["deny"] and not positive["hold"] and
                rule["id"] in negative[rule["effect"].lower()], "CONFLICT")


class _Rules:
    def __init__(self, tx, journal, *, expected=None, intent=None, draft=None, confirmation=None):
        self.tx, self.journal, self.history = tx, journal, journal.history
        self.reading = expected is not None
        self.ctx = _copy(self.history.current(tx))
        self.run = ident(self.ctx["run"])
        self.request = {}
        self.check()
        self.head = tx.get("control", ["EW12", tx.project, self.run, "Rules", _OPERATION])
        if self.head:
            self.request["current"] = self.head
            self.check()
            self.old = readRecord(tx, self.head, run=self.run, kind="Rules")
            inputs = self.old["inputs"]
            require(self.old["opId"] == _OPERATION and len(inputs) >= 3 and
                    _time(self.old["at"]) <= _time(self.ctx["at"]), "STALE")
            self.before = inputs[-1] if inputs[-1]["kind"] == "Rules" else None
            receipt = tx.previous(self.head["key"], dict(before=self.before, after=self.head))
            require(receipt and receipt["seq"] == self.old["expectedSeq"] + 1 <= tx.seq, "STALE")
        if self.reading:
            require(validateRef(expected, "Rules") == self.head and
                    self.old["epoch"] == tx.epoch, "STALE")
            intent = inputs[1]
            draft = next((r for r in inputs if r["kind"] == "EW12.RuleDraft"), None)
            confirmation = self.old["body"]["seal"].get("confirmation")
        self.intent = validateRef(intent, "Intent")
        self.request["intent"] = self.intent
        require((draft is None) == (confirmation is None), "CONFIRM_PENDING")
        if draft is not None:
            self.request["draft"] = validateRef(draft, "EW12.RuleDraft")
            self.request["confirmation"] = validateRef(confirmation, "EW12.RuleConfirmation")
        self.check()
        self.materials = {}
        self.build()

    def check(self):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == self.tx.epoch and
                ctx["root"] == self.tx.get("control", ["EW12", "root"]), "STALE")
        modes = ("READ_RULES",) if self.reading else ("READ_RULES", "RECORD_RULES")
        for mode in modes:
            require(self.journal.authorize(self.tx, mode, _copy(ctx), _copy(self.request)) is True, "REVOKED")
        return ctx

    def material(self, name, body):
        kind = "EW12." + name
        key = digest([kind, body])
        ref = dict(kind=kind, key=key, digest=digest(body), version="1.0.0")
        self.materials[key] = (ref, body)
        return ref

    def upstream(self):
        intents, configs = [], []
        result = readIntent(self.tx, journal=self.journal, expected=self.intent, capture=intents.append)
        require(intents and result["result"] in ("OK", "HOLD"), result["reason"])
        config = resolveAsOf(self.tx, history=self.history, capture=configs.append)
        require(configs and (config["result"] == "OK" or config["reason"] == "CONFLICT_PENDING"),
                config["reason"])
        ctx = configs[0]["context"]
        require(ctx == dict(self.ctx, at=ctx["at"]), "STALE")
        selected = configs[0]
        current = dict(revisions=selected["revisions"], held=selected["held"])
        if config["result"] == "OK":
            current["token"] = config["refs"][0]
            current["effective"] = digest(validatePayload("Config", selected["effective"]))
        else:
            current["candidates"] = digest(validatePayload("Config", selected["candidates"]))
        if "nextChange" in selected:
            current["nextChange"] = selected["nextChange"]
        return intents[0], current

    def build(self):
        schema = _policy()
        intent, config = self.upstream()
        frontier = intent["frontier"]
        inputs = [self.ctx["root"], self.intent, self.material("RuleConfig", config), *config["revisions"]]
        held = set(intent["held"]) | set(config["held"])
        subject = {k: v for k, v in _domain(self.ctx).items() if v is not None}
        domain = dict(intent=self.intent, quote=frontier["quote"], rendering=frontier["rendering"], version=_VERSION,
                      project=self.tx.project, subject=subject, config=config, scopes=self.ctx["scopes"])
        draft = None
        if "draft" in self.request:
            require("token" in config and not intent["configPending"], "CONFLICT")
            require("confirmed" in frontier and not frontier["unresolved"], "CONFIRM_PENDING")
            ref = self.request["draft"]
            draft = _source(self.tx, self.journal, ref, "RuleDraft")
            fingerprint = confirmationDigest(ref, config["token"], frontier["rendering"])
            message = intent["confirmation"]["message"]
            confirm = self.request["confirmation"]
            original = _source(self.tx, self.journal, confirm, "RuleConfirmation")
            require(original == dict(type="CONFIRM_RULES", message=message, digest=fingerprint), "STALE")
            # One explicit user event cannot be rebound to a different translation.
            event = _source(self.tx, self.journal, message, "UserQuote")["eventId"]
            self.event = ["EW12", "I10", "confirmation", self.run, ident(event)]
            self.bound = self.tx.get("evidence", self.event)
            require(self.bound == confirm or (not self.reading and self.bound is None), "CONFLICT")
            inputs.extend([ref, confirm])
            domain.update(draft=ref, decision=frontier["confirmed"])
        else:
            require("confirmed" not in frontier or intent["configPending"], "CONFIRM_PENDING")
            for item in intent["items"]:
                if (item["status"] == "ANSWERED" or item.get("answer", {}).get("scope") in
                        ("PROJECT", "USER", "PRODUCT")):
                    held.update(item["question"]["impact"])
            fingerprint = digest([_VERSION, self.intent, config])
        restrictions = _restrictions(self.ctx, intent, draft, schema)
        # Absolute limits and temporary scope incarnations are rechecked on
        # every read. No resurrection from an old seal, even after restart.
        deadlines = [x["question"]["until"] for x in intent["items"] if "until" in x["question"]]
        deadlines.extend(x["when"]["before"] for x in restrictions if "before" in x["when"])
        if "nextChange" in config:
            deadlines.append(config["nextChange"])
        expiry = dict(root=self.ctx["root"], run=self.run, epoch=self.tx.epoch, scopes=self.ctx["scopes"])
        if deadlines:
            expiry["until"] = min(deadlines, key=_time)
        seal = dict(digest=fingerprint, template=_TEMPLATE_SHA, domain=self.material("RuleDomain", domain),
                    expiry=self.material("RuleExpiry", expiry),
                    restrictions=[self.material("Restriction", row) for row in restrictions])
        if draft is not None:
            seal["confirmation"] = self.request["confirmation"]
        self.inputs = inputs
        self.view = dict(intent=self.intent, seal=seal, domain=domain, restrictions=restrictions,
                         expiry=expiry, held=sorted(held))
        strict_loads(canonical(self.view))  # Reject oversize projections before committing.
        self.request["seal"] = seal
        self.request["domain"] = domain
        self.request["restrictions"] = restrictions
        self.check()

    def recheck(self):
        # Resolve originals after potentially slow policy evaluation. A changed
        # configuration, message, clock or scope invalidates the entire result.
        for name, kind in (("draft", "RuleDraft"), ("confirmation", "RuleConfirmation")):
            if name in self.request:
                _source(self.tx, self.journal, self.request[name], kind)
        _, config = self.upstream()
        require(config == self.view["domain"]["config"], "STALE")
        _policy()
        self.check()
        latest = _copy(self.history.current(self.tx))
        require(latest == dict(self.ctx, at=latest["at"]), "STALE")
        now = _time(latest["at"])
        require(now >= _time(self.ctx["at"]), "CLOCK")
        if "until" in self.view["expiry"]:
            require(now < _time(self.view["expiry"]["until"]), "STALE")
        return now

    def verify(self):
        require(self.old["body"]["seal"] == self.view["seal"] and
                self.old["inputs"] == self.inputs + ([self.before] if self.before else []), "STALE")
        for key, (_, value) in self.materials.items():
            require(self.tx.get("evidence", ["EW12", "I10", key]) == value, "STALE")
        self.recheck()
        return self.head

    def commit(self):
        tx = self.tx
        if self.head and self.old["body"]["seal"] == self.view["seal"]:
            return self.verify()
        _test_policy(self.view, self.ctx["at"])
        env = dict(schema="EW12/1", kind="Rules", project=tx.project, run=self.run,
                   actor=self.ctx["actor"], at=self.ctx["at"], opId=_OPERATION,
                   epoch=tx.epoch, expectedSeq=tx.seq, revision=self.old["revision"] + 1 if self.head else 1,
                   inputs=self.inputs + ([self.head] if self.head else []), body=dict(seal=self.view["seal"]))
        makeRef(env)
        if "confirmation" in self.request and self.bound is None:
            tx.once("evidence", self.event, self.request["confirmation"])
        for key, (_, value) in self.materials.items():
            address = ["EW12", "I10", key]
            if tx.get("evidence", address) is None:
                tx.once("evidence", address, value)
            else:
                require(tx.get("evidence", address) == value, "STALE")

        def resolve(tx, ref):
            if ref["key"] in self.materials and self.materials[ref["key"]][0] == ref:
                return tx.get("evidence", ["EW12", "I10", ref["key"]])
            return _source(tx, self.journal, ref, ref["kind"].removeprefix("EW12."))

        def authorize(tx, env):
            self.check()
            return True

        ref = record(tx, env, before=self.head, authorize=authorize, resolve=resolve)
        self.recheck()  # Still inside the same transaction. Roll back on expiry or revocation.
        return ref


def _result(ref, view, capture):
    if capture is not None:
        capture(_copy(view))
    if view["held"]:
        return _reply("HOLD", "CONFLICT_PENDING", [ref], view["held"], ["CLARIFY"])
    return _reply("OK", "CURRENT", [ref])


def compileRestrictions(store, *, journal, expectedIntent, expectedSeq, epoch,
                        draft=None, confirmation=None, capture=None):
    """Register a single Rules.seal. Pass original RuleDraft and RuleConfirmation
    refs for explicit activation. Pending I09 answers project only immediate
    restrictions and holds. No answer ever authorizes a plan or action.
    """
    try:
        with store._tx() as tx:
            require(natural(expectedSeq) == tx.seq and natural(epoch) == tx.epoch, "STALE")
            rules = _Rules(tx, journal, intent=expectedIntent, draft=draft, confirmation=confirmation)
            ref = rules.commit()
    except _ERRORS as exc:
        return _failure(exc)
    return _result(ref, rules.view, capture)


def readRules(tx, *, journal, expected, capture=None):
    """Recompute and validate the current seal in the consumer transaction.
    A HOLD projection is only for clarification or enforcing restrictions.
    """
    try:
        rules = _Rules(tx, journal, expected=validateRef(expected, "Rules"))
        ref = rules.verify()
    except _ERRORS as exc:
        return _failure(exc)
    return _result(ref, rules.view, capture)


def _observation(rules, ref):
    tx, journal = rules.tx, rules.journal
    require(journal.authorize(tx, "EVALUATE_RULES", rules.check(),
                              _copy(dict(rules.request, observation=ref))) is True, "REVOKED")
    raw = _source(tx, journal, ref, "RuleObservation")
    require(raw.keys() == {"rules", "operation", "request", "impacts", "tags", "proofs"} and
            raw["rules"] == rules.head and type(raw["request"]) is str and
            re.fullmatch("[0-9a-f]{64}", raw["request"]), "SCOPE")
    impacts, tags = _ids(raw["impacts"], 128), _ids(raw["tags"], 128)
    require(impacts and type(raw["proofs"]) is list and len(raw["proofs"]) <= 128, "SCHEMA")
    observed = digest([ident(raw["operation"]), raw["request"], impacts, tags])
    proofs, limits = [], []
    allowed = {r["id"]: r["except"]["proof"] for r in rules.view["restrictions"] if "except" in r}
    for proof in raw["proofs"]:
        data = _source(tx, journal, proof, "RuleProof")
        require(data.keys() == {"rules", "observation", "rule", "purpose", "reviewer", "until"}
                and data["rules"] == rules.head and data["observation"] == observed
                and ident(data["reviewer"]) != rules.ctx["actor"] and
                allowed.get(ident(data["rule"])) == ident(data["purpose"]), "SCOPE")
        pair = [data["rule"], data["purpose"]]
        require(pair not in proofs, "CONFLICT")
        proofs.append(pair)
        limits.append(_time(data["until"]))
    ctx = rules.check()
    require(journal.authorize(tx, "EVALUATE_RULES", ctx,
                              _copy(dict(rules.request, observation=ref, facts=raw))) is True, "REVOKED")
    now = _time(ctx["at"])
    require(all(now < limit for limit in limits), "STALE")
    return dict(impacts=impacts, tags=tags, proofs=proofs, at=now), limits


def evaluateRestrictions(tx, *, journal, expected, observation):
    """Apply this additional, restrictive layer only. OK/NO_OBJECTION cannot
    replace a Permit, a plan, a lease, baseline policy or host authority.
    observation is an authenticated EW12.RuleObservation containing this
    rules ref, operation ID, exact request hash, impacts, tags and proof refs.
    Each RuleProof must attest digest([operation, request, impacts, tags])
    and the same rules ref, rule ID, purpose, reviewer and expiry (until).
    """
    try:
        rules = _Rules(tx, journal, expected=validateRef(expected, "Rules"))
        ref = rules.verify()
        observation = validateRef(observation, "EW12.RuleObservation")
        case, _ = _observation(rules, observation)
        result = _evaluate(rules.view, [case])[0]
        _, limits = _observation(rules, observation)
        now = rules.recheck()
        require(case["at"] <= now and all(now < expiry for expiry in limits), "STALE")
        for rule in rules.view["restrictions"]:
            start = rule["when"].get("from")
            require(not start or not case["at"] < _time(start) <= now, "STALE")
        if result["deny"]:
            return _reply("DENY", "RESTRICTED", [ref], result["deny"])
        if result["hold"] or result["pending"]:
            return _reply("HOLD", "PENDING", [ref], result["hold"] + result["pending"], ["CLARIFY"])
        return _reply("OK", "NO_OBJECTION", [ref])
    except _ERRORS as exc:
        return _failure(exc)
