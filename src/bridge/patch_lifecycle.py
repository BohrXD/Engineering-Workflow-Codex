"""EW12/I33 controller register. No loading, deletion, release or action grant.

Use the same serialized authority as I29. In addition to READ_PATCH and
RECORD_PATCH the host must attest VERIFY_PATCH for this exact proposal:
authenticated authors and independent reviewers, the complete original
failure, canonical cause and route, alternatives, actual candidate bytes,
old/new consumers, fresh observations and permission to consult ancestors.
VERIFY_PATCH_EXCEPTION independently attests the precise, explicit user
event and its meaning. The host resolver supplies immutable originals;
ended supplies irreversible event observations. No project self-attestation.

On a change of run, PatchPlan.previous is an Evidence reference to a
PatchHandoff. Its authority is a second Evidence original (PatchAuthority)
for the receiving run and exact family head. Journal.authorize must attest
HANDOFF_PATCH for every link in request["handoffs"], newest first: authentic
release and reason, no unresolved effects, historical access and independent
current rights for this proposal. The list grows while reading ancestors.
Prior approvals and grants are preserved only as historical originals.

The baseline patch remains in I05. A REMOVE report is about its separate
disabled/removed candidate. Compare the returned candidate and scope again
at use. REJECTED is durable evidence of a failed attempt, never approval.
"""
from datetime import datetime
from pathlib import Path
import re
import sqlite3

from bridge.config_history import resolveAsOf
from bridge.origin import readOrigin
from bridge.project import verifyBaseline
from bridge.providers import selectCompatible
from bridge.registry import KINDS, makeRef, readRecord, record, validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.rules import readRules
from core.store import digest, ident, natural, require


_DEFS = strict_loads((Path(__file__).resolve().parents[1] / "contracts/patch.schema.json").read_bytes())["$defs"]
_ERRORS = (ValueError, KeyError, TypeError, OSError, sqlite3.Error)


def _copy(obj):
    return strict_loads(canonical(obj))


def _time(value):
    require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value), "CLOCK")
    datetime.fromisoformat(value)
    return value[:19], value[20:-1].rstrip("0")


def _validate(kind, obj):
    # Closed subset of the external-original schema only. EW12/1 bodies
    # and references go through the shared registry.
    if kind == "ref":
        validateRef(obj)
    elif kind == "id":
        ident(obj)
    elif kind == "u":
        natural(obj)
    elif kind == "h":
        require(type(obj) is str and re.fullmatch("[a-f0-9]{64}", obj), "SCHEMA")
    elif kind == "s":
        require(type(obj) is str and obj.strip(), "SCHEMA")
    elif kind == "utc":
        _time(obj)
    elif kind == "b":
        require(type(obj) is bool, "SCHEMA")
    else:
        schema = _DEFS[kind]
        if "enum" in schema:
            require(obj in schema["enum"], "SCHEMA")
        elif schema["type"] == "array":
            require(type(obj) is list and len(obj) >= schema.get("minItems", 0)
                    and len({digest(x) for x in obj}) == len(obj), "SCHEMA")
            for value in obj:
                _validate(schema["items"]["$ref"].rsplit("/", 1)[1], value)
        else:
            props = schema["properties"]
            require(type(obj) is dict and set(schema["required"]) <= obj.keys() <= props.keys(), "SCHEMA")
            for key, value in obj.items():
                _validate(props[key]["$ref"].rsplit("/", 1)[1], value)


def _scope(rows):
    pairs = {(r["version"], r["consumer"]) for r in rows}
    require(len(pairs) == len(rows), "CONFLICT")
    return pairs


def _fail(exc):
    code = str(exc)
    if code in ("STALE", "CONFLICT"):
        result = code
    elif code in ("SCOPE", "SCHEMA", "REVOKED", "IDENTITY", "REPEAT"):
        result = "DENY"
    else:
        result = "HOLD"
        if code not in ("MISSING", "CLOCK", "EXPIRED", "ARCHITECTURE", "REGRESSION", "REVIEW"):
            code = "UNKNOWN"
    return dict(result=result, reason=code, refs=[], held=["PatchRegister"], next=["QUERY"])


def _reply(ref, view, capture):
    if capture is not None:
        capture(_copy(view))
    held = view["entries"]["state"] == "REJECTED"
    return dict(result="HOLD" if held else "OK", reason=view["reason"], refs=[ref],
                held=view["entries"]["affected"] if held else [], next=["QUERY"] if held else [])


class _Patch:
    def __init__(self, tx, assets, origins, config, inspect, *, proposal=None, expected=None, target=None):
        self.tx, self.assets, self.inspect = tx, assets, inspect
        self.host = assets.journal
        self.history = self.host.history
        self.ctx = _copy(self.history.current(tx))
        self.run = ident(self.ctx["run"])
        self.sources = {}
        self.archive = {}
        self.writing = target is None
        self.config = validateRef(config, "EW12.CurrentConfig")
        self.origins = _copy(origins)
        _validate("refs", self.origins)
        self.request = dict(config=self.config, origins=self.origins)
        if self.writing:
            self.request["proposal"] = validateRef(proposal, "EW12.PatchProposal")
        else:
            self.request.update(expected=validateRef(expected, "PatchRegister"), target=target)
        self.authorize()
        self.old = None if self.writing else readRecord(tx, expected, run=self.run, kind="PatchRegister")
        if self.old:
            require(self.old["inputs"] and self.old["epoch"] == tx.epoch
                    and self.old["expectedSeq"] < tx.seq, "STALE")
            self.request["proposal"] = self.old["inputs"][0]
        self.proposal = self.source(self.request["proposal"], "PatchProposal")
        self.plan = self.source(self.proposal["plan"], "PatchPlan")
        self.action = self.plan["action"]
        require(self.plan["config"] == self.config and self.plan["origins"] == self.origins
                and self.plan["root"] == self.ctx["root"], "STALE")
        self.targets = _scope(self.plan["targets"])
        require(target is None or tuple(target) in self.targets, "SCOPE")
        self.deadlines = []
        self.checks = ["VERIFY_PATCH"]

    def current(self):
        ctx = _copy(self.history.current(self.tx))
        require(ctx == dict(self.ctx, at=ctx["at"]) and natural(ctx["epoch"]) == self.tx.epoch
                and ctx["root"] == self.tx.get("control", ["EW12", "root"]), "STALE")
        require(_time(ctx["at"]) >= _time(self.ctx["at"]), "CLOCK")
        return ctx

    def authorize(self, *_, checks=()):
        modes = ["READ_PATCH", "RECORD_PATCH"] if self.writing else ["READ_PATCH"]
        for mode in [*modes, *checks]:
            require(self.host.authorize(self.tx, mode, self.current(), _copy(self.request)) is True, "REVOKED")
        return True

    def source(self, ref, kind):
        ref = validateRef(ref, "EW12." + kind)
        data = self.history.resolve(self.tx, ref.copy())
        require(data is not None, "MISSING")
        require(type(data) is dict and digest(data) == ref["digest"], "STALE")
        if kind in _DEFS:
            _validate(kind, data)
        self.sources[digest(ref)] = ref
        return _copy(data)

    def cause(self):
        p = self.plan
        reason = self.source(p["reason"], "PatchReason")
        self.failure = reason["counterexample"]
        case = self.source(self.failure, "PatchFailure")
        self.observed = case["observed"]
        require(case["expected"] != case["observed"], "SCHEMA")
        self.family = digest([reason["invariant"], reason["interface"], reason["trigger"], self.failure["digest"]])
        intro = self.source(p["introduced"], "PatchIntroduction")
        require(intro["owner"] == p["owner"] and intro["module"] == p["module"], "SCOPE")
        self.originalTargets = _scope(intro["targets"])
        require(any(v == intro["version"] for v, _ in self.originalTargets), "SCOPE")
        self.source(p["alternative"], "PatchAlternatives")
        evidence = self.source(p["evidence"], "PatchEvidence")
        require(evidence["route"] == p["route"], "SCOPE")
        for body in (intro, evidence, self.source(p["exitTest"], "PatchExit"),
                     self.source(p["endEvent"], "PatchEnd")):
            require(body["family"] == self.family, "SCOPE")
        self.key = ["EW12", "I33", self.family]
        # A re-labelled description of the same original failure needs
        # reconciliation, not a second "first" introduction.
        self.identity = ["EW12", "I33", "failure", self.failure["digest"]]
        bound = self.tx.get("evidence", self.identity)
        require(bound in (None, self.family), "CONFLICT")
        self.head = self.tx.get("control", self.key)
        require((self.head is None) == (bound is None), "STALE")
        self.local = self.runHead(self.run)
        self.previous = p.get("previous")
        if self.old:
            require(self.head == self.local == self.request["expected"]
                    and self.previous == self.old["body"]["entries"].get("previous"), "STALE")
            self.receipt(self.head, self.old, self.previous if self.old["revision"] > 1 else None)
        elif self.local is not None or self.head is None:
            require(self.previous == self.local == self.head, "STALE")
        else:
            require(self.previous and self.previous["kind"] == "Evidence", "STALE")

    def runHead(self, run):
        return self.tx.get("control", ["EW12", self.tx.project, run, "PatchRegister", self.family])

    def original(self, ref, kind=None):
        ref = validateRef(ref, kind)
        body = self.history.resolve(self.tx, ref.copy())
        require(body is not None, "MISSING")
        require(digest(body) == ref["digest"], "STALE")
        self.archive[digest(ref)] = ref
        return _copy(body)

    def receipt(self, ref, row, before):
        event = self.tx.previous(ref["key"], dict(before=before, after=ref))
        require(event and event["seq"] == row["expectedSeq"] + 1 <= self.tx.seq, "STALE")

    def binding(self, ref, run, before=None):
        row = readRecord(self.tx, ref, run=run, kind="Root")
        self.receipt(ref, row, before)
        anchor = row["body"]["anchor"]
        release = before is not None
        require(row["revision"] == (2 if release else 1) and len(row["inputs"]) == 2
                and row["inputs"][1] == anchor["baseline"]
                and anchor["state"] == ("RELEASED" if release else "ACTIVE"), "STALE")
        proof = self.original(row["inputs"][0], "EW11.Input")
        require(proof["authorized"] is True and proof["clear"] is True
                and proof["action"] == ("RELEASE" if release else "BIND")
                and all(proof[k] == row[k] for k in ("project", "run", "opId", "actor", "epoch", "expectedSeq"))
                and proof["expectedGen"] == anchor["registryGen"] - (0 if release else 1)
                and proof["accountScope"] == anchor["accountScope"] == self.ctx["accountScope"]
                and proof["baseline"] == anchor["baseline"], "SCOPE")
        return row, [proof[k] for k in ("control", "controlId", "registryId")]

    def handoff(self, link, child, plan, limit):
        """Cross one authenticated boundary, never relaxing I01's same-run check."""
        self.request.setdefault("handoffs", []).append(link)
        self.authorize(checks=["HANDOFF_PATCH"])
        data = self.original(link, "Evidence")
        _validate("PatchHandoff", data)
        old, run, ref = data["fromRun"], data["toRun"], data["previous"]
        require(old != run == child["run"] and data["project"] == self.tx.project
                and data["family"] == self.family and data["toRoot"] == plan["root"]
                and ref == self.runHead(old), "STALE")
        if child is self.ctx:
            require(ref == self.head and self.local is None, "STALE")
        prior, first = self.binding(data["fromRoot"], old)
        release, last = self.binding(data["release"], old, data["fromRoot"])
        active, current = self.binding(data["toRoot"], run)
        anchor = prior["body"]["anchor"]
        new = active["body"]["anchor"]
        require(first == last == current and prior["opId"] == release["opId"]
                and data["release"] == self.tx.get("control", ["EW12", self.tx.project, old, "Root", prior["opId"]])
                and release["body"]["anchor"] == dict(anchor, state="RELEASED")
                and new["registryGen"] > anchor["registryGen"]
                and all(new[k] == anchor[k] for k in ("volume", "dirId", "accountScope"))
                and prior["expectedSeq"] < release["expectedSeq"] < active["expectedSeq"] < limit, "STALE")
        verifyBaseline(self.assets.root, anchor["baseline"], read=self.original, fresh=False)
        grant = self.original(data["authority"], "Evidence")
        _validate("PatchAuthority", grant)
        require(grant["project"] == self.tx.project and grant["family"] == self.family
                and grant["previous"] == ref and grant["bind"] == active["inputs"][0]
                and grant["root"] == plan["root"] and grant["config"] == plan["config"]
                and all(grant[k] == child[k] for k in ("run", "actor", "epoch")), "SCOPE")
        require(_time(active["at"]) <= _time(grant["at"]) <= _time(child["at"]) < _time(grant["until"]),
                "EXPIRED")
        if child is self.ctx or child is self.old:
            # The first new approval and replay must postdate this authorization.
            self.after = _time(grant["at"])
        if child is self.ctx:
            self.deadlines.append(grant["until"])
        return ref, old, data["fromRoot"], release["expectedSeq"]

    def checkArchive(self, row):
        # Read the exact old originals, including observations and approvals.
        # They are not new-run inputs and cannot satisfy a current authorization.
        for ref in row["inputs"]:
            if ref["kind"] in KINDS:
                original = readRecord(self.tx, ref, run=row["run"])
                require(original["expectedSeq"] < row["expectedSeq"], "STALE")
            else:
                self.original(ref)

    def lineage(self):
        # Read immutable ancestors in reverse. A successful independent
        # architectural decision clears the escalation, not the evidence.
        self.revision = 1
        self.terms = None
        self.coverage = set()
        self.after = None
        self.blocked = False
        failed, resolved = set(), False
        ref, limit = self.previous, self.old["expectedSeq"] if self.old else self.tx.seq
        child, plan, root, run = self.old or self.ctx, self.plan, self.ctx["root"], self.run
        expected = None
        while ref is not None:
            if ref["kind"] == "Evidence":
                require(expected in (None, 0) and (child is self.ctx or child["revision"] == 1), "STALE")
                ref, run, root, limit = self.handoff(ref, child, plan, limit)
                expected = None
            row = readRecord(self.tx, ref, run=run, kind="PatchRegister")
            entry = row["body"]["entries"]
            require(row["opId"] == entry["family"] == self.family and row["expectedSeq"] < limit
                    and len(row["inputs"]) >= 2 and row["inputs"][1] == root
                    and _time(row["at"]) <= _time(child["at"]), "STALE")
            self.receipt(ref, row, entry.get("previous") if row["revision"] > 1 else None)
            if self.after is None:
                self.after = _time(row["at"])
                if run == self.run:
                    self.revision = row["revision"] + 1
            if expected is not None:
                require(row["revision"] == expected, "STALE")
            if run != self.run:
                self.checkArchive(row)
            expected, limit = row["revision"] - 1, row["expectedSeq"]
            proposal = self.source(row["inputs"][0], "PatchProposal")
            old = self.source(proposal["plan"], "PatchPlan")
            report = self.source(proposal["report"], "PatchReport")
            review = self.source(proposal["review"], "PatchReview")
            require(old["root"] == root and old.get("previous") == entry.get("previous")
                    and old["reason"]["digest"] == self.plan["reason"]["digest"]
                    and all(old[k] == self.plan[k] for k in ("introduced", "owner", "module", "removalOwner",
                                                             "exitTest")), "CONFLICT")
            self.source(old["evidence"], "PatchEvidence")
            self.source(old["alternative"], "PatchAlternatives")
            if "architecture" in proposal:
                self.source(proposal["architecture"], "PatchArchitecture")
                self.source(report["consumption"], "PatchConsumption")
            self.coverage.update(_scope(old["targets"]))
            if (self.action == "REMOVE") == (old["action"] == "REMOVE"):
                require(old["route"] != self.plan["route"]
                        or old["evidence"]["digest"] != self.plan["evidence"]["digest"], "REPEAT")
            if self.terms is None and old["action"] != "REMOVE" and (
                    old["action"] != "EXCEPTION" or entry["state"] == "ACTIVE"):
                self.terms = old
            if not resolved:
                if entry["state"] == "REJECTED":
                    failed.add(old["route"])
                    self.blocked |= report["invariantBroken"] or review["systemic"] or len(failed) >= 2
                resolved = "architecture" in proposal
            child, plan, ref = row, old, entry.get("previous")
        require(expected in (None, 0), "STALE")
        if "handoffs" in self.request:
            self.checks.append("HANDOFF_PATCH")
        self.failed = failed

    def ended(self, plan, now):
        done = self.history.ended(self.tx, plan["endEvent"].copy(), now)
        require(type(done) is bool, "UNKNOWN")
        return done or _time(now) >= _time(plan["expires"])

    def termsCheck(self):
        p, old = self.plan, self.terms
        require(_time(p["reviewAt"]) <= _time(p["expires"]), "SCHEMA")
        require(("impact" in p) == (self.action == "EXCEPTION"), "SCHEMA")
        if self.action == "REMOVE":
            require(old and p["candidate"] != old["candidate"] and self.targets == self.coverage
                    and p["expires"] == old["expires"]
                    and p["endEvent"] == old["endEvent"], "SCOPE")
            return
        if self.action == "EXCEPTION":
            require(old, "SCOPE")
            self.source(old["endEvent"], "PatchEnd")
            require(self.ended(old, self.ctx["at"]) and self.targets <= _scope(old["targets"])
                    and p["endEvent"] != old["endEvent"], "SCOPE")
        elif old:
            require(old["action"] != "EXCEPTION" and self.targets == _scope(old["targets"])
                    and p["endEvent"] == old["endEvent"]
                    and _time(p["expires"]) <= _time(old["expires"]), "SCOPE")
        else:
            require(self.originalTargets <= self.targets, "SCOPE")
        self.deadlines.append(p["expires"])

    def approve(self):
        ticket = self.proposal
        require(("approval" in ticket) == (self.action != "REMOVE"), "SCOPE")
        if "approval" not in ticket:
            return
        grant = self.source(ticket["approval"], "PatchApproval")
        require(grant["plan"] == ticket["plan"] and grant["decision"] == "APPROVE"
                and ("message" in grant) == (self.action == "EXCEPTION"), "SCOPE")
        self.ordered(grant["at"])
        self.deadlines.append(grant["expires"])
        if self.action == "EXCEPTION":
            require(self.ended(self.terms, grant["at"]), "SCOPE")
            msg = self.source(grant["message"], "UserQuote")
            event = ident(msg["eventId"])
            require(type(msg["text"]) is str and msg["text"].strip() and natural(msg["epoch"]) == self.tx.epoch
                    and msg == dict(project=self.tx.project, speaker="USER", eventId=event, text=msg["text"],
                                    **{k: self.ctx[k] for k in ("root", "run", "accountScope", "epoch",
                                                              "scopes", "action", "target")}), "SCOPE")
            self.checks.append("VERIFY_PATCH_EXCEPTION")
            key = ["EW12", "I33", "exception", self.run, event]
            bound = self.tx.get("evidence", key)
            if self.writing and bound is None:
                self.tx.once("evidence", key, ticket["approval"])
            else:
                require(bound == ticket["approval"], "CONFLICT")

    def ordered(self, at):
        instant = _time(at)
        require(self.after is None or self.after <= instant, "STALE")
        self.after = instant

    def verdict(self):
        p, ticket = self.plan, self.proposal
        report = self.source(ticket["report"], "PatchReport")
        review = self.source(ticket["review"], "PatchReview")
        require(review["plan"] == report["plan"] == ticket["plan"] and review["report"] == ticket["report"]
                and report["baseline"] == self.failure and review["family"] == self.family
                and review["classification"] == "TEMPORARY"
                and report.get("approval") == ticket.get("approval"), "SCOPE")
        require(_scope(report["results"]) == self.targets, "MISSING")
        for row in report["results"]:
            observation = self.source(row["observation"], "PatchObservation")
            require(observation["plan"] == ticket["plan"] and observation["version"] == row["version"]
                    and observation["consumer"] == row["consumer"]
                    and row["passed"] == (observation["expected"] == observation["observed"]), "SCOPE")
        require(("replay" in report) == (self.action == "REMOVE"), "SCOPE")
        if "replay" in report:
            replay = self.source(report["replay"], "PatchReplay")
            require(replay["plan"] == ticket["plan"] and replay["baseline"] == self.failure
                    and replay["observed"] == self.observed, "SCOPE")
        authors = {p["owner"], p["removalOwner"], self.ctx["actor"]}
        require(review["reviewer"] not in authors, "SCOPE")
        require(("architecture" in ticket) == ("consumption" in report), "SCOPE")
        require(not self.blocked or "architecture" in ticket, "ARCHITECTURE")
        if "architecture" in ticket:
            decision = self.source(ticket["architecture"], "PatchArchitecture")
            consumed = self.source(report["consumption"], "PatchConsumption")
            require(decision["reviewer"] not in authors | {review["reviewer"]}
                    and decision["decision"] == "APPROVE" and consumed["decision"] == ticket["architecture"]
                    and consumed["plan"] == decision["plan"] == ticket["plan"], "SCOPE")
            self.ordered(decision["at"])
            self.ordered(consumed["at"])
        self.approve()
        self.ordered(report["at"])
        self.ordered(review["at"])
        require(self.after <= _time(self.ctx["at"]), "STALE")
        self.deadlines.extend((report["until"], review["until"]))
        removal = self.action == "REMOVE"
        passed = (all(row["passed"] for row in report["results"]) and review["decision"] == "APPROVE"
                  and all(report[k] for k in ("exit", "performance", "data", "rollback"))
                  and report["disabled"] == report["removed"] == removal
                  and not report["residuals"] and not report["invariantBroken"] and not review["systemic"])
        self.state = ("REMOVED" if removal else "ACTIVE") if passed else "REJECTED"
        escalation = report["invariantBroken"] or review["systemic"] or (
            "architecture" not in ticket and len(self.failed | {p["route"]}) >= 2)
        self.reason = self.state if passed else ("ARCHITECTURE" if escalation else "REGRESSION")
        if not self.writing:
            require(passed, self.reason)

    def upstream(self):
        p = self.plan
        caps, origins = [], []
        probe = selectCompatible(self.tx, p["provider"], history=self.history, expected=self.config,
                                 inspect=self.inspect, capture=caps.append)
        require(probe["result"] == "OK", probe["reason"])
        cap = validatePayload("Capability", caps[0])["verdict"]
        require(cap["status"] == "PROVED" and cap["fingerprint"] == p["fingerprint"], "STALE")
        self.deadlines.append(cap["expires"])
        result = readOrigin(self.tx, assets=self.assets, expected=self.origins, capture=origins.append)
        require(result["result"] == "OK", result["reason"])
        view = origins[0]
        policies = []
        rules = readRules(self.tx, journal=self.host, expected=view["rules"], capture=policies.append)
        require(rules["result"] == "OK", rules["reason"])
        if "until" in policies[0]["expiry"]:
            self.deadlines.append(policies[0]["expiry"]["until"])
        require(any(o.get("productRequirement") == p["product"] and o["subject"] == "PRODUCT"
                    for o in view["origins"]), "SCOPE")
        product = self.source(p["product"], "ProductRequirement")
        require(p["source"] in product["sources"] and product["version"] == self.ctx["scopes"]["PRODUCT"], "SCOPE")
        asset = readRecord(self.tx, view["asset"], run=self.run, kind="Asset")
        items = asset["body"]["role"]["items"]
        item = next((x for x in items if x["source"] == p["source"]), None)
        require(item and "runtime" in item["roles"]
                and self.source(p["source"], "AssetSource")["purpose"] == "patch", "SCOPE")
        users = {self.source(r, "AssetUse")["consumer"] for r in item["consumers"]}
        current = {(product["version"], name) for name in users}
        if self.action == "EXCEPTION":
            require(current <= self.coverage, "SCOPE")
        else:
            require(current <= self.targets, "SCOPE")
        self.request.update(affected=product["affected"], family=self.family, candidate=p["candidate"])
        self.probes = probe["refs"][1:]
        self.inputs = [self.request["proposal"], self.ctx["root"], view["asset"], view["intent"],
                       view["rules"], *self.origins, *self.probes]
        self.inputs.extend(self.request.get("handoffs", []))
        self.confirmConfig()
        self.inputs.extend(self.revisions)

    def confirmConfig(self):
        views = []
        result = resolveAsOf(self.tx, history=self.history, expected=self.config, capture=views.append)
        require(result["result"] == "OK", result["reason"])
        self.revisions = views[0]["revisions"]
        if "nextChange" in views[0]:
            self.deadlines.append(views[0]["nextChange"])

    def confirm(self, *_):
        for ref in list(self.archive.values()):
            self.original(ref)
        for ref in list(self.sources.values()):
            self.source(ref, ref["kind"].removeprefix("EW12."))
        for ref in self.probes:
            proof = self.history.resolve(self.tx, ref.copy())
            require(proof is not None and digest(proof) == ref["digest"], "STALE")
        self.confirmConfig()
        self.authorize(checks=self.checks)
        # Authorization can span a cutoff. Evaluate all time predicates
        # against one final host instant, including after record() in I03.
        now = self.current()["at"]
        final = _time(now)
        require(final < min(map(_time, self.deadlines)), "EXPIRED")
        if self.action != "REMOVE":
            require(not self.ended(self.plan, now), "EXPIRED")
            require(final < _time(self.plan["reviewAt"]), "REVIEW")
        return True

    def evaluate(self):
        self.cause()
        self.lineage()
        self.termsCheck()
        self.verdict()
        self.upstream()
        p = self.plan
        entry = {k: p[k] for k in ("owner", "reason", "alternative", "introduced", "expires", "exitTest")}
        if self.previous:
            entry["previous"] = self.previous
        if "approval" in self.proposal:
            entry["approval"] = self.proposal["approval"]
        if self.state == "REMOVED":
            entry["exitTest"] = self.proposal["report"]
        entry.update(family=self.family, affected=sorted({who for _, who in self.targets}), state=self.state)
        body = validatePayload("PatchRegister", dict(entries=entry))
        # Persist the exact evidence set, including dependency probes. The
        # comparison-only CurrentConfig token stays inside the original plan.
        inputs = list({digest(ref): ref for ref in [*self.inputs, *self.sources.values()]}.values())
        view = dict(body, reason=self.reason, candidate=p["candidate"], targets=p["targets"],
                    affected=self.request["affected"], proposal=self.request["proposal"])
        if self.old:
            require(self.old["opId"] == self.family and self.old["revision"] == self.revision
                    and self.old["body"] == body and self.old["inputs"] == inputs
                    and _time(self.old["at"]) <= _time(self.ctx["at"]), "STALE")
            self.confirm()
            return self.head, view
        env = dict(schema="EW12/1", kind="PatchRegister", project=self.tx.project, run=self.run,
                   actor=self.ctx["actor"], epoch=self.tx.epoch, at=self.ctx["at"], expectedSeq=self.tx.seq,
                   revision=self.revision, opId=self.family, inputs=inputs, body=body)
        if self.head is None:
            self.tx.once("evidence", self.identity, self.family)
        self.tx.put("control", self.key, makeRef(env))
        ref = record(self.tx, env, before=self.local, authorize=self.confirm, resolve=self.history.resolve)
        self.confirm()
        return ref, view


def _register(store, assets, expectedOrigins, expectedConfig, inspect, proposal, expectedSeq, epoch, capture, removal):
    try:
        with store._tx() as tx:
            require(natural(expectedSeq) == tx.seq and natural(epoch) == tx.epoch, "STALE")
            patch = _Patch(tx, assets, expectedOrigins, expectedConfig, inspect, proposal=proposal)
            require((patch.action == "REMOVE") == removal, "SCOPE")
            ref, view = patch.evaluate()
    except _ERRORS as exc:
        return _fail(exc)
    return _reply(ref, view, capture)


def checkException(store, *, assets, expectedOrigins, expectedConfig, inspect, proposal,
                   expectedSeq, epoch, capture=None):
    """Register an authenticated attempt or explicit, time-limited exception."""
    return _register(store, assets, expectedOrigins, expectedConfig, inspect, proposal,
                     expectedSeq, epoch, capture, False)


def verifyRemoval(store, *, assets, expectedOrigins, expectedConfig, inspect, proposal,
                  expectedSeq, epoch, capture=None):
    """Record independent exit results for a separate candidate. Never uninstall."""
    return _register(store, assets, expectedOrigins, expectedConfig, inspect, proposal,
                     expectedSeq, epoch, capture, True)


def readPatch(tx, *, assets, expectedOrigins, expectedConfig, inspect, expected, version, consumer, capture=None):
    """Recheck exact head, candidate facts and (version, consumer) without writes."""
    try:
        patch = _Patch(tx, assets, expectedOrigins, expectedConfig, inspect, expected=expected,
                       target=[ident(version), ident(consumer)])
        ref, view = patch.evaluate()
    except _ERRORS as exc:
        return _fail(exc)
    return _reply(ref, view, capture)
