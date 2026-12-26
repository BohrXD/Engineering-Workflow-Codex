"""EW12/I11. Bind EW11 planning and execution evidence, without issuing permits.

Use coverage.compileBound/readyBound and gates.admitBound/readBound inside
the controller's I03 transaction. PlanPorts is controller-only. Its callbacks
are read-only and serialized with revocation. current(tx) supplies original
compileEnv, planRef, catalogue (A1 Input), scope (EW12.PlanScope), I28 config,
I29 origins, inventory (EW12.PlanInventory), live I06 observed and independently
pinned combination digest. For readiness include work (EW12.PlanWork).
delivery(tx, assignmentRef, deltaRef) returns the current A1 readAssignment
and readDelta views, including a live candidate scan. oracle reads A07's independent
catalogue. gate.read resolves A1 originals including raw host events.
assets.journal.history.resolve reads authenticated EW12 originals. inspect
is I07's port. No source is accepted from a project, proposal or worker.

authorize(tx, mode, context, request) checks exact rights and evidence.
READ_PLAN/RECORD_PLAN require the active controller and phase. VERIFY_SCOPE
attests the original owner, expiry, grant, quote and mandatory checkpoints.
VERIFY_INVENTORY authenticates the deployed combination, policy generation
and COMPLETE patch inventory. VERIFY_CATALOGUE, VERIFY_REVIEW and
VERIFY_APPROVAL authenticate the exact App events, including non-contribution,
fresh threads, raw findings, no unresolved blockers and original approval.
VERIFY_WORK attests complete live resource, incident and pending operation
records, including independent reservations. VERIFY_SPEND binds the fresh
I31 receipt, operation, real card attempt, target, absence of prior delivery
and any fee permission. These checks never replace A03/A06 or their outbox.

Example sequence, each step holding its own caller transaction:
  compileBound(tx, ports=p)                           -> PLAN_FROZEN
  admitBound(tx, ports=p, expected=head)              -> DESIGN_REVIEW
  admitBound(tx, ports=p, expected=head, event=design)-> TOTAL_REVIEW
  # Run A08 admitPlan in its own original transaction.
  admitBound(tx, ports=p, expected=head, event=total) -> WAIT_APPROVAL or READY
  # EXPLICIT only, after A08 consumes the same original user event:
  admitBound(tx, ports=p, expected=head, event=user)  -> READY
  readyBound(tx, ports=p, expected=head, env=env, capture=views.append)
Use each successful refs[0] as the next head. Never retry an uncertain action.
"""
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime
import re
import sqlite3
from typing import Callable

from bridge import prerequisites
from bridge.assurance import budgetIdentity
from bridge.budget import budgetDecision
from bridge.config_history import resolveAsOf
from bridge.coverage import compilePlan, ready
from bridge.gates import readAdmission, reviewScope
from bridge.journal import readJournal
from bridge.origin import readOrigin
from bridge.patch_lifecycle import readPatch
from bridge.protocol import parse_envelope, validate_ref, verify_ref
from bridge.providers import selectCompatible, verifyCombination
from bridge.registry import makeRef, readRecord, record, validatePayload, validateRef
from bridge.round_cost import reportCost
from core.decode import canonical, strict_loads
from core.store import digest, ident, natural, require


@dataclass(frozen=True)
class PlanPorts:
    assets: object
    inspect: Callable
    gate: object
    oracle: Callable
    current: Callable
    authorize: Callable
    delivery: Callable | None = None
    remember: Callable | None = None


class _Borrow:
    def __init__(self, tx):
        self.tx = tx

    def _tx(self):
        return nullcontext(self.tx)


def _copy(value):
    return strict_loads(canonical(value))


def _fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "SCHEMA")


def _instant(stamp):
    require(type(stamp) is str and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)", stamp), "SCHEMA")
    return datetime.fromisoformat(stamp)


def _view(port, *args, **kwargs):
    views = []
    result = port(*args, **kwargs, capture=views.append)
    require(result["result"] == "OK" and len(views) == 1, result["reason"])
    return views[0]


def _checked(ref, value):
    require(value is not None, "MISSING")
    value = _copy(value)
    require(digest(value) == ref["digest"], "STALE")
    return value


def _distinct(items):
    require(type(items) is list and len({digest(x) for x in items}) == len(items), "CONFLICT")
    return items


def _single(items):
    require(len(items) == 1, "MISSING")
    return items[0]


class _Binding:
    def __init__(self, tx, ports, expected):
        self.tx, self.ports, self.head = tx, ports, expected
        self.journal = ports.assets.journal
        self.history, self.gate = self.journal.history, ports.gate
        self.seq, self.epoch = tx.seq, tx.epoch
        self.ctx = _copy(self.history.current(tx))
        self.run, self.actor = ident(self.ctx["run"]), ident(self.ctx["actor"])
        self.source = _copy(ports.current(tx))
        self.verify("READ_PLAN", self.source)
        self.materials = {}
        self.index = ["EW12", tx.project, self.run, "Plan", "bound"]
        require(tx.get("control", self.index) == expected, "STALE")
        self.prior = None
        if expected is not None:
            self.prior = self.read(expected, "Plan")
            require(self.prior["opId"] == "bound" and self.prior["actor"] == self.actor, "STALE")
        self.config = validateRef(self.source["config"], "EW12.CurrentConfig")
        self.compile = parse_envelope(canonical(self.source["compileEnv"]))
        self.project = self.compile["projectRef"]
        require(self.compile["actor"] == self.actor and self.compile["epoch"] == self.epoch
                and self.project["key"] == tx.project and len(self.compile["inputs"]) == 5, "SCOPE")
        self.planRef = validate_ref(self.source["planRef"], "Plan", project_ref=self.project)
        self.scope = self.original(self.source["scope"], "EW12.PlanScope")
        _fields(self.scope, "root run epoch actor user turn quote grant expires approvalMode")
        require(self.scope["approvalMode"] in ("SCOPED", "EXPLICIT")
                and all(self.scope[k] == self.ctx[k] for k in ("root", "run", "actor", "epoch"))
                and natural(self.scope["epoch"]) == self.epoch and ident(self.scope["turn"])
                and digest(ident(self.scope["user"])) == self.ctx["accountScope"], "SCOPE")
        self.verify("VERIFY_SCOPE", self.scope)
        self.now = _instant(self.ctx["at"])
        self.deadlines = [_instant(self.scope["expires"])]
        self.explicit = self.scope["approvalMode"] == "EXPLICIT"
        self.live()

    def verify(self, mode, request):
        require(self.ports.authorize(self.tx, mode, _copy(self.ctx), _copy(request)) is True, "REVOKED")

    def read(self, ref, kind):
        env = readRecord(self.tx, ref, run=self.run, kind=kind)
        require(env["epoch"] == self.epoch and env["expectedSeq"] < self.seq, "STALE")
        return env

    def original(self, ref, kind):
        ref = validateRef(ref, kind)
        return _checked(ref, self.history.resolve(self.tx, ref.copy()))

    def wire(self, ref, kind):
        validate_ref(ref, kind, project_ref=self.project)
        return _checked(ref, self.gate.read(ref.copy()))

    def material(self, kind, body):
        key = digest(body)
        ref = dict(kind="EW12." + kind, key=key, version="1.0.0", digest=key)
        self.materials[key] = body
        return ref

    def stored(self, ref):
        body = self.tx.get("evidence", ["EW12", "I11", ref["key"]])
        return _checked(ref, body)

    def live(self):
        ctx = _copy(self.history.current(self.tx))
        require(self.seq == self.tx.seq and self.epoch == self.tx.epoch and
                self.source == self.ports.current(self.tx) and ctx == dict(self.ctx, at=ctx["at"])
                and self.now <= _instant(ctx["at"]) < min(self.deadlines), "STALE")
        self.verify("READ_PLAN", self.source)
        self.gate.authority.resolve(self.scope["grant"], actor=self.actor, run=self.run,
                                    baseline=self.compile["inputs"][0]["digest"], action="PLAN", tx=self.tx)

    def budget(self):
        page = _view(readJournal, self.tx, journal=self.journal)
        config, cost = page["status"]["config"], page["status"]["cost"]
        require(config.get("token") == self.config and "forecast" in cost, "STALE")
        self.revisions = config["revisions"]
        if "nextChange" in config:
            self.deadlines.append(_instant(config["nextChange"]))
        self.observation(self.history, self.source["observed"], self.config)
        reports = []
        result = reportCost(_Borrow(self.tx), forecast=cost["forecast"], history=self.history,
                            authorize=self.journal.authorize, capture=reports.append)
        require(result["result"] == "OK" or result["reason"] == "RECONCILING", result["reason"])
        self.report = _single(reports)
        require(self.report["cutoff"] == self.seq and result["refs"] == [cost["latest"]], "STALE")
        for section in self.report["segments"]:
            balance = section["balance"]
            require(not balance["conflicts"] and section.get("available", 1) > 0, "HARD_LIMIT")
            require(all(e["state"] != "RECONCILING" for e in section["entries"]), "RECONCILING")
            known = sum(e["state"] == "RESERVED" for e in section["entries"])
            require(balance["hardPending"] <= known, "RECONCILING")
        self.segment, plan = _single([(s, row) for s in self.report["segments"] for row in s["forecasts"]
                                      if row["forecast"] == cost["forecast"]])
        require(plan["context"] == _target(self.ctx), "SCOPE")
        self.first = plan["frozen"]
        self.limits = self.segment["balance"]["limits"]
        row = self.read(self.first, "RoundCost")["body"]["ledger"]
        require(row["limits"] == self.limits == plan["current"]["limits"]
                and row["state"] == "ESTIMATED" and row["round"] == self.ctx["scopes"]["ROUND"]
                and row["accountScope"] == self.ctx["accountScope"], "STALE")
        limits = self.original(self.limits, "EW12.CostLimits")
        require(self.segment["limits"] == limits and limits["window"] in
                self.original(self.source["observed"], "EW12.QuotaObservation")["windows"], "STALE")

    def observation(self, history, observed, token):
        result = budgetDecision(self.tx, history=history, observed=observed, expected=token)
        require(result["result"] == "OK" and result["reason"] == "CONTINUE", result["reason"])

    def upstream(self):
        self.budget()
        s = self.source
        # I29 performs live I05/I09/I10 validation (including the registered
        # document bases), not just deserialization of their historical rows.
        origins = _view(readOrigin, self.tx, assets=self.ports.assets, expected=s["origins"])
        self.asset, self.intent, self.rules = [origins[k] for k in ("asset", "intent", "rules")]
        root = self.read(self.ctx["root"], "Root")["body"]["anchor"]
        self.role = self.read(self.asset, "Asset")["body"]["role"]
        require(root["baseline"] == self.role["base"] == self.compile["inputs"][0], "STALE")
        intent = self.read(self.intent, "Intent")["body"]["frontier"]
        require(intent["quote"] == self.scope["quote"] and not intent["unresolved"], "SCOPE")
        quote = self.original(intent["quote"], "EW12.UserQuote")
        goal = self.wire(self.compile["inputs"][2], "Goal")
        products = origins["products"]
        requirements = {r["id"]: r["statement"] for r in products}
        require(len(requirements) == len(products) and
                goal == dict(text=quote["text"], requirements=requirements), "SCOPE")
        inventory = self.original(s["inventory"], "EW12.PlanInventory")
        _fields(inventory, "root run origins config ruleEpoch combination patches")
        self.verify("VERIFY_INVENTORY", inventory)
        require(inventory["root"] == self.ctx["root"] and inventory["run"] == self.run
                and inventory["origins"] == s["origins"] and inventory["config"] == self.config, "STALE")
        self.ruleEpoch = natural(inventory["ruleEpoch"])
        combo = inventory["combination"]
        self.core = verifyCombination(combo, expected=s["combination"])["core"]
        self.patches = self.patch_set(inventory)
        provider = self.wire(self.compile["inputs"][1], "ProviderPlan")
        capability = _view(selectCompatible, self.tx, provider["selected"], history=self.history,
                           expected=self.config, inspect=self.ports.inspect)["verdict"]
        require(capability["status"] == "PROVED" and capability["provider"] == provider["selected"]
                and capability["version"] == provider["version"], "STALE")
        self.deadlines.append(_instant(capability["expires"]))
        self.capability = capability["fingerprint"]

    def patch_set(self, inventory):
        required = {digest(item["source"]) for item in self.role["items"] if "runtime" in item["roles"]
                    and self.original(item["source"], "EW12.AssetSource")["purpose"] == "patch"}
        found, refs = set(), []
        for item in _distinct(inventory["patches"]):
            _fields(item, "ref version consumer")
            ref = item["ref"]
            row = _view(readPatch, self.tx, assets=self.ports.assets, expectedOrigins=self.source["origins"],
                        expectedConfig=self.config, inspect=self.ports.inspect, expected=ref,
                        version=item["version"], consumer=item["consumer"])
            require(row["entries"]["state"] in ("ACTIVE", "REMOVED"), "SCOPE")
            proposal = self.original(row["proposal"], "EW12.PatchProposal")
            plan = self.original(proposal["plan"], "EW12.PatchPlan")
            require(item["version"] == self.ctx["scopes"]["PRODUCT"], "SCOPE")
            if row["entries"]["state"] == "ACTIVE":
                self.deadlines.append(_instant(row["entries"]["expires"]))
            found.add(digest(plan["source"]))
            refs.append(ref)
        require(found == required, "MISSING")
        return refs

    def catalogue(self):
        s = self.source
        event = self.wire(s["catalogue"], "Input")
        self.verify("VERIFY_CATALOGUE", event)
        self.host_event(event, "catalogue")
        original = event["final"]
        oracle = original["oracle"]
        require(event["thread"] == oracle["reviewer"] and self.ports.oracle(self.compile["inputs"][3]) == oracle,
                "STALE")
        compiled = compilePlan(self.compile, read=self.gate.read, read_oracle=self.ports.oracle,
                               emit=lambda *_: None)
        require(compiled == self.planRef, "STALE")
        self.plan = self.wire(compiled, "Plan")
        checks = self.checks = original["checks"]
        require(checks.keys() == self.plan["cards"].keys(), "MISSING")
        require(event["thread"] != self.scope["user"], "SCOPE")
        self.excluded = {self.actor, self.scope["user"], event["thread"]}
        for k, row in self.plan["cards"].items():
            require(row["owner"] not in self.excluded, "SCOPE")
            obligation = self.plan["obligations"][k]
            names = [n for g in ("positive", "negative", "integration") for n in obligation[g]]
            check = checks[k]
            require(_distinct(names) and set(names) == check["cases"].keys()
                    and re.fullmatch("[0-9a-f]{64}", check["programDigest"]), "MISSING")
            for case in check["cases"].values():
                require({"selector", "input", "output", "effects"} <= case.keys()
                        and type(case["selector"]) is str and case["selector"].strip(), "MISSING")
        self.excluded.update(c["owner"] for c in self.plan["cards"].values())
        self.conditions = prerequisites.Catalogue(self, original["criteria"])

    def host_event(self, event, task):
        require(event["source"] == "app.read_thread" and event["parent"] == self.actor
                and event["task"] == task and event["status"] == "completed" and ident(event["turn"])
                and ident(event["thread"]) != self.actor and _instant(event["startedAt"]) <=
                _instant(event["completedAt"]) <= self.now, "SCOPE")

    def freeze(self):
        self.catalogue()
        self.upstream()
        s = self.source
        self.round = dict(project=self.tx.project, run=self.run, phase=self.ctx["scopes"]["PHASE"],
                          round=self.ctx["scopes"]["ROUND"], root=self.ctx["root"], epoch=self.epoch,
                          scope=s["scope"], baseline=self.plan["baseRef"], goal=self.compile["inputs"][2],
                          asset=self.asset, intent=self.intent, rules=self.rules, origins=s["origins"],
                          config=self.config, revisions=self.revisions, ruleEpoch=self.ruleEpoch,
                          inventory=s["inventory"], core=self.core, patches=self.patches, provider=self.capability,
                          catalogue=s["catalogue"], criteria=s["criteria"], limits=self.limits, forecast=self.first)
        self.roundRef = self.material("RoundInput", self.round)
        self.frozen = self.material("Frozen", dict(roundInput=self.roundRef, planRef=self.planRef,
                                                   catalogue=s["catalogue"], plan=self.plan))
        refs = [self.roundRef, s["scope"], self.planRef, s["inventory"], s["criteria"], self.ctx["root"], self.asset,
                self.intent, self.rules, *s["origins"], *self.revisions, *self.patches, self.limits, self.first]
        self.base = dict(inputs=list({digest(r): r for r in refs}.values()), frozen=self.frozen,
                         catalogue=s["catalogue"], approvalMode=self.scope["approvalMode"])
        self.live()

    def reviews(self, wires, *, advancing=False):
        boundary = reviewScope(self.compile, self.planRef, self.plan)
        scope = dict(kind="ReviewScope", key=self.compile["opId"], version="1.0.0", digest=digest(boundary))
        previous, seen = [], set(self.excluded)
        for ref, lens in zip(wires, ("design", "total")):
            body = self.wire(ref, "Review")
            verify_ref(ref, "Review", lens, body, project_ref=self.project)
            actor = ident(body["actor"])
            require(actor not in seen and body["lens"] == lens and body["result"] == "PASS"
                    and body["candidate"] == self.planRef["digest"] and body["scope"] == scope, "SCOPE")
            rows = body["findings"]
            require(sorted(x["key"] for x in rows) == boundary["objects"], "MISSING")
            originals = {}
            for row in rows:
                raw = _checked(row["rawRef"], self.gate.read(row["rawRef"]))
                require(row["actor"] == actor and row["scope"] == scope and row["result"] == "PASS"
                        and all(raw[k] == v for k, v in row.items() if k != "rawRef")
                        and raw["candidate"] == self.planRef["digest"] and raw["verdict"] == "PASS"
                        and raw["thread"] == actor and raw["lens"] == lens, "STALE")
                originals[digest(raw["original"])] = raw["original"]
            event = self.wire(_single(list(originals.values())), "Input")
            self.host_event(event, lens)
            result = event["final"]
            require(result["criteria"] == self.conditions.review, "MISSING")
            require(event["thread"] == actor and result["lens"] == lens and result["result"] == "PASS"
                    and result["candidate"] == self.planRef["digest"] and result["frozen"] == self.frozen
                    and result["inputs"] == boundary["requiredInputs"] and result["reviewed"] == previous
                    and sorted(result["findings"]) == boundary["objects"] and not result.get("openBlockers", []),
                    "STALE")
            if advancing and ref == wires[-1]:
                require(_instant(event["startedAt"]) >= _instant(self.prior["at"]), "STALE")
            if previous:
                require(_instant(event["startedAt"]) >= finished, "STALE")
            finished = _instant(event["completedAt"])
            for row in rows:
                for field, key in (("source", "sourceRef"), ("expected", "expected"), ("actual", "actual")):
                    value = _checked(row[key], self.gate.read(row[key]))
                    require(value and result["findings"][row["key"]][field] == value, "STALE")
            self.verify("VERIFY_REVIEW", dict(event=event, report=ref, frozen=self.frozen))
            seen.add(actor)
            previous.append(dict(kind="Review", key=lens, version="1.0.0", digest=ref["digest"]))

    def admission(self, reviews, state, ref=None):
        if ref is None:
            ref = self.tx.get("approval", ["EW11", self.run])
        require(ref, "MISSING")
        body = self.wire(ref, "Admission")
        scope = body["approvedScope"]
        require(body == self.tx.get("evidence", ref) and body["planRef"] == self.planRef
                and body["reviewRefs"] == reviews and body["epoch"] == self.epoch and body["state"] == state
                and body["floorDigest"] == digest(self.plan["actionFloors"])
                and body["userGrant"]["receipt"] == self.scope["grant"]
                and scope["projectRef"] == self.project and scope["actor"] == self.actor
                and scope["user"] == scope["account"] == self.scope["user"] and scope["run"] == self.run
                and scope["session"] == self.actor and scope["baseRef"] == self.plan["baseRef"]
                and scope["compileHash"] == digest(self.compile) and scope["goalHash"] == self.plan["goalHash"]
                and scope["batchDigest"] == digest(self.plan["receiptBatches"])
                and scope["explicit"] is self.explicit and scope["phase"] == "implement", "STALE")
        self.deadlines.append(_instant(body["validUntil"]))
        return ref, body

    def approval(self, ref, approval, waiting, waitingRef):
        event = self.wire(ref, "Input")
        _fields(event, "source session account turn at decision planRef waitingRef frozen waiting scope")
        require(event["source"] == "app.userMessage" and event["account"] == self.scope["user"]
                and event["session"] == self.actor and ident(event["turn"]) != self.scope["turn"]
                and event["decision"] == "APPROVE" and event["scope"] == self.source["scope"]
                and event["planRef"] == self.planRef and event["frozen"] == self.frozen
                and event["waitingRef"] == waitingRef and event["waiting"] == waiting
                and _instant(self.stored(waiting)["issued"]) <= _instant(event["at"]) <= self.now, "STALE")
        verify_ref(ref, "Input", digest(event), event, project_ref=self.project)
        value = dict(source="host-receipt", user=self.scope["user"], decision="APPROVE", phase="implement",
                     waitingRef=waitingRef, grantOrigin=self.scope["grant"], epoch=self.epoch, run=self.run,
                     planRef=self.planRef, floorDigest=digest(self.plan["actionFloors"]))
        verify_ref(approval, "Approval", digest(event), value, project_ref=self.project)
        require(self.wire(approval, "Approval") == value, "STALE")
        self.verify("VERIFY_APPROVAL", dict(event=event, approval=approval, scope=self.scope))

    def paired(self, bound, *, writing=False):
        """The two controllers may commit separately. Only a verified pair can be READY."""
        reviews, state = bound["reviews"], bound["state"]
        if self.explicit:
            if writing and state == "WAIT_APPROVAL":
                old, wait = self.admission(reviews, "WAIT_APPROVAL")
                require(wait["userGrant"]["approvalRef"] is None, "SCOPE")
                bound["waiting"] = self.material("Waiting", dict(frozen=self.frozen, scope=self.source["scope"],
                    admission=old, reviews=reviews, issued=self.ctx["at"], previous=self.head))
            else:
                wait = self.stored(bound["waiting"])
                require(wait["scope"] == self.source["scope"] and wait["frozen"] == self.frozen
                        and wait["reviews"] == reviews, "STALE")
                old, _ = self.admission(reviews, "WAIT_APPROVAL", wait["admission"])
            if state == "WAIT_APPROVAL":
                return old
        ref, admit = self.admission(reviews, "APPROVED")
        approval = admit["userGrant"]["approvalRef"]
        if self.explicit:
            self.approval(bound["approval"], approval, bound["waiting"], old)
        else:
            require(approval is None, "SCOPE")
        return ref

    def frame(self, bound, seq):
        return dict(roundInput=self.roundRef, frozen=self.frozen,
                    approvalEvidence=bound.get("approval", self.source["scope"]), startSeq=seq)

    def inspect(self):
        require(self.prior, "MISSING")
        bound = self.prior["body"]["bound"]
        require(all(bound[k] == v for k, v in self.base.items()), "STALE")
        for ref in (self.roundRef, self.frozen):
            require(self.stored(ref) == self.materials[ref["key"]], "STALE")
        self.reviews(bound["reviews"])
        if bound["state"] in ("WAIT_APPROVAL", "READY"):
            self.admitted = self.paired(bound)
            require(self.admitted in self.prior["inputs"], "STALE")
        if bound["state"] == "READY":
            self.frameBody = self.frame(bound, self.prior["expectedSeq"] + 1)
            self.frameRef = self.material("Frame", self.frameBody)
            require(self.frameRef in self.prior["inputs"] and self.stored(self.frameRef) == self.frameBody, "STALE")
        return bound

    def advance(self, old, event):
        state = old["state"]
        bound = _copy(old)
        if state == "PLAN_FROZEN":
            require(event is None, "SCOPE")
            bound["state"] = "DESIGN_REVIEW"
        elif state in ("DESIGN_REVIEW", "TOTAL_REVIEW"):
            bound["reviews"].append(validateRef(event, "EW11.Review"))
            self.reviews(bound["reviews"], advancing=True)
            bound["state"] = ("TOTAL_REVIEW" if state == "DESIGN_REVIEW"
                              else "WAIT_APPROVAL" if self.explicit else "READY")
        else:
            require(state == "WAIT_APPROVAL" and self.explicit, "SCOPE")
            bound.update(state="READY", approval=validateRef(event, "EW11.Input"))
        return bound

    def save(self, bound):
        extra = []
        if self.head:
            extra.append(self.head)
        if bound["state"] in ("WAIT_APPROVAL", "READY"):
            self.admitted = self.paired(bound, writing=True)
            extra.append(self.admitted)
        if bound["state"] == "READY":
            self.frameBody = self.frame(bound, self.seq + 1)
            self.frameRef = self.material("Frame", self.frameBody)
            extra.append(self.frameRef)
        env = dict(schema="EW12/1", kind="Plan", project=self.tx.project, run=self.run,
                   opId="bound", actor=self.actor, epoch=self.epoch, expectedSeq=self.seq, at=self.ctx["at"],
                   revision=1 if self.prior is None else self.prior["revision"] + 1,
                   inputs=[*bound["inputs"], *extra], body=validatePayload("Plan", dict(bound=bound)))
        makeRef(env)
        def resolve(tx, ref):
            if ref["kind"].startswith("EW11."):
                return self.gate.read(ref)
            if ref["kind"] in ("EW12.Frame", "EW12.Frozen", "EW12.RoundInput", "EW12.Waiting") and (
                    ref["key"] in self.materials):
                return self.materials[ref["key"]]
            if ref["kind"] == "EW12.Waiting":
                return self.stored(ref)
            return self.history.resolve(tx, ref)

        def confirm(tx, env):
            self.verify("RECORD_PLAN", env)
            self.live()
            return True

        confirm(self.tx, env)
        pending = []
        for key, value in self.materials.items():
            location = ["EW12", "I11", key]
            old = self.tx.get("evidence", location)
            if old is None:
                pending.append((location, value))
            else:
                require(old == value, "CONFLICT")
        # I01 checks all linked originals before its first write. Save materials
        # in the same transaction. A storage failure must abort the outer tx.
        def authorize(tx, event):
            nonlocal checked
            confirm(tx, event)
            if checked:
                for loc, value in pending:
                    tx.once("evidence", loc, value)
            checked = True
            return True

        checked = False
        self.head = record(self.tx, env, before=self.head, authorize=authorize, resolve=resolve)
        self.prior = env

    def scan(self):
        outputs = prerequisites.output_refs(self.tx, self.plan, self.run) if any(
            item["axis"] == "OUTPUT" for item in self.conditions.definitions.values()) else {}
        self.verify("VERIFY_OBSERVATIONS", self.source.get("facts", {}))
        now = _instant(self.history.current(self.tx)["at"])
        require(now >= self.now, "STALE")
        self.report_conditions = self.conditions.inspect(
            self.source.get("facts", {}), self.original, outputs, now, self.plan)

    def result(self, bound):
        view = dict(bound=bound, roundInput=self.round,
                    conditions=self.report_conditions, criteria=self.conditions.review)
        if bound["state"] == "READY":
            view.update(admission=self.admitted, frame=self.frameBody, frameRef=self.frameRef)
        return view


def _target(ctx):
    target = dict(action=ctx["action"], target=ctx["target"])
    if "CARD" in ctx["scopes"]:
        target["card"] = ctx["scopes"]["CARD"]
    return target


def bind(tx, ports, expected, capture, *, mode, event=None, env=None, spend=None):
    """Internal shared transaction boundary. Errors after any write must propagate."""
    seq, count = tx.seq, len(tx.changes)
    try:
        b = _Binding(tx, ports, expected)
        b.freeze()
        if mode == "freeze":
            if b.prior:
                old = b.prior["body"]["bound"]
                require(old["frozen"] != b.frozen, "CONFLICT")
                require(b.planRef in old["inputs"], "STALE")
            bound = dict(b.base, state="PLAN_FROZEN", reviews=[])
        else:
            bound = b.inspect()
            if mode == "advance":
                bound = b.advance(bound, event)
        available = {}
        if mode in ("ready", "spend"):
            available = _availability(b, bound, env, spend)
        else:
            b.scan()
        if mode == "advance":
            require(not b.report_conditions["investigate"], "MISSING")
        if mode in ("freeze", "advance"):
            b.save(bound)
        view = b.result(bound)
        view.update(available)
        if mode not in ("freeze", "advance"):
            b.live()
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, sqlite3.Error) as exc:
        if tx.seq != seq or len(tx.changes) != count:
            raise
        reason = str(exc)
        if reason in ("STALE", "CONFLICT"):
            result = reason
        elif reason in ("SCOPE", "SCHEMA", "IDENTITY", "REVOKED", "STOP", "STOPPED"):
            result = "DENY"
        else:
            result = "HOLD"
            if reason not in ("MISSING", "RECONCILING", "HARD_LIMIT", "REPLAY", "PENDING", "EXPIRED", "UNKNOWN"):
                reason = "UNKNOWN"
        return dict(result=result, reason=reason, refs=[], held=["Plan"], next=["QUERY", "STOP"])
    if ports.remember is not None:
        ports.remember(b.conditions)
    if capture is not None:
        capture(_copy(view))
    return dict(result="OK", reason=bound["state"], refs=[b.head], held=view.get("held", []), next=[])


def _reopen(plan, changed):
    """Invalidate business successors and whole receipt batches, never bare mutex peers."""
    dirty = set(changed)
    cards = plan["cards"]
    require(dirty <= cards.keys(), "SCOPE")
    while dirty:
        old = set(dirty)
        for key in old:
            dirty.update(plan["receiptBatches"][cards[key]["receiptBatchId"]])
        dirty.update(e["to"] for e in plan["edges"] if e["from"] in dirty and e["kind"] != "RESOURCE")
        if dirty == old:
            break
    return dirty


def _delivery(b, key, proof, heads):
    """A10 pass and actual observations, as consumed by the active A09 assignment."""
    tx, item = b.tx, b.plan["cards"][key]
    batch = item["receiptBatchId"]
    members = set(b.plan["receiptBatches"][batch])
    require(proof["receiptBatchId"] == batch and proof["result"] == "PASS"
            and all(heads.get(k) == heads[key] for k in members)
            and all(proof[n].keys() == members for n in ("assignments", "deltaRefs", "actorFinalRefs",
                     "assuranceRefs", "required", "oracleRefs", "executed")), "MISSING")
    subject = tx.get("evidence", ["EW11.tested", proof["snapshot"]])
    seal = tx.get("evidence", ["EW11.seal", subject])
    require(seal and seal["evidenceRef"] == heads[key] and set(seal["events"]) == {"code", "total"}
            and len(_distinct(proof["reviews"])) == 2, "MISSING")
    record = _checked(subject, tx.get("evidence", subject))
    require(dict(record, reviews=proof["reviews"], result="PASS") == proof, "STALE")
    ar, dr = proof["assignments"][key], proof["deltaRefs"][key]
    a, d = b.wire(ar, "Assignment"), b.wire(dr, "Delta")
    require(a == tx.get("evidence", ar) and d == tx.get("evidence", dr)
            and a["admissionRef"] == d["admissionRef"] == b.admitted and a["card"] == key
            and a["baseRef"] == b.plan["baseRef"] and a["writeSet"] == item["writes"]
            and a["receiptBatchId"] == batch and d["assignmentRef"] == ar
            and tx.get("delivery", ["EW11.delta", ar]) == dr, "STALE")
    op = a["operationId"]
    delivery = tx.get("dispatch", ["EW11", op])
    require(delivery and _checked(delivery, tx.get("evidence", delivery))["state"] == "SETTLED", "PENDING")
    expected = b.checks[key]
    oracle = b.wire(proof["oracleRefs"][key], "Oracle")
    obligation = b.plan["obligations"][key]
    require(oracle == tx.get("evidence", proof["oracleRefs"][key]) and oracle["card"] == key
            and oracle["oracleRef"] == obligation["oracleRef"] and oracle["argv"] == obligation["argv"]
            and all(oracle[k] == v for k, v in expected.items()), "STALE")
    actual = proof["executed"][key]
    report = actual["observation"]
    cases = {x["caseId"]: x for x in report["cases"]}
    require(actual["job"]["card"] == key and actual["job"]["programDigest"] == expected["programDigest"]
            and report["jobDigest"] == digest(actual["job"]) and report["complete"] is True
            and natural(report["exitCode"]) == 0 and len(cases) == len(report["cases"])
            and cases.keys() == expected["cases"].keys() and all(natural(cases[k]["exitCode"]) == 0 and
            all(canonical(cases[k][n]) == canonical(v[n]) for n in ("input", "output", "selector", "effects"))
            for k, v in expected["cases"].items()), "MISSING")
    require(set(item["depends"]) <= a["parentProofs"].keys(), "MISSING")
    for parent, link in a["parentProofs"].items():
        parentRef = heads[parent]
        receipt = _checked(parentRef, tx.get("evidence", parentRef))
        require(link == dict(evidenceRef=parentRef, deltaRef=receipt["deltaRefs"][parent]), "STALE")
    require(callable(b.ports.delivery), "MISSING")
    actual_assignment, actual_delta = b.ports.delivery(tx, ar.copy(), dr.copy())
    require(actual_assignment == a and actual_delta == d, "STALE")


def _work(b):
    work = b.original(b.source["work"], "EW12.PlanWork")
    _fields(work, "admission held busy changed occupied pending")
    require(work["admission"] == b.admitted, "STALE")
    b.verify("VERIFY_WORK", work)
    for k in ("busy", "held", "changed"):
        require(set(_distinct(work[k])) <= b.plan["cards"].keys(), "SCOPE")
    for resource in _distinct(work["occupied"]):
        require(re.fullmatch("[0-9a-f]{64}", resource), "SCHEMA")
    pending = _distinct(work["pending"])
    require(len(pending) == len(b.report["unknown"]) and
            {digest(x["reservation"]) for x in pending} == {digest(r) for r in b.report["unknown"]},
            "RECONCILING")
    active = {}
    for item in pending:
        _fields(item, "reservation card operation state config forecast")
        validateRef(item["config"], "EW12.CurrentConfig")
        validateRef(item["forecast"], "RoundCost")
        row = b.read(item["reservation"], "RoundCost")["body"]["ledger"]
        require(item["state"] in ("UNSENT", "IN_FLIGHT") and ident(item["operation"]) == row["operation"]
                and row["state"] == "RESERVED" and item["card"] in b.plan["cards"]
                and item["card"] not in active, "RECONCILING")
        active[item["card"]] = item
    return work, active


def _availability(b, bound, env, spend):
    require(bound["state"] == "READY", "PENDING")
    env = parse_envelope(canonical(env))
    require(b.admitted in env["inputs"] and env["actor"] == b.actor and env["projectRef"] == b.project, "SCOPE")
    _, plan = readAdmission(b.tx, env, gate=b.gate)
    require(plan == b.plan, "STALE")
    work, pending = _work(b)
    reopened = _reopen(plan, work["changed"])
    held = _reopen(plan, work["held"]) | reopened
    busy = set(work["busy"]) | set(pending)
    if spend:
        card = spend["card"]
        require(card in pending and pending[card]["state"] == "UNSENT", "RECONCILING")
        _spend(b, env, spend, pending[card])
        busy.discard(card)
    suppressed = set()
    for k in busy:
        suppressed.update(plan["cards"][k]["conflicts"])
    for k, item in plan["cards"].items():
        if not set(work["occupied"]).isdisjoint(item["resources"]):
            suppressed.add(k)
    heads = {}
    for k in plan["cards"]:
        ref = b.tx.get("delivery", ["EW11.pass", digest(b.admitted), k])
        if ref is not None and k not in held:
            heads[k] = ref
    # An observable loss of a specific signed output invalidates only that
    # receipt group and its business consumers. Unknown authority stays global.
    invalid = set()
    for k, ref in heads.items():
        try:
            proof = b.wire(ref, "Evidence")
            require(b.tx.get("evidence", ref) == proof, "STALE")
            _delivery(b, k, proof, heads)
        except KeyError:
            invalid.add(k)
        except ValueError as exc:
            if str(exc) not in ("MISSING", "STALE", "CONFLICT", "PENDING"):
                raise
            invalid.add(k)
    if invalid:
        reopened.update(_reopen(plan, invalid))
        held.update(reopened)
        heads = {k: r for k, r in heads.items() if k not in held}
    # Re-read the trusted originals after all potentially slow proof and spend checks.
    b.scan()
    held.update(b.report_conditions["blocked"]["DISPATCH"])
    heads = {k: r for k, r in heads.items() if k not in held}
    # A reserved sender was removed from busy above so it can pass A07.
    # Trial acquisition puts it back, exactly once, before either A06 effect.
    options, waiting = [], {}
    for key in ready(plan, heads, busy=busy):
        if key in held or key in suppressed:
            continue
        if b.conditions.releases.possible(busy | {key}, heads):
            options.append(key)
        else:
            item = plan["cards"][key]
            waiting[key] = dict(reason="LEASE_ORDER", batch=item["receiptBatchId"],
                                conflicts=item["conflicts"])
    if spend:
        require(spend["card"] in options, "PENDING")
    return dict(ready=options, held=sorted(held | (suppressed - heads.keys()) | waiting.keys()),
                leaseWait=waiting, leaseHolders=sorted(busy), reopen=sorted(reopened), verified=heads)


def _spend(b, env, args, pending):
    tx, card, history = b.tx, args["card"], args["history"]
    receipt = args["reservation"]
    ticket = pending["reservation"]
    require(pending["config"] == args["config"] and pending["forecast"] == args["forecast"], "STALE")
    require(receipt == dict(result="OK", reason="RESERVED", refs=[ticket], held=[], next=[]), "REPLAY")
    require(env["expectedSeq"] == tx.seq and not tx.get("evidence", ["EW11", env["opId"]]), "REPLAY")
    ctx = _copy(b.gate.current(tx, env))
    binding = budgetIdentity(env, ctx)
    live = _view(resolveAsOf, tx, history=history, expected=args["config"])["context"]
    require(all(live[k] == v for k, v in binding.items()) and live["root"] == b.ctx["root"]
            and live["scopes"].get("CARD") and all(live["scopes"].get(k) == v
            for k, v in b.ctx["scopes"].items() if k != "CARD"), "SCOPE")
    b.observation(history, args["observed"], args["config"])
    forecast = args["forecast"]
    target = _single([r for r in b.segment["forecasts"] if r["forecast"] == forecast])
    require(target["context"] == _target(live) and target["current"]["limits"] == b.limits, "STALE")
    entry = _single([x for x in b.segment["entries"] if x["reservation"] == ticket])
    intent = entry["intent"]
    reserved = b.read(ticket, "RoundCost")
    proof = tx.previous(ticket["key"], dict(before=None, after=ticket))
    require(proof and proof["seq"] == reserved["expectedSeq"] + 1 and forecast in reserved["inputs"],
            "STALE")
    require(entry["state"] == "RESERVED" and entry["history"] == [ticket]
            and intent["forecast"] == forecast and intent["operation"] == pending["operation"]
            and intent["worst"] == entry["reserved"], "RECONCILING")
    req = b.wire(_single([r for r in env["inputs"] if r["kind"] == "EW11.Request"]), "Request")
    require(env["action"] == "DISPATCH", "SCOPE")
    if req["state"] == "RESERVED":
        require(req["card"] == card and natural(req["attempt"]) == intent["attempt"]
                and req["author"] == b.plan["cards"][card]["owner"]
                and env["opId"] == pending["operation"], "STALE")
    else:
        op = pending["operation"]
        ar = _single([r for r in env["inputs"] if r["kind"] == "EW11.Assignment"])
        a = b.wire(ar, "Assignment")
        require(req["state"] == "SENT" and req["targetOpId"] == op
                and a["card"] == card and a["operationId"] == op and a["admissionRef"] == b.admitted
                and a["attempt"] == intent["attempt"] and tx.get("evidence", ["EW11.assignment", op]) == ar
                and tx.get("evidence", ar) == a and not tx.get("evidence", ["EW11.sent", op]), "REPLAY")
        receipt = _checked(a["opRef"], tx.get("evidence", a["opRef"]))
        require(receipt["requestHash"] == req["requestHash"] and receipt["state"] == "RESERVED"
                and tx.get("dispatch", ["EW11", op]) == a["opRef"], "STALE")
    b.verify("VERIFY_SPEND", dict(request=env, card=card, intent=intent, reservation=ticket,
                                 config=args["config"], observed=args["observed"], context=live))
    b.observation(history, args["observed"], args["config"])


def checkSpend(tx, *, ports, expected, env, card, history, config, observed, forecast, reservation, capture=None):
    """Additional read-only veto before A1 DISPATCH RESERVED or SENT.

    Use a fresh action History, actual I28 token and I06 observation, exact
    action forecast and original reserveCost response. operation is the A1
    RESERVED opId. Supply the original request with its current expectedSeq.
    Replays, uncertain delivery and one-sided approval are never spendable.
    A06 remains the one-shot writer. OK is not permission to send.
    """
    args = dict(card=card, history=history, config=config, observed=observed, forecast=forecast,
                reservation=reservation)
    return bind(tx, ports, expected, capture, mode="spend", env=env, spend=args)
