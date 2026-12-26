"""EW12 bindings for the original desktop. No launch, installation or approval here.

Only a private, current parent projection supplies source records. A1 owns
actions, its outbox and the original admission. All callbacks borrow I03.
"""
from copy import copy
from datetime import datetime, timezone

from bridge import (assets, assurance, budget, config_history, core_registry, coverage,
                    gates, intent, journal, obligations, origin, patch_lifecycle, prerequisites, providers,
                    registry, round_cost)
from bridge.assign import readAssignment, readDelta
from bridge.host import _time
from bridge.incident import incidentWork
from bridge.project import _snapshotAccess
from core import rules
from core.store import digest, ident, natural, require
from desktop import bridge_entry, extensions
from extension_api.catalog import module_body


def utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def checked(reply):
    require(reply["result"] == "OK", reply["reason"])
    return reply["refs"][0]


def view(fn, *args, **kwargs):
    capture = []
    ref = checked(fn(*args, **kwargs, capture=capture.append))
    result, = capture
    return ref, result


class Managed:
    def __init__(self, desktop):
        self.d = d = desktop
        self.store, self.s, self.p = d.store, d.state, d.parent
        self.root = self.s["rootRef"]
        self.scope = dict(PRODUCT=ident(self.p["product"]), USER=digest(d.owner["account"]),
                          PROJECT=d.project["key"], PHASE=ident(self.p["phase"]), ROUND=ident(self.p["round"]))
        self.history = self.domain("PLAN", digest(self.s["baseRef"]))
        self.doc = journal.Journal(d.ctl / "documents", self.history, self.authorize)
        self.external = self.p["originals"]
        self.transient = {}
        self.selected = d.entry.item
        self.supply = getattr(d, "supply", None)
        self.roots = self.supply.roots() if self.supply else providers.local_roots()
        self.bundle = {k: d.base / "media" / k for k in self.roots}
        if self.supply:
            require(self.selected["supply"] == self.supply.binding, "STALE")
            self.rows = providers.recovery_catalogue(runtime=self.supply)["components"]
        else:
            _, self.rows = providers.compatibility()
        component = self.rows["engineering-workflow"]["artifacts"][0]
        self.archive = self.bundle[component["root"]] / component["path"]
        self.git = self.roots["git"] / "cmd/git.exe"
        self.assets = assets.Assets(d.root, self.git, self.doc, lambda tx: self.p["catalog"],
                                    self.authorize, lambda tx, path: _snapshotAccess(d.root)(path))
        self.spending = None
        self.measurements = {}
        self.checked_tx = None
        self.scope_ref = self.original("EW12.PlanScope", dict(
            root=self.root, run=d.run, epoch=self.p["epoch"], actor=d.actor, user=d.owner["account"],
            turn=d.owner["turn"], quote=self.resolve(None, self.p["requirements"])["quote"],
            grant=self.s["grant"], expires=d.owner["expires"],
            approvalMode="EXPLICIT" if d.owner["explicit"] else "SCOPED"))
        q = self.resolve(None, self.resolve(None, self.scope_ref)["quote"])
        require(q["eventId"] == d.owner["turn"] and q["text"] == d.owner["goal"], "SCOPE")
        self.require_action("PLAN")

    def require_action(self, action, tx=None):
        self.d.guard()
        self.d.gate.authority.resolve(self.s["grant"], actor=self.d.actor, run=self.d.run,
                                      baseline=self.s["baseline"], action=action, tx=tx)

    def domain(self, action, target, card=None):
        def current(tx):
            scopes = self.scope.copy()
            if card is not None:
                scopes["CARD"] = card
            return dict(root=self.root, run=self.d.run, actor=self.d.actor, epoch=self.p["epoch"],
                        accountScope=scopes["USER"], scopes=scopes, action=action, target=target,
                        grants=self.p["grants"], floor=self.d.policy["minimumLevel"], at=utc())

        def ended(tx, ref, at):
            end = self.p["ended"].get(digest(ref))
            if end is not None:
                return end is not False and _time(end) <= _time(at)
            return None

        return config_history.History(current, self.authorize, self.resolve, ended)

    def original(self, kind, data, *, retain=False):
        key = digest(data)
        ref = dict(kind=kind, key=key, digest=key, version="1.0.0")
        self.transient[digest(ref)] = data
        if retain:
            self.d.emit(ref, data)
        return ref

    def resolve(self, tx, ref):
        key, kind = digest(ref), ref["kind"]
        if key in self.transient:
            data = self.transient[key]
        elif key in self.external and not kind.startswith("EW11."):
            data = self.external[key]
            if kind == "EW12.UserQuote":
                item = self.p["messages"][data["eventId"]]
                require(item["source"] == "app.userMessage" and item["session"] == self.d.actor
                        and item["account"] == self.d.owner["account"] and item["text"] == data["text"],
                        "SCOPE")
            elif kind in ("EW12.IntentDecision", "EW12.ProductDecision", "EW12.RuleConfirmation"):
                q = self.resolve(tx, data["message"])
                require(ref in self.p["messages"][q["eventId"]]["purposes"], "REVOKED")
            elif kind == "EW12.CoreObservation":
                proof = self.p["coreProofs"][data["original"]]
                require(digest(proof) == data["original"] and proof["purpose"] == data["purpose"]
                        and proof["scope"] == data["scope"] and proof["result"] == "PASS", "STALE")
            elif kind == "EW12.CoreReview":
                require(ref in self.p["coreReviews"], "REVIEW")
        elif kind == "EW12.QuotaObservation":
            raise ValueError("STALE")
        elif kind == "EW11.Input" and self.p.get("handoff") and not (self.d.raw / (key + ".json")).exists():
            old = self.p["handoff"]["run"]
            require(old != self.d.run, "STALE")
            prior = self.d.entry.folder / "runs" / ident(old)[:16]
            data = bridge_entry.load(prior, "objects/" + key + ".json")
            require(data["project"] == self.store.project and data["run"] == old
                    and data["action"] == "RELEASE", "STALE")
        else:
            data = self.d.read(ref)
        require(digest(data) == ref["digest"], "STALE")
        return data

    def authorize(self, tx, mode, ctx, request):
        d, s, p = self.d, self.s, self.p
        require(tx.project == self.scope["PROJECT"] and ctx["root"] == self.root and
                ctx["run"] == d.run and ctx["actor"] == d.actor and tx.epoch == ctx["epoch"] == p["epoch"]
                and ctx["accountScope"] == self.scope["USER"] and all(
                    ctx["scopes"].get(k) == v for k, v in self.scope.items())
                and _time(ctx["at"]) < _time(d.owner["expires"])
                and d.live["authorized"] is True and d.live["stopped"] is False, "REVOKED")
        require(mode not in p["restricted"] and "READ" in d.owner["scope"], "REVOKED")
        if mode == "HISTORY":
            return "READ" in d.owner["scope"] and request.get("kind") == "Lifecycle"
        if mode in {"READ", "READ_INTENT", "READ_RULES", "READ_ORIGIN", "READ_PLAN",
                    "READ_PATCH", "REPORT", "RECORD_INTENT", "RECORD_RULES", "RECORD_ORIGIN"}:
            return True
        if mode in {"READ_VIEW", "WRITE_VIEW", "RECORD_VIEW", "HANDOFF_VIEW", "ROLL_VIEW"}:
            if request["directory"] != str(self.doc.directory):
                return False
            if mode == "ROLL_VIEW":
                event = self.resolve(tx, request["event"])
                return (event["rollFrom"] == request["previous"] and event["operation"] == self.d.run
                        and event["source"] == "desktop" and event["facts"]["requirements"] == p["requirements"])
            if mode == "HANDOFF_VIEW":
                return request["archive"] == p.get("handoff") and p["clear"] is True and not p["outstanding"]
            return True
        if mode in {"READ_ASSET", "RECORD_ASSET"}:
            return request == dict(catalog=p["catalog"], root=str(d.root), git=str(self.git))
        if mode == "RECORD":
            return any(row["request"] == request and row["action"] == ctx["action"]
                       and row["target"] == ctx["target"] and row["scopes"] == ctx["scopes"]
                       for row in p["revisions"])
        if mode == "VERIFY_PRODUCT":
            return request["decision"] in p["decisions"]
        if mode == "EVALUATE_RULES":
            return request["observation"] == self.rule_observation
        if mode in {"READ_CORE", "VERIFY_CORE"}:
            return request["selection"] == p["selection"] and request["archive"] == str(self.archive)
        if mode in {"RECORD_PATCH", "VERIFY_PATCH", "VERIFY_PATCH_EXCEPTION", "HANDOFF_PATCH"}:
            return any(row["proposal"] == request["proposal"] and mode in row["rights"]
                       for row in p["proposals"])
        if mode == "FORECAST":
            return request["limits"] == p["limits"] and request["plan"] in [
                p["estimate"], *[a["estimate"] for a in p.get("costs", {}).values()]]
        if mode == "RESERVE":
            return (self.spending and self.spending["intent"] == request["intent"]
                    and self.spending["forecast"] == request["forecast"]
                    and "DISPATCH" in d.owner["scope"] and "IMPLEMENT" in d.owner["scope"])
        if mode == "SETTLE":
            return "CLOSE" in d.owner["scope"] and request.get("receipt") in p["receipts"].values()
        if mode == "NOTIFIED":
            return request["forecast"] in p["notified"]
        if mode == "RECORD_PLAN":
            return request["kind"] == "Plan" and request["run"] == d.run and "PLAN" in d.owner["scope"]
        if mode == "VERIFY_SCOPE":
            return request == self.resolve(tx, self.scope_ref) and request["grant"] == s["grant"]
        if mode == "VERIFY_INVENTORY":
            return request == self.inventory()
        if mode == "VERIFY_CATALOGUE":
            return self.event(s["catalogEvent"]) == request
        if mode == "VERIFY_REVIEW":
            return request["event"] == self.event(s["planEvents"][request["event"]["task"]])
        if mode == "VERIFY_APPROVAL":
            return (digest(request["event"]) == p["approval"]
                    and request["event"] == bridge_entry.load(d.ctl, "approval.json"))
        if mode == "VERIFY_PREREQUISITES":
            return request == p["criteria"] and digest(request) in self.external
        if mode == "VERIFY_OBSERVATIONS":
            return request == self.facts()
        if mode == "VERIFY_WORK":
            return request == self.work(tx)
        if mode == "VERIFY_SPEND":
            return (self.spending is not None and self.spending["card"] == request["card"]
                    and request["reservation"] == self.spending["reservation"]["refs"][0]
                    and request["intent"]["operation"] == self.spending["operation"]
                    and not p["deliveries"].get(self.spending["operation"]))
        return False

    def event(self, key):
        event = bridge_entry.load(self.d.ctl, "events/" + ident(key) + ".json")
        require(digest(event) == self.p["events"][key], "STALE")
        return event

    def quota(self, history):
        ctx = history.current(None)
        body = {k: ctx[k] for k in ("root", "run", "epoch", "action", "target", "accountScope")}
        body.update(windows=self.d.live["windows"], stopped=self.d.live["stopped"],
                    pending=self.p["pending"], hardLimitReached=self.p["hardLimitReached"])
        return self.original("EW12.QuotaObservation", body)

    def positions(self):
        return dict(expectedSeq=self.store.seq(), epoch=self.store.epoch())

    def config(self, tx, history):
        return checked(config_history.resolveAsOf(tx, history=history))

    @property
    def inspect(self):
        if self.supply is None:
            return self._inspect
        return providers.SupplyInspector(self.supply, self._inspect)

    def _inspect(self, tx, query, *, runtime=None):
        require(runtime is self.supply and (runtime is None or self.selected["supply"] == runtime.binding),
                "SCOPE")
        name = query["provider"]
        require(query["slot"] == "installed", "MISSING")
        row = self.rows[name]
        proof = self.p["probes"][name]
        if self.supply:
            self.supply.recheck()
        if name not in self.measurements:
            measured = providers.verifyMaterial(row, self.roots, deps=self.d.base.parent / "deps",
                                                bundle_roots=self.bundle)
            self.measurements[name] = measured
        require(proof["rights"] == dict(authorized=True, source=row["source"], license=row["license"])
                and proof["source"] == "app.controller" and proof["provider"] == name
                and proof["artifact"] == row["artifactHash"]
                and self.measurements[name] == (row["deployment"] if self.supply else row["artifactHash"])
                and _time(utc()) < _time(proof["till"]), "STALE")
        raw = self.resolve(tx, registry.validateRef(proof["evidence"], "Evidence"))
        require(raw["provider"] == name and raw["checks"] == proof["checks"], "STALE")
        version, host = row["version"], {}
        if "hostContract" in row:
            obs = self.d.host_observation["components"][name]
            version = obs["version"]
            contract = row["hostContract"]
            host = (dict(family=row["family"], publisher=row["publisher"], architecture=contract["architecture"],
                         signature=contract["signature"]) if name == "codex" else
                    dict(pluginId=contract["pluginId"], remoteId=contract["remoteId"], enabled=True))
            host["fingerprint"] = digest(obs)
        location = [self.selected["artifactDigest"], name, str(self.d.base)]
        if self.supply:
            require(raw.get("supply") == digest(self.supply.binding)
                    and raw.get("deployment") == self.measurements[name], "STALE")
            location.extend((self.supply.binding, self.measurements[name]))
        material = dict(**proof["rights"], version=version,
                        location=digest(location),
                        host=host, patches=row.get("patches", {}), artifactHash=proof["artifact"])
        sample = dict(query=query, checks=raw["checks"], fingerprint=digest([query, material]),
                      expires=proof["till"])
        return self.original("Evidence", dict(query=query, state="PRESENT", expires=proof["till"],
                            material=material, probe=self.original("Evidence", sample)))

    def capability(self, tx, history, config, provider):
        return view(providers.selectCompatible, tx, provider, history=history, inspect=self.inspect,
                    expected=config)[1]["verdict"]

    def estimate(self, history, plan):
        return checked(round_cost.forecast(self.store, plan=plan, limits=self.p["limits"],
                       history=history, observed=self.quota(history), authorize=self.authorize))

    def report(self):
        result = []
        reply = round_cost.reportCost(self.store, forecast=self.s["forecast"], history=self.history,
                                      authorize=self.authorize, capture=result.append)
        require(reply["result"] == "OK" or reply["reason"] == "RECONCILING", reply["reason"])
        return result[0]

    def publish(self, *, roll=False):
        s, p = self.s, self.p
        self.doc.directory.mkdir(exist_ok=True)
        prior = self.store.get("control", ["EW12", "I04", "head", self.d.run])
        seq = prior["seq"] + 1 if prior else 1
        data = dict(project=self.store.project, root=self.root, run=self.d.run, round=p["round"],
                    source="desktop", seq=seq, eventId=digest([self.d.run, seq]), operation=self.d.run,
                    step="PLAN", delivered=p["delivery"], design=p["design"], paused=p["paused"],
                    facts=dict(requirements=p["requirements"]), affected=[self.store.project])
        if "forecast" in s:
            data["forecast"] = s["forecast"]
        if roll:
            data["rollFrom"] = s["journal"]
        event = self.original("EW12.JournalEvent", data, retain=True)
        s["journal"] = checked(journal.projectView(self.store, journal=self.doc, event=event, **self.positions()))

    def prepare(self):
        s, p, d = self.s, self.p, self.d
        require("planRef" not in s, "CONFLICT")
        self.revisions()
        with self.store._tx() as tx:
            config = config_history.resolveAsOf(tx, history=self.history)
            if config["reason"] != "CONFLICT_PENDING":
                s["config"] = checked(config)
                checked(budget.budgetDecision(tx, history=self.history, observed=self.quota(self.history),
                                              expected=s["config"]))
                self.capability(tx, self.history, s["config"], self.d.read(s["providerRef"])["selected"])
        if config["reason"] != "CONFLICT_PENDING":
            s["forecast"] = self.estimate(self.history, p["estimate"])
            s.update(estimate=p["estimate"], limits=p["limits"])
        basis = digest([p["delivery"], p["design"], p["paused"], p["requirements"], s.get("forecast"), config])
        if s.get("basis") != basis:
            self.publish()
            s["basis"] = basis
            d.save()
        got = []
        reply = intent.projectIntent(self.store, journal=self.doc, expectedJournal=s["journal"],
                                     event=p.get("event"), capture=got.append, **self.positions())
        require(reply["refs"] and got, reply["reason"])
        s["intent"] = reply["refs"][0]
        s["requirements"] = p["requirements"]
        result = dict(intent=s["intent"], config=s.get("config"), view=got[0], journal=s["journal"])
        if "forecast" in s:
            result.update(cost=self.report())
        if reply["result"] != "OK":
            d.save()
            return dict(result, next="clarify")
        args = {k: p[k] for k in ("draft", "confirmation")} if "confirmation" in got[0] else {}
        s["rules"] = checked(rules.compileRestrictions(self.store, journal=self.doc,
                              expectedIntent=s["intent"], **args, **self.positions()))
        s["asset"] = checked(assets.classifyAsset(self.store, assets=self.assets, **self.positions()))
        result.update(asset=s["asset"], rules=s["rules"])
        if not p["decisions"]:
            d.save()
            return dict(result, next="products")
        result_origins = origin.partitionIntent(self.store, assets=self.assets, expectedAsset=s["asset"],
            expectedIntent=s["intent"], expectedRules=s["rules"], decisions=p["decisions"], **self.positions())
        checked(result_origins)
        s["productOrigins"] = result_origins["refs"]
        s["decisions"] = p["decisions"]
        for item in p["proposals"]:
            fn = {"remove": patch_lifecycle.verifyRemoval, "exception": patch_lifecycle.checkException}[item["mode"]]
            if digest(item) not in s.setdefault("proposals", {}):
                s["proposals"][digest(item)] = checked(fn(self.store, assets=self.assets, expectedOrigins=s["productOrigins"],
                    expectedConfig=s["config"], inspect=self.inspect, proposal=item["proposal"], **self.positions()))
                d.save()
        with self.store._tx() as tx:
            capability = self.capability(tx, self.history, s["config"], "engineering-workflow")
        result.update(origins=s["productOrigins"], fingerprint=capability["fingerprint"], proposals=s.get("proposals", {}))
        if not p.get("selection"):
            d.save()
            return dict(result, next="core")
        self.register_components()
        d.save()
        return dict(result, next="plan", modules=s["modules"], core=s["core"], binding=s["binding"],
                    prerequisites=self.proof_input())

    def register(self, tx, kind, op, body, refs):
        head = tx.get("control", ["EW12", tx.project, self.d.run, kind, op])
        revision = 1
        if head:
            old = registry.readRecord(tx, head, run=self.d.run, kind=kind)
            if old["body"] == body and old["inputs"] == refs:
                return head
            revision = old["revision"] + 1
        env = dict(schema="EW12/1", project=tx.project, run=self.d.run, epoch=tx.epoch, expectedSeq=tx.seq,
                   actor=self.d.actor, at=utc(), opId=op, kind=kind, revision=revision, inputs=refs,
                   body=registry.validatePayload(kind, body))
        def verify(tx, row):
            self.require_action("PLAN", tx)
            return row == env and tx.get("control", ["EW12", "root"]) == self.root
        return registry.record(tx, env, before=head, authorize=verify, resolve=self.resolve)

    def core(self, tx):
        ctx = core_registry.CoreContext(self.assets, self.inspect, lambda tx: self.p["selection"], self.archive)
        capture = []
        reply = core_registry.validateCore(tx, context=ctx, expected=self.p["selection"], capture=capture.append)
        checked(reply)
        require(self.resolve(tx, self.p["selection"])["basis"]["origins"] == self.s["productOrigins"], "STALE")
        return capture[0], reply["refs"]

    def register_components(self):
        d, s = self.d, self.s
        index = extensions.catalog(d.base, d.installed)
        with self.store._tx() as tx:
            core, refs = self.core(tx)
            s["core"] = self.register(tx, "CoreVersion", "selected", core, refs)
            s["modules"] = {}
            for mid in index["modules"]:
                body = module_body(d.base, index, mid, expected=self.selected["index"], core=core)
                s["modules"][mid] = self.register(tx, "Module", mid, body, [self.root, s["core"]])
            self.binding(tx)

    def binding(self, tx):
        d, s = self.d, self.s
        data = dict(root=self.root, run=d.run, project=tx.project, product=self.selected["productPin"],
                    scope=self.scope_ref, asset=s["asset"], rules=s["rules"], origins=s["productOrigins"],
                    config=s["config"], selection=self.p["selection"], modules=s["modules"],
                    core=s["core"], ruleEpoch=self.p["ruleEpoch"])
        keys = [self.root, s["core"], *s["modules"].values(), *s["productOrigins"]]
        if "bound" in s:
            data.update(bound=s["bound"], plan=s["planRef"])
            keys.append(s["bound"])
        item = dict(root=self.root, session=d.actor, mode="NATIVE",
                    snapshot=self.original("Evidence", data, retain=True))
        if "admissionRef" in s:
            item["admission"] = s["admissionRef"]
            keys.append(s["admissionRef"])
        s["binding"] = self.register(tx, "Desktop", "desktop", dict(binding=item), keys)

    def inventory(self):
        return dict(root=self.root, run=self.d.run, origins=self.s["productOrigins"], config=self.s["config"],
                    ruleEpoch=natural(self.p["ruleEpoch"]), combination=self.selected["product"],
                    patches=self.p["patches"])

    def verify_components(self):
        d, s = self.d, self.s
        index = extensions.catalog(d.base, d.installed)
        require(index["modules"].keys() == s["modules"].keys(), "MISSING")
        with self.store._tx() as tx:
            def previous(name, key, ref):
                require(tx.get("control", ["EW12", tx.project, d.run, name, key]) == ref, "STALE")
                return registry.readRecord(tx, ref, run=d.run, kind=name)
            ref = previous("Desktop", "desktop", s["binding"])["body"]["binding"]
            snapshot = self.resolve(tx, ref["snapshot"])
            require(s.get("bound") == snapshot.get("bound") and
                    s.get("admissionRef") == ref.get("admission") and
                    ref["session"] == d.actor and ref["root"] == self.root and ref["mode"] == "NATIVE"
                    and snapshot["scope"] == self.scope_ref and snapshot["product"] == self.selected["productPin"]
                    and snapshot["origins"] == s["productOrigins"]
                    and all(snapshot[k] == s[k] for k in ("core", "modules", "asset", "rules", "config"))
                    and snapshot["ruleEpoch"] == self.p["ruleEpoch"]
                    and snapshot["selection"] == self.p["selection"], "STALE")
            core, inputs = self.core(tx)
            recorded = previous("CoreVersion", "selected", s["core"])
            require(recorded["body"] == core and recorded["inputs"] == inputs, "STALE")
            for mid, module in s["modules"].items():
                body = module_body(d.base, index, mid, expected=self.selected["index"], core=core)
                require(previous("Module", mid, module)["body"] == body, "STALE")
        d.guard()

    def work(self, tx):
        d, s, p = self.d, self.s, self.p
        busy, held, pending = [], set(p["held"]), []
        for key, row in s["cards"].items():
            if not row.get("settled"):
                busy.append(key)
            if not row.get("costClosed"):
                cost = row["cost"]
                receipt = p["deliveries"][cost["operation"]]
                require(receipt["source"] == "app.subAgentActivity" and receipt["session"] == d.actor
                        and receipt["operation"] == cost["operation"] and receipt["assignment"] == row["assignment"]
                        and receipt["state"] in ("STARTED", "COMPLETED") and ident(receipt["thread"])
                        and receipt["thread"] != d.actor, "RECONCILING")
                pending.append(self.pending_cost(cost, "IN_FLIGHT"))
        if self.spending:
            pending.append(self.pending_cost(self.spending, "UNSENT"))
        elif "outgoing" in s:
            raise ValueError("RECONCILING")
        if s.get("approved"):
            for key in d.plan["cards"]:
                held.update(incidentWork(tx, s["admissionRef"], key)["held"])
        return dict(admission=s["admissionRef"], busy=busy, held=sorted(held), changed=p["changed"],
                    occupied=p["occupied"], pending=pending)

    @staticmethod
    def pending_cost(cost, state):
        return dict(reservation=cost["reservation"]["refs"][0], state=state,
                    **{k: cost[k] for k in ("config", "forecast", "operation", "card")})

    def proof_input(self):
        with self.store._tx() as tx:
            views = []
            checked(origin.readOrigin(tx, assets=self.assets, expected=self.s["productOrigins"],
                                      capture=views.append))
            products = views[0]["products"]
            goal = dict(text=self.d.owner["goal"], requirements={r["id"]: r["statement"] for r in products})
            source = dict(scope=self.scope_ref, origins=self.s["productOrigins"], config=self.s["config"],
                          combination=self.selected["productPin"])
            key = prerequisites.basis(tx.project, self.history.current(tx), source,
                                      self.s["baseRef"], digest(goal))
        return dict(basis=key, device=bridge_entry.device_id())

    def facts(self):
        """Only the pinned parent may provide original observations. Re-read programs locally."""
        raw = self.p.get("facts", {})
        require(type(raw) is dict and raw.keys() <= {"device", "targets", "observations"}, "SCHEMA")
        facts = dict(raw, observations=dict(raw.get("observations", {})))
        # A moved run cannot repurpose a previous machine's observations.
        device = bridge_entry.device_id()
        if raw.get("device") != device:
            facts["observations"] = {}
        authority = self.resolve(None, self.p["criteria"])["criteria"]
        for key, ref in list(facts["observations"].items()):
            if digest(ref) not in self.external:
                del facts["observations"][key]
        for card, index in authority["cards"].items():
            for key in {name for case in index["cases"].values() for name in case["needs"]}:
                check = authority["definitions"][key]
                if check["axis"] == "METHOD" and "programDigest" in check["expected"]:
                    try:
                        self.d.observer(self.d.plan["obligations"][card]["argv"],
                                        check["expected"]["programDigest"])
                    except (OSError, ValueError):
                        facts["observations"].pop(key, None)
        return facts

    def remember(self, catalogue):
        # Cache the validated definitions only, never a positive live verdict.
        self.catalogue = catalogue

    def fence(self, stage, cards, tx=None):
        """Short final read even on cache hits and after A06 consumed the intent."""
        self.d.guard()
        if tx is None:
            with self.store._tx() as current:
                return self.fence(stage, cards, current)
        c = self.catalogue
        if stage == "DISPATCH" and self.spending is not None:
            # After A06 commits, never replay the spend. Re-evaluate the lease
            # order from the same guarded transaction and admitted receipts.
            active = {k for k, row in self.s["cards"].items()
                      if not row.get("settled") or not row.get("costClosed")}
            require(set(cards) == {self.spending["card"]} and
                    c.releases.possible(active | set(cards), self.verified_cards), "PENDING")
        facts = self.facts()
        require(self.authorize(tx, "VERIFY_OBSERVATIONS", self.history.current(tx), facts), "REVOKED")
        outputs = prerequisites.output_refs(tx, self.d.plan, self.d.run) if any(
            r["axis"] == "OUTPUT" for r in c.definitions.values()) else {}

        def read(ref, kind):
            registry.validateRef(ref, kind)
            require(digest(ref) in self.external, "MISSING")
            return self.resolve(tx, ref)

        report = c.inspect(facts, read, outputs, _time(utc()), self.d.plan)
        prerequisites.check_stage(report, stage, cards)
        self.d.guard()

    def inspect_bound(self):
        with self.store._tx() as tx:
            _, info = view(gates.readBound, tx, ports=self.ports(tx), expected=self.s["bound"])
        return info

    def ports(self, tx, *, work=False):
        # A08 reads this same original A03 state, without recursively entering
        # the additive veto on Desktop.current or opening another transaction.
        d, s = self.d, self.s
        gate = copy(d.gate)
        gate.current = lambda borrowed, env: d.ctx
        catalog = self.event(s["catalogEvent"])
        require(catalog == d.read(s["catalogue"]), "STALE")
        source = dict(compileEnv=s["admission"]["compileEnv"], planRef=s["planRef"],
                      catalogue=s["catalogue"], scope=self.scope_ref, config=s["config"],
                      inventory=self.original("EW12.PlanInventory", self.inventory()), origins=s["productOrigins"],
                      observed=self.quota(self.history), combination=self.selected["productPin"],
                      criteria=self.p["criteria"], facts=self.facts())
        if work:
            source["work"] = self.original("EW12.PlanWork", self.work(tx))
        def oracle(ref):
            require(ref == source["compileEnv"]["inputs"][3], "STALE")
            return catalog["final"]["oracle"]
        def delivery(current, assignment, delta):
            return readAssignment(current, assignment, gate=gate), readDelta(current, delta, gate=gate)
        return obligations.PlanPorts(self.assets, self.inspect, gate, oracle,
                                     lambda borrowed: source, self.authorize, delivery, self.remember)

    def advance(self, event=None, *, freeze=False):
        s = self.s
        with self.store._tx() as tx:
            if freeze:
                s["bound"], info = view(coverage.compileBound, tx, ports=self.ports(tx))
                s["criteriaReview"] = info["criteria"]
            if freeze and info["conditions"]["investigate"]:
                head = s["bound"]
            else:
                head, info = view(gates.admitBound, tx, ports=self.ports(tx), expected=s["bound"], event=event)
            s.update(bound=head, boundState=info["bound"]["state"], frozen=info["bound"]["frozen"])
            if "pendingApproval" in s:
                require(s.pop("pendingApproval") == event and s["boundState"] in ("WAIT_APPROVAL", "READY"),
                        "STALE")
                s["approved"] = s["boundState"] == "READY"
                if s["approved"]:
                    require(info["admission"] == s["admissionRef"], "STALE")
            if "waiting" in info["bound"]:
                s["waiting"] = info["bound"]["waiting"]
            self.binding(tx)
            self.d.save_in(tx)
        return info

    def ready(self):
        d, s = self.d, self.s
        require(s["approved"] is True and s["boundState"] == "READY", "PENDING")
        env = d.env("READ", [s["admissionRef"], s["baseRef"]])
        with self.store._tx() as tx:
            _, result = view(coverage.readyBound, tx, ports=self.ports(tx, work=True),
                             expected=s["bound"], env=env)
        require(result["admission"] == s["admissionRef"], "STALE")
        self.verified_cards = frozenset(result["verified"])
        return result

    def action(self, env, cards):
        self.request_cards = tuple(cards)
        action = env["action"]
        self.stage = None
        if cards and action in ("DISPATCH", "WRITE", "TEST", "INTEGRATE"):
            self.stage = action
        elif cards and action == "REVIEW" and "incident" not in self.d.ctx:
            kinds = {r["kind"] for r in env["inputs"]}
            if "EW11.JoinSubject" in kinds:
                self.stage = "SIGN"
            elif "EW11.EvidenceSubject" in kinds:
                self.stage = "REVIEW"
        elif cards and action == "READ" and "resumeCard" in self.d.ctx:
            self.stage = "DISPATCH"
        self.action_history = self.domain(env["action"], digest(self.d.ctx["target"]),
                                           self.card_id(cards) if cards else None)
        self.checked_tx = None
        self.request = digest(env)
        self.rule_observation = self.restrictions(env, cards)

    def card_id(self, cards):
        rows = []
        for k in sorted(cards):
            if self.spending and self.spending["card"] == k:
                attempt = self.spending["attempt"]
            else:
                attempt = self.s["cards"].get(k, {}).get("attempt", 1)
            rows.append([k, attempt])
        return digest([self.d.run, rows])

    def restrictions(self, env, cards):
        affected = {self.d.plan["cards"][k]["requirement"] for k in cards}
        requirements = self.resolve(None, self.p["requirements"])
        impacts = sorted({impact for f in requirements["fields"] for impact in f["impact"]
                          if not affected or f["requirement"] in affected or
                          any(c["scope"] != "PRODUCT" for c in f["choices"])})
        tags = self.p["policyTags"][env["action"]]
        data = dict(rules=self.s["rules"], operation=env["opId"], request=digest(env),
                    impacts=impacts, tags=sorted({env["action"], *tags}), proofs=[])
        return self.original("EW12.RuleObservation", data)

    def check(self, tx, env):
        d, s, ctx = self.d, self.s, self.d.ctx
        require(self.request == digest(env) == ctx["request"] and self.root == tx.get("control", ["EW12", "root"]),
                "STALE")
        h = self.action_history
        config, observed = self.config(tx, h), self.quota(h)
        if tx.seq == env["expectedSeq"]:
            observation = assurance.observe(ctx, d.read, d.project, tx.project)
            limit = assurance.budgetRestriction(env, ctx, observation,
                                               budget=assurance.BudgetContext(tx, h, config, observed))
            require(limit == "CONTINUE", limit)
        else:
            # A06 has already consumed the exact request. Its post-commit
            # window only authorizes finishing that transition, never a retry.
            require(tx.seq == env["expectedSeq"] + 1 and env["action"] in ("DISPATCH", "TEST", "INTEGRATE")
                    and tx.previous(env["opId"], env), "STALE")
            checked(budget.budgetDecision(tx, history=h, expected=config, observed=observed))
        if self.checked_tx == (tx, tx.seq, self.request):
            if self.stage:
                self.fence(self.stage, self.request_cards, tx)
            return
        self.capability(tx, h, config, d.read(s["providerRef"])["selected"])
        checked(rules.evaluateRestrictions(tx, journal=self.doc, expected=s["rules"],
                                            observation=self.rule_observation))
        if "bound" in s:
            if env["action"] == "DISPATCH" and tx.seq == env["expectedSeq"]:
                cost = self.spending
                require(cost and cost["config"] == config, "RECONCILING")
                _, checked_spend = view(obligations.checkSpend, tx, ports=self.ports(tx, work=True),
                    expected=s["bound"], env=env, card=cost["card"], history=h, config=config,
                    observed=observed, forecast=cost["forecast"], reservation=cost["reservation"])
                self.verified_cards = frozenset(checked_spend["verified"])
            else:
                _, info = view(gates.readBound, tx, ports=self.ports(tx), expected=s["bound"])
                if self.request_cards:
                    require(info["bound"]["state"] == "READY" and info["admission"] == s["admissionRef"],
                            "PENDING")
                    blocked = coverage.repair_scope(d.plan, [*self.p["changed"], *self.p["held"]])
                    require(set(self.request_cards).isdisjoint(blocked), "STALE")
        if self.stage:
            self.fence(self.stage, self.request_cards, tx)
        self.checked_tx = tx, tx.seq, self.request
        d.guard()

    def quoted(self, card, attempt, quote, report):
        try:
            require(natural(quote["attempt"]) == attempt and quote["paid"] is False
                    and quote["stage"] == ("IMPLEMENT" if attempt == 1 else "REWORK"), "SCOPE")
            plan = self.resolve(None, quote["estimate"])
            worst = natural(quote["worst"])
            return (plan["limits"] == self.p["limits"] and plan["goal"] == self.d.owner["goal"]
                    and quote["display"] == digest([self.s["frozen"], card, attempt, plan, worst])
                    and all(segment.get("available", worst + 1) > worst for segment in report["segments"]))
        except (ValueError, KeyError, TypeError, OSError):
            return False

    def reserve(self, card, request, resource):
        d, s, p = self.d, self.s, self.p
        require("outgoing" not in s, "RECONCILING")
        self.require_action("DISPATCH")
        self.require_action("IMPLEMENT")
        self.require_action("WRITE")
        attempt = request["attempt"]
        quote = p["costs"][card]
        require(natural(quote["attempt"]) == attempt and quote["paid"] is False
                and quote["stage"] == ("IMPLEMENT" if attempt == 1 else "REWORK"), "SCOPE")
        plan = self.resolve(None, quote["estimate"])
        require(plan["limits"] == p["limits"] and plan["goal"] == d.owner["goal"]
                and quote["display"] == digest([s["frozen"], card, attempt, plan, quote["worst"]]), "STALE")
        operation = digest([s["bound"], card, attempt, "DISPATCH", resource])
        self.spending = dict(card=card, attempt=attempt, operation=operation)
        history = self.domain("DISPATCH", digest(resource), self.card_id([card]))
        with self.store._tx() as tx:
            token = self.config(tx, history)
            checked(budget.budgetDecision(tx, history=history, expected=token, observed=self.quota(history)))
            self.capability(tx, history, token, d.read(s["providerRef"])["selected"])
            self.rule_observation = self.restrictions(dict(opId=operation, action="DISPATCH",
                                                           target=resource, request=request), [card])
            checked(rules.evaluateRestrictions(tx, journal=self.doc, expected=s["rules"],
                                                observation=self.rule_observation))
        report = self.report()
        require(all(section.get("available", quote["worst"] + 1) > natural(quote["worst"])
                    for section in report["segments"]), "HARD_LIMIT")
        forecast = self.estimate(history, quote["estimate"])
        intent = self.original("EW12.CostIntent", dict(forecast=forecast, operation=operation, attempt=attempt,
            worst=quote["worst"], stage=quote["stage"], paid=False), retain=True)
        self.spending.update(config=token, forecast=forecast, intent=intent)
        self.fence("DISPATCH", [card])
        s["outgoing"] = self.spending
        d.save()
        d.guard()
        reply = round_cost.reserveCost(self.store, history=history, forecast=forecast, intent=intent,
                                       observed=self.quota(history), authorize=self.authorize)
        if not reply["refs"] and reply["reason"] in ("HARD_LIMIT", "REFORECAST", "UNPROVEN_BOUND"):
            s.pop("outgoing")
            self.publish(roll=True)
            d.save()
        checked(reply)
        require(reply["reason"] == "RESERVED", "REPLAY")
        self.spending["reservation"] = reply
        self.publish(roll=True)
        d.save()

    def close_cost(self, card):
        row = self.s["cards"][card]
        cost = row["cost"]
        operation = cost["operation"]
        proof = self.p["receipts"].get(operation)
        require(proof and self.resolve(None, proof)["reservation"] == cost["reservation"]["refs"][0],
                "RECONCILING")
        self.require_action("CLOSE")
        reply = round_cost.settleCost(self.store, reservation=cost["reservation"]["refs"][0],
                                      receipt=proof, history=self.history, authorize=self.authorize)
        require(reply["refs"], reply["reason"])
        self.publish(roll=True)
        if reply["result"] == "OK":
            row["costClosed"] = checked(reply)
        self.d.save()
        checked(reply)

    def confirm_delivery(self, row, event):
        operation = row["cost"]["operation"]
        receipt = self.p["deliveries"][operation]
        require(receipt == dict(source="app.subAgentActivity", session=self.d.actor, operation=operation,
                                assignment=row["assignment"], state="COMPLETED", thread=event["thread"]),
                "RECONCILING")

    def revisions(self):
        changed = False
        saved = self.s.setdefault("revisions", {})
        require(saved.keys() <= {digest(r) for r in self.p["revisions"]}, "STALE")
        for row in self.p["revisions"]:
            if digest(row) in saved:
                continue
            h = self.domain(row["action"], row["target"], row["scopes"].get("CARD"))
            reply = config_history.recordRevision(self.store, row["request"], history=h, **self.positions())
            require(reply["refs"] and (reply["result"] == "OK" or reply["reason"] == "CONFLICT_PENDING"),
                    reply["reason"])
            saved[digest(row)] = reply["refs"][0]
            changed = True
            self.d.save()
        return changed

    def refresh(self):
        s, p = self.s, self.p
        require(s["requirements"] == p["requirements"] and p.get("event") is None and
                s["limits"] == p["limits"] and ("decisions" not in s or s["decisions"] == p["decisions"]),
                "STALE")
        updated = self.revisions()
        with self.store._tx() as tx:
            require(self.config(tx, self.history) == s["config"], "STALE")
        if s["estimate"] != p["estimate"]:
            plan = self.resolve(None, p["estimate"])
            require(plan.get("previous") == s["forecast"] and p["estimate"] in p["notified"], "STALE")
            s["forecast"] = self.estimate(self.history, p["estimate"])
            s["estimate"] = p["estimate"]
            updated = True
        if updated:
            self.publish(roll=True)
            self.d.save()

    def recover(self):
        """Only re-publish the exact original intent or finish its missing projection.

        An unresolved outbound request never yields another intent. The parent
        must already hold the original App delivery before collection can resume.
        """
        s, d = self.s, self.d
        head = self.store.get("control", ["EW12", "I04", "head", d.run])
        require(head, "MISSING")
        if not self.store.get("evidence", ["EW12", "I04", "completed", head["ref"]["key"]]):
            checked(journal.projectView(self.store, journal=self.doc, recover=True, expected=head["ref"]))
        if s.get("journal") != head["ref"]:
            s["journal"] = head["ref"]
            d.save()
        if "binding" not in s:
            return dict(state="RECOVERED", journal=s["journal"], next="prepare")
        report = self.report()
        pages = self.store.get("evidence", ["EW12", "I04", "intent", s["journal"]["key"]])
        if pages["status"]["cost"]["latest"] != report["events"][-1]:
            self.publish(roll=True)
            d.save()
        self.refresh()
        if "pendingApproval" in s:
            return d.complete_admission()
        self.verify_components()
        if "outgoing" in s:
            cost = s["outgoing"]
            op = cost["operation"]
            result = d.query(cost["card"])
            receipt = self.p["deliveries"].get(op)
            if result["state"] != "SENT" or not receipt:
                return dict(state="RECONCILING", original=result, cost=report, next="QUERY")
            require(receipt["source"] == "app.subAgentActivity" and receipt["operation"] == op
                    and receipt["session"] == d.actor and receipt["state"] in ("STARTED", "COMPLETED")
                    and receipt["assignment"] == cost["assignment"]
                    and self.store.get("evidence", ["EW11.assignment", op]) == cost["assignment"]
                    and self.store.get("evidence", ["EW11.sent", op])["sentRef"] == result["operationRef"],
                    "STALE")
            row = dict(cost=cost, assignment=cost["assignment"], target=cost["target"],
                       attempt=cost["attempt"], at=cost["at"])
            prior = s["cards"].get(cost["card"])
            if prior:
                row["authorThread"] = d.read(prior["original"])["thread"]
                require(receipt["thread"] == row["authorThread"], "STALE")
            s["cards"][cost["card"]] = row
            s.pop("outgoing")
            d.save()
            return dict(state="IN_FLIGHT", original=result, next="collect")
        for name, row in s["cards"].items():
            if row.get("settled") and not row.get("costClosed"):
                self.close_cost(name)
        return d.status()

    def check_before_collection(self, card):
        row = self.s["cards"][card]
        refs = [*self.d.resources([card]), self.s["admissionRef"], self.s["baseRef"], row["assignment"]]
        self.d.pair("READ", refs, [card])
