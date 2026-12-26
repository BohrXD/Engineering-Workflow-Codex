"""EW12/I11 stage prerequisites. Read-only in the caller's I03 transaction.

The controller authenticates the complete denominator and current observations.
The independent catalogue mirrors the denominator. Its reference already enters
RoundInput and Frozen. Nothing in this module issues an action or a permission.
"""
from collections import defaultdict
from datetime import datetime
from graphlib import CycleError, TopologicalSorter
import re

from bridge.protocol import _fields, _hash
from core.decode import canonical
from core.store import digest, ident, natural, require


STAGES = ("DISPATCH", "WRITE", "TEST", "REVIEW", "INTEGRATE", "SIGN", "DELIVER")
_AXES = {"METHOD", "RIGHT", "INPUT", "RESOURCE", "ENVIRONMENT", "DEVICE",
         "OUTPUT", "TIME", "COST", "SUPPLY", "DATA"}
_GROUPS = ("positive", "negative", "integration")


def basis(project, context, source, baseline, goal_hash):
    """Stable identity known before plan submission, excluding live observations."""
    return digest([project, context["run"], context["root"], context["scopes"],
                   context["epoch"], context["accountScope"], source["scope"], source["origins"],
                   source["config"], source["combination"], baseline, goal_hash])


def _stamp(value):
    require(type(value) is str and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", value), "SCHEMA")
    return datetime.fromisoformat(value)


def _names(values):
    require(type(values) is list and len({ident(x) for x in values}) == len(values), "CONFLICT")
    return set(values)


def _expected(values):
    require(type(values) is dict and values and any(
        k not in {"status", "state", "result", "pass", "authorized", "ok"}
        and type(v) not in (bool, type(None)) and (type(v) is int or v)
        for k, v in values.items()), "MISSING")


def _definition(row):
    _fields(row, "axis origin target version method expected earliest phase requires ttl renew".split())
    axis = row["axis"]
    require(axis in _AXES and row["phase"] in STAGES, "SCHEMA")
    for key in ("origin", "version", "target", "renew"):
        require(type(row[key]) is str and row[key].strip(), "MISSING")
    earliest = axis if axis in ("DEVICE", "OUTPUT") else "NOW"
    require(row["earliest"] == earliest and natural(row["ttl"]) > 0, "SCOPE")
    if axis == "OUTPUT":
        require(STAGES.index(row["phase"]) >= STAGES.index("TEST"), "SCOPE")
    expected = row["expected"]
    _expected(expected)
    require(row["method"] in ("EXACT", "PREFLIGHT"), "SCHEMA")
    if row["method"] == "PREFLIGHT":
        require(axis == "SUPPLY", "SCOPE")
        _fields(expected, ("release", "rid", "items"))
        _hash(expected["release"])
        _hash(expected["rid"])
        require(type(expected["items"]) is dict and expected["items"], "MISSING")
        for name, item in expected["items"].items():
            require(name.strip(), "SCHEMA")
            _fields(item, ("phase", "method", "expected"))
            ident(item["phase"])
            ident(item["method"])
            _expected(item["expected"])
            if item["method"] == "SHA256":
                _hash(item["expected"]["sha256"])
                natural(item["expected"]["size"])
    return _names(row["requires"])


class ReleaseOrder:
    """Exact feasibility of batch settlement, not a new dispatch order.

    Every card must be collected before its own batch settles, and before
    every batch that consumes its Delta in an early shared observation. A
    conflicting holder retains its lease until the *whole* batch signs off.
    """

    def __init__(self, plan, definitions, uses):
        cards = plan["cards"]
        owner = self.owner = {k: v["receiptBatchId"] for k, v in cards.items()}
        self.batches = frozenset(owner.values())
        targets = {k: {batch} for k, batch in owner.items()}
        for key, row in definitions.items():
            if row["axis"] == "OUTPUT" and row["phase"] in ("TEST", "REVIEW"):
                group = uses[key]
                required = {owner[k] for k in group}
                for k in group:
                    targets[k].update(required)

        # Eliminate dispatch and Delta events: a parent must have settled
        # before every batch that needs this card's output.
        self.fixed = {(owner[p], batch) for k, card in cards.items()
                      for p in card["depends"] for batch in targets[k]}
        rivals = {k: set() for k in cards}
        directions = defaultdict(set)
        for k, card in cards.items():
            for peer in card["conflicts"]:
                a, b = owner[k], owner[peer]
                require(a != b, "CONFLICT")
                # All mutexes between these batches must agree on orientation.
                # Only the conflicting endpoints contribute extra targets.
                rivals[k].add(b)
                rivals[peer].add(a)
                directions[a, b].update((a, t) for t in targets[peer])
                directions[b, a].update((b, t) for t in targets[k])
        self.rivals = rivals
        self.directions = dict(directions)
        # A plain mutex can follow ANY topological ordering. The holder still
        # forces a direction at runtime, even with no OUTPUT in the catalogue.
        self.choices = [(a, b) for a, b in directions if a < b and
                        (len(directions[a, b]) > 1 or len(directions[b, a]) > 1)]

    def possible(self, active=(), completed=()):
        """Try the real outstanding leases plus any proposed new holders."""
        done = {self.owner[k] for k in completed}
        remaining = self.batches - done
        edges = set(self.fixed)
        for k in active:
            owner = self.owner[k]
            if owner in done:
                return False
            for rival in self.rivals[k] - done:
                edges.update(self.directions[owner, rival])

        def live(arcs):
            return frozenset((a, b) for a, b in arcs if a not in done and b not in done)

        choices = [(live(self.directions[a, b]), live(self.directions[b, a]))
                   for a, b in self.choices if a not in done and b not in done]
        return _settlement_order(remaining, live(edges), choices)


def _settlement_order(batches, fixed, choices):
    """Prove a witness or exhaust distinct branches, without enumerating orders."""
    stack, seen = [fixed], set()
    while stack:
        edges = stack.pop()
        if edges in seen:
            continue
        seen.add(edges)
        parents = {batch: set() for batch in sorted(batches)}
        for a, b in edges:
            parents[b].add(a)
        try:
            order = tuple(TopologicalSorter(parents).static_order())
        except CycleError:
            continue
        if not choices:
            return True
        rank = {batch: i for i, batch in enumerate(order)}
        # Reachability for pruning cyclic orientations. Every set of edges
        # within one direction has the same source.
        ancestors = {}
        for batch in order:
            ancestors[batch] = {batch}
            for parent in parents[batch]:
                ancestors[batch].update(ancestors[parent])
        forced, branch = set(), None
        for alternatives in choices:
            if any(all(rank[a] < rank[b] for a, b in side) for side in alternatives):
                continue
            legal = [side for side in alternatives if not any(b in ancestors[a] for a, b in side)]
            if not legal:
                break
            if len(legal) == 1:
                forced.update(legal[0])
            elif branch is None:
                branch = legal
        else:
            if forced:
                stack.append(edges | forced)
            elif branch is not None:
                # This order violated both alternatives. Each branch adds
                # at least one new edge and fixes an entire batch pair.
                stack.extend(edges | side for side in branch)
            else:
                return True
    return False


def _check_output_order(plan, definitions, uses):
    releases = ReleaseOrder(plan, definitions, uses)
    require(releases.possible(), "CONFLICT")
    return releases


def _index(matrix, plan, checks):
    _fields(matrix, ("cards", "definitions"))
    cards, definitions = matrix["cards"], matrix["definitions"]
    require(cards.keys() == plan["cards"].keys() and type(definitions) is dict and definitions,
            "MISSING")
    graph = {ident(k): _definition(v) for k, v in definitions.items()}
    for key, parents in graph.items():
        row = definitions[key]
        for parent in parents:
            need = definitions[parent]
            require(STAGES.index(need["phase"]) <= STAGES.index(row["phase"])
                    and need["earliest"] in ("NOW", row["earliest"]), "SCOPE")
    order = tuple(TopologicalSorter(graph).static_order())
    uses = defaultdict(set)
    for card, index in cards.items():
        fields = ("entry", "version", "interface", "requirement", "receiptBatchId")
        _fields(index, (*fields, "cases"))
        require(all(index[f] == plan["cards"][card][f] for f in fields), "STALE")
        obligation = plan["obligations"][card]
        cases = {name: group for group in _GROUPS for name in obligation[group]}
        require(index["cases"].keys() == cases.keys(), "MISSING")
        for case, item in index["cases"].items():
            _fields(item, ("group", "needs"))
            needs = _names(item["needs"])
            require(item["group"] == cases[case] and needs and needs <= definitions.keys(), "MISSING")
            # An observer program is a real, identifiable prerequisite of every
            # executable case, even if no custom environment or target is needed.
            require(any(definitions[k]["axis"] == "METHOD" and definitions[k]["phase"] == "TEST"
                        and definitions[k]["expected"] == dict(programDigest=checks[card]["programDigest"])
                        for k in needs), "MISSING")
            for k in needs:
                uses[k].add(card)
    for key in reversed(order):
        require(uses[key], "MISSING")
        for parent in graph[key]:
            uses[parent].update(uses[key])
    return order, uses, _check_output_order(plan, definitions, uses)


def _preflight(expected, report, outer, resolve):
    """Each inventory entry needs its own controller-authenticated raw evidence."""
    require(report["rid"] == expected["rid"] and report["release"] == expected["release"], "STALE")
    rows = report["items"]
    require(type(rows) is list and len(rows) == len(expected["items"])
            and {row["identity"] for row in rows} == expected["items"].keys(), "MISSING")
    passed = True
    for row in rows:
        key = row["identity"]
        wanted = expected["items"][key]
        require(all(type(row[k]) is str and row[k].strip() for k in ("state", "reason", "next"))
                and row["phase"] == wanted["phase"], "MISSING")
        proof = resolve(row["evidence"], "Evidence")
        require(all(proof[k] == outer[k] for k in
                    ("source", "basis", "condition", "device", "observedAt", "expires"))
                and proof["rid"] == expected["rid"] and proof["release"] == expected["release"]
                and proof["identity"] == key and proof["phase"] == wanted["phase"]
                and proof["method"] == wanted["method"], "STALE")
        matches = all(canonical(proof["observed"][name]) == canonical(value)
                      for name, value in wanted["expected"].items())
        if not matches or row["state"] != "READY":
            passed = False
    return passed


def _observation(row, key, raw, identity, facts, now, output, resolve):
    _fields(raw, "source basis condition device target observedAt expires kind observed".split())
    require(raw["source"] == "app.controller" and raw["basis"] == identity
            and raw["condition"] == digest([key, row]), "STALE")
    _hash(facts["device"])
    require(raw["device"] == facts["device"], "STALE")
    start, end = _stamp(raw["observedAt"]), _stamp(raw["expires"])
    require(start <= now and start < end and (end-start).total_seconds() <= row["ttl"], "STALE")
    require(now < end, "EXPIRED")
    value, kind = raw["observed"], raw["kind"]
    require(type(value) is dict and value, "MISSING")
    target = None
    if row["earliest"] == "DEVICE":
        target = facts["targets"].get(row["target"])
        if target is None:
            require(kind == "NO_DEVICE", "MISSING")
        else:
            _hash(target)
            require(kind != "NO_DEVICE", "STALE")
    elif row["earliest"] == "OUTPUT":
        target = output
    require(raw["target"] == target, "STALE")
    if kind != "MEASURED":
        require(kind in ("MISSING", "UNKNOWN", "USER", "NO_DEVICE", "FAILED")
                and type(value["reason"]) is str and value["reason"].strip(), "SCHEMA")
        require(kind != "NO_DEVICE" or row["earliest"] == "DEVICE", "SCOPE")
        return kind, value["reason"]
    if row["method"] == "PREFLIGHT":
        passed = _preflight(row["expected"], value, raw, resolve)
    else:
        passed = canonical(row["expected"]) == canonical(value)
    return ("READY", "MATCH") if passed else ("FAILED", "MISMATCH")

class Catalogue:
    """Static denominator from the parent, cross-checked with the independent event."""

    def __init__(self, binding, matrix):
        b = binding
        self.identity = basis(b.tx.project, b.ctx, b.source, b.plan["baseRef"], b.plan["goalHash"])
        ref = b.source["criteria"]
        controller = b.original(ref, "Evidence")
        _fields(controller, ("source", "basis", "criteria"))
        b.verify("VERIFY_PREREQUISITES", ref)
        require(controller["source"] == "app.controller" and controller["basis"] == self.identity
                and canonical(controller["criteria"]) == canonical(matrix), "STALE")
        self.order, self.uses, self.releases = _index(matrix, b.plan, b.checks)
        self.definitions = matrix["definitions"]
        self.review = {key: digest([row, sorted(self.uses[key])])
                       for key, row in self.definitions.items()}

    def inspect(self, facts, resolve, outputs, now, plan):
        """Scan every currently knowable item. A bad observation is local to its users."""
        require(type(facts) is dict and type(facts.get("observations", {})) is dict, "SCHEMA")
        refs = facts.get("observations", {})
        require(refs.keys() <= self.definitions.keys(), "SCOPE")
        blocked = {stage: set() for stage in STAGES}
        rows, investigate = {}, []
        for key in self.order:
            item = self.definitions[key]
            phase, users = item["phase"], self.uses[key]
            parents = sorted(k for k in item["requires"] if rows[k]["state"] != "READY")
            output = {k: outputs.get(k) for k in sorted(users)} if item["earliest"] == "OUTPUT" else {}
            ref = refs.get(key)
            if output and not all(output.values()):
                state, reason = "WAIT", "OUTPUT"
            elif parents:
                state, reason = "WAIT", "PREREQUISITE"
            else:
                try:
                    require(ref, "MISSING")
                    raw = resolve(ref, "Evidence")
                    state, reason = _observation(item, key, raw, self.identity, facts, now,
                                                  digest(output) if output else None, resolve)
                except (KeyError, ValueError, AttributeError, TypeError, OverflowError, OSError) as exc:
                    reason = str(exc)
                    if reason not in ("MISSING", "EXPIRED", "STALE", "REVOKED", "SCOPE", "SCHEMA"):
                        reason = "UNVERIFIED"
                    state = "EXPIRED" if reason == "EXPIRED" else "UNVERIFIED"
                    investigate.append(key)
                    ref = None
            rows[key] = dict(state=state, reason=reason, phase=phase, consumers=sorted(users),
                             requires=parents, evidence=ref, next=item["renew"])
            if state != "READY":
                blocked[phase].update(users)
        # Joint receipts are indivisible. A test-only dependency is irrelevant to
        # preparation and writing, but its business successors cannot start.
        from bridge.obligations import _reopen
        earlier = set()
        for stage in STAGES:
            earlier.update(blocked[stage])
            blocked[stage] = _reopen(plan, earlier)
        pending = blocked["REVIEW"]
        downstream = {e["to"] for e in plan["edges"] if e["kind"] != "RESOURCE" and e["from"] in pending}
        if downstream:
            scope = _reopen(plan, downstream)
            for stage in ("DISPATCH", "WRITE", "TEST"):
                blocked[stage].update(scope)
        return dict(rows=rows, investigate=sorted(investigate),
                    blocked={s: sorted(ids) for s, ids in blocked.items()})


def output_refs(tx, plan, run):
    """Read actual controller deltas. An absent or open attempt has no output."""
    deltas = {}
    for k in plan["cards"]:
        attempt = tx.get("attempt", ["EW11.attempt", run, k])
        if attempt:
            assignment = tx.get("evidence", ["EW11.assignment", attempt["operationId"]])
            if assignment:
                delta = tx.get("delivery", ["EW11.delta", assignment])
                if delta:
                    deltas[k] = delta
    return deltas


def check_stage(conditions, stage, cards):
    """Additional veto only. Never replaces the grant, approval or parent proof."""
    require(stage in STAGES and cards, "SCOPE")
    require(set(cards).isdisjoint(conditions["blocked"][stage]), "PENDING")
