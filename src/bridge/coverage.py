"""A07. Compile a proposal against an independently sourced, versioned catalogue.

read verifies current project access and upstream provenance. read_oracle is the
controller's separate immutable review registry (never a project-supplied file).
It authenticates the reviewer, scope, observations and any decisions to defer.
A Plan is review input only. No approval, execution or resource acquisition here.
"""
from collections import defaultdict
from datetime import datetime, timezone
from graphlib import TopologicalSorter

from bridge.assurance import classify
from bridge.host import summarize, _time
from bridge.project import readSnapshot
from bridge.protocol import (FLOORS, LEVELS, _fields, _hash, make_ref, parse_envelope,
                             validate_ref, verify_ref)
from bridge.providers import release_lock
from core import graph
from core.cards import compileCards, _plan
from core.contracts import indexContracts
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, ident, require
from core.trace import file_id


def _fetch(ref, kind, project, read):
    validate_ref(ref, kind, project_ref=project)
    body = strict_loads(canonical(read(ref)))
    require(type(body) is dict and digest(body) == ref["digest"], "STALE")
    return body


def _inputs(env, read, read_oracle):
    require(env["scope"] == "project" and env["action"] == "compilePlan", "SCOPE")
    project = env["projectRef"]
    require(len(env["inputs"]) == 5, "SCHEMA")
    base, method, goal, catalog, request = env["inputs"]
    oracle = _fetch(catalog, "Oracle", project, read_oracle)
    _fields(oracle, "reviewer baseRef providerRef goalHash total pages interfaces consumers "
                    "edges joins excluded js py".split())
    require(ident(oracle["reviewer"]) != env["actor"], "SCOPE")
    require(oracle["baseRef"] == base and oracle["providerRef"] == method
            and oracle["goalHash"] == goal["digest"], "STALE")
    goal_body = _fetch(goal, "Goal", project, read)
    _fields(goal_body, ("text", "requirements"))
    _plan(goal_body["text"])
    for key, value in goal_body["requirements"].items():
        ident(key)
        _plan(value)
    proposal = _fetch(request, "Request", project, read)
    _fields(proposal, ("cards", "edges", "excluded"))
    require(proposal["edges"] == oracle["edges"] and proposal["excluded"] == oracle["excluded"],
            "MISSING")
    body = _fetch(base, "Baseline", project, read)
    require(body["completeness"] == "complete", "MISSING")
    ws = body["workspace"]
    verify_ref(project, "Project", body["projectId"], {"root": ws["root"]})
    host = _fetch(body["hostRef"], "HostFacts", project, read)
    require(host["root"] == ws["root"] and host["byLevel"] == summarize(host["capabilities"])
            and _time(host["validUntil"]) > datetime.now(timezone.utc), "STALE")
    snapshot = readSnapshot(ws["snapshotRef"], read, project_ref=project)
    require(ws["tree"] == digest([[f["path"], f["digest"]] for f in snapshot["files"]]), "STALE")
    _hash(ws["changes"])

    provider = _fetch(method, "ProviderPlan", project, read)
    lock = release_lock()
    verify_ref(provider["lockRef"], "Lock", "release", lock, project_ref=project)
    cap = _fetch(provider["capability"], "Capability", project, read)
    route = lock["routes"][provider["requested"]]
    by_id = {c["id"]: c for c in lock["components"]}
    choice = by_id[route["selected"]]
    require(cap["state"] == "PROVED" and cap["conflict"] is False
            and cap["requested"] == provider["requested"] and provider["conflict"] is False
            and all(cap[k] == v for k, v in route.items())
            and provider["acquisition"] in ("offline", "https", "cache")
            and provider["selected"] == choice["id"] and provider["version"] == choice["version"]
            and provider["artifactHash"] == choice["artifactHash"], "STALE")
    pending, checked = [choice["id"]], set()
    while pending:
        name = pending.pop()
        if name not in checked:
            require(cap["artifacts"][name] == by_id[name]["artifactHash"], "STALE")
            checked.add(name)
            pending.extend(by_id[name]["requires"])
    return oracle, proposal, goal_body["requirements"], snapshot, host["byLevel"]


def _catalogue(oracle):
    rows = {}
    pages = oracle["pages"]
    require(type(pages) is list and pages and type(oracle["total"]) is int, "MISSING")
    for i, page in enumerate(pages):
        _fields(page, ("offset", "items", "final"))
        items = page["items"]
        require(type(page["offset"]) is int and page["offset"] == len(rows)
                and page["final"] is (i == len(pages)-1)
                and type(items) is dict and items and rows.keys().isdisjoint(items), "MISSING")
        rows.update(items)
    require(len(rows) == oracle["total"], "MISSING")
    return rows


def _validate(oracle, proposal, requirements, project, read):
    rows = _catalogue(oracle)
    cards = proposal["cards"]
    require(cards.keys() == rows.keys(), "MISSING")
    consumers, parents = defaultdict(set), defaultdict(set)
    common = "requirement interface version entry reads writes resources risks acceptance".split()
    for k, c in cards.items():
        ident(k)
        row = rows[k]
        _fields(c, common + ["owner", "rollback", "depends"])
        _fields(row, common + ["layer", "floors", "origin", "receiptBatchId"])
        require(all(c[name] == row[name] for name in common), "MISSING")
        _fields(row["floors"], FLOORS[1:])
        require(type(row["layer"]) is int and row["layer"] > 0, "SCHEMA")
        require(ident(c["owner"]) != oracle["reviewer"], "SCOPE")
        ident(row["origin"])
        ident(row["receiptBatchId"])
        _plan(c["rollback"])
        _fields(c["acceptance"], ("positive", "negative", "integration", "argv"))
        for group in c["acceptance"].values():
            require(type(group) is list and group, "MISSING")
            for item in group:
                _plan(item)
        for name in ("reads", "writes", "resources", "risks", "depends"):
            require(type(c[name]) is list and len(c[name]) == len(set(c[name])), "SCHEMA")
        require(c["writes"], "MISSING")
        for path in c["reads"] + c["writes"]:
            safe_relative(path)
            require(path.split("/")[0].lower() != ".git", "SCOPE")
        for r in c["resources"]:
            _hash(r)
        api = ident(c["interface"])
        require(c["version"] == oracle["interfaces"][api]["version"], "STALE")
        consumers[api].add(ident(c["entry"]))
    require({c["requirement"] for c in cards.values()} == requirements.keys(), "MISSING")
    require(consumers.keys() == oracle["interfaces"].keys() == oracle["consumers"].keys(), "MISSING")
    for api, spec in oracle["interfaces"].items():
        _fields(spec, "module version input output permission commit reject recovery".split())
        ident(spec["module"])
        for value in spec.values():
            _plan(value)
        require(sorted(consumers[api]) == oracle["consumers"][api], "MISSING")
    business = defaultdict(set)
    require(type(oracle["edges"]) is list, "SCHEMA")
    for edge in oracle["edges"]:
        _fields(edge, "from to kind output entry invalidate acceptance".split())
        a, b = edge["from"], edge["to"]
        require(a in cards and b in cards and a not in parents[b], "CONFLICT")
        require(edge["entry"] == cards[b]["entry"]
                and edge["acceptance"] in cards[b]["acceptance"]["integration"], "MISSING")
        _plan(edge["output"])
        _plan(edge["invalidate"])
        parents[b].add(a)
        if edge["kind"] != "RESOURCE":
            business[b].add(a)
    require(all(set(c["depends"]) == parents[k] for k, c in cards.items()), "MISSING")
    require({k: sorted(v) for k, v in business.items() if len(v) > 1} == oracle["joins"], "MISSING")
    # In a finite DAG a unique sink is reachable from every active vertex.
    # Resource serialization and deferred work cannot provide business delivery.
    active = cards.keys() - proposal["excluded"].keys()
    sources = {p for k in active for p in business[k] if p in active}
    require(len(active - sources) == 1, "MISSING")
    for k, reason in proposal["excluded"].items():
        _fields(reason, ("reason", "scope", "approvalRef"))
        require(k in cards, "MISSING")
        _plan(reason["reason"])
        _plan(reason["scope"])
        approval = _fetch(reason["approvalRef"], "Approval", project, read)
        require(approval["card"] == k and approval["scope"] == reason["scope"]
                and approval["reason"] == reason["reason"], "SCOPE")
    return rows


def _schedule(oracle, cards, requirements, snapshot):
    """Adapt authenticated A1 facts into ephemeral C records. No C store mutation."""
    records, nodes, links, versions, users, tasks = {}, {}, [], [], [], []

    def ref(kind, key, body):
        value = dict(kind=kind, key=key, version="1.0.0", digest=digest(body))
        records[digest(value)] = body
        return value

    def resolve(value):
        return records[digest(value)]

    def node(kind, key, source):
        name = key if kind == "task" else digest([kind, key])
        item = dict(kind=kind, key=name, sourceRef=ref("Node", name, source))
        require(nodes.setdefault(name, item) == item, "CONFLICT")
        return name

    def link(a, b):
        proof = {"from": a, "to": b, "kind": "CONTRACT", "condition": "current"}
        links.append(dict(proof, consumer=b, evidenceRef=ref("Edge", digest(proof), proof)))

    contracts = {}
    for api, spec in oracle["interfaces"].items():
        module = node("module", spec["module"], spec["module"])
        name = node("interface", api, spec)
        link(module, name)
        version = dict(key=name, version=spec["version"], owner=module,
                       schemaRef=ref("Schema", name, dict(input=spec["input"], output=spec["output"])),
                       effectRef=ref("Effect", name, dict(permission=spec["permission"],
                                     commit=spec["commit"], recheck="before-effect")),
                       failureRef=ref("Failure", name, dict(reject=spec["reject"], recovery=spec["recovery"])))
        versions.append(version)
        contracts[api] = ref("Contract", name, version)
        for entry in oracle["consumers"][api]:
            target = node("consumer", entry, entry)
            link(name, target)
            sample = dict(consumer=target, contract=digest(version), request=spec["input"],
                          expected=spec["output"], rejected=spec["reject"])
            users.append(dict(contractRef=contracts[api], entry=target, acceptedVersions=[spec["version"]],
                              sampleRef=ref("Sample", digest([name, target]), sample)))
    for k, c in cards.items():
        task = node("task", k, c)
        req = node("requirement", c["requirement"], requirements[c["requirement"]])
        target = node("consumer", c["entry"], c["entry"])
        link(req, task)
        link(task, target)
        accept = dict(c["acceptance"], card=k, target=target, entry=c["entry"])
        tasks.append(dict(key=k, requirementRefs=[nodes[req]["sourceRef"]],
                          contractRefs=[contracts[c["interface"]]], target=target, duration=1,
                          acceptRef=ref("Acceptance", k, accept),
                          rollbackRef=ref("Rollback", k, dict(card=k, procedure=c["rollback"])),
                          **{f: c[f] for f in ("reads", "writes", "resources", "owner", "entry", "depends")}))
    trace = dict(nodes=list(nodes.values()), edges=links, orphans=[])
    indexed = indexContracts(snapshot, trace, versions, users, resolve)
    compiled = compileCards(trace, indexed, tasks, resolve)
    edges = []
    for edge in oracle["edges"]:
        edges.append({"from": edge["from"], "to": edge["to"], "kind": edge["kind"],
                      "consumer": edge["to"], "condition": digest(edge),
                      "evidenceRef": ref("Edge", digest(edge), edge)})
    # I14 verifies file identity and coverage before calling manual. An unchanged
    # producer needs no implementation card. Its unchanged consumers need none
    # either. Never waive an unaccounted consumer of a modified producer.
    paths = {p.upper() for c in cards.values() for p in c["writes"]}
    written = {file_id(f["path"]) for f in snapshot["files"] if f["path"].upper() in paths}

    def unchanged_source(finding):
        return finding.get("kind") == "STATIC" and finding["from"] not in written

    result = graph.buildSchedule(compiled, oracle["js"], oracle["py"], business=edges,
                                 baseline=snapshot, manual=unchanged_source,
                                 verify_edge=lambda e: digest(resolve(e["evidenceRef"])) == e["condition"])
    # I14 discovers static imports and orders path conflicts. Neither a lease
    # nor an indirect ordering proves that a consumer inherits its input.
    transfers = {(e["from"], e["to"]) for e in edges if e["kind"] != "RESOURCE"}
    for edge in result["edges"]:
        if edge["kind"] == "STATIC":
            require((edge["from"], edge["to"]) in transfers, "MISSING")
    for earlier, later in {tuple(pair["order"]) for pair in result["conflicts"]}:
        if (earlier, later) in transfers:
            continue
        for path in cards[earlier]["writes"]:
            source = path.upper() + "/"
            for name in cards[later]["reads"]:
                target = name.upper() + "/"
                require(not (source.startswith(target) or target.startswith(source)), "MISSING")
    return result


def _highest(levels):
    require(all(x in (*LEVELS, "UNKNOWN") for x in levels), "SCHEMA")
    return "UNKNOWN" if "UNKNOWN" in levels else max(levels, key=LEVELS.index)


def _constraints(rows, edges):
    # Grouping by original effect prevents a split or a rename from erasing
    # a restriction. Propagate to a fixed point even across interleaved splits.
    groups, children = defaultdict(list), defaultdict(set)
    for k, row in rows.items():
        groups[row["origin"]].append(row)
    for edge in edges:
        if edge["kind"] != "RESOURCE":
            a, b = rows[edge["from"]]["origin"], rows[edge["to"]]["origin"]
            children[a].add(b)
    table = {}
    for origin, group in groups.items():
        risks = sorted({risk for row in group for risk in row["risks"]})
        limits = {f: _highest([row["floors"][f] for row in group]) for f in FLOORS[1:]}
        limits["riskFloor"] = _highest([classify(row["risks"]) for row in group])
        table[origin] = dict(limits, risks=risks, origin=origin, requiredLevel=_highest(list(limits.values())))
    pending = list(groups)
    while pending:
        source = pending.pop()
        for key in children[source]:
            row = table[key]
            row["inputFloor"] = _highest([row["inputFloor"], table[source]["requiredLevel"]])
            required = _highest([row[f] for f in FLOORS])
            if required != row["requiredLevel"]:
                row["requiredLevel"] = required
                pending.append(key)
    return {k: table[row["origin"]] for k, row in rows.items()}


def _path_order(left, right):
    """Match I14's case-insensitive write / read-or-write ancestor conflicts."""
    for writer, peer in ((left, right), (right, left)):
        for path in writer["writes"]:
            a = path.upper() + "/"
            for other in peer["writes"] + peer["reads"]:
                b = other.upper() + "/"
                if a.startswith(b) or b.startswith(a):
                    return True
    return False


def _execution_parents(cards, edges):
    """Keep the entire approved graph, but don't import a mere mutex as a Delta.

    I14 serializes shared locks *and* overlapping files. Even a locally pure
    lock edge can be the only path ordering two other conflicting writers.
    Remove it only while every such order still has a path in the signed graph.
    """
    removable = []
    for edge in edges:
        if edge["kind"] != "RESOURCE":
            continue
        a, b = edge["from"], edge["to"]
        before, after = cards[a], cards[b]
        if (a in after["conflicts"] and not set(before["resources"]).isdisjoint(after["resources"])
                and not _path_order(before, after)):
            removable.append((a, b))
    if not removable:
        return
    order = sorted(cards, key=lambda k: (cards[k]["layer"], k))
    parents = {k: set(c["depends"]) for k, c in cards.items()}
    # Direct overlaps were excluded above. Only transitive path orders need
    # checking after each prospective deletion.
    required = {k: {p for p in row["conflicts"] if cards[p]["layer"] < row["layer"]
                    and p not in parents[k] and _path_order(cards[p], row)} for k, row in cards.items()}

    def ordered():
        ancestors = {}
        for k in order:
            seen = parents[k].copy()
            for source in parents[k]:
                seen.update(ancestors[source])
            if not required[k] <= seen:
                return False
            ancestors[k] = seen
        return True

    check_order = any(required.values())
    for a, b in sorted(removable):
        parents[b].remove(a)
        if check_order and not ordered():
            parents[b].add(a)
    for k, row in cards.items():
        row["depends"] = [p for p in row["depends"] if p in parents[k]]


def _freeze(oracle, proposal, rows, schedule, host):
    cards, batches, resources = {}, defaultdict(list), defaultdict(list)
    floors = _constraints(rows, oracle["edges"])
    conflicts = defaultdict(set)
    for pair in schedule["conflicts"]:
        a, b = pair["left"], pair["right"]
        conflicts[a].add(b)
        conflicts[b].add(a)
    for layer in schedule["batches"]:
        for k in layer["cards"]:
            row, c = rows[k], proposal["cards"][k]
            require(row["layer"] == layer["index"]+1, "CONFLICT")
            required = floors[k]["requiredLevel"]
            batch = row["receiptBatchId"]
            batches[batch].append(k)
            for resource in c["resources"]:
                resources[resource].append(k)
            cards[k] = dict({f: v for f, v in c.items() if f != "acceptance"},
                            layer=row["layer"], receiptBatchId=batch, actionId=k,
                            conflicts=sorted(conflicts[k]), support=host.get(required, "UNKNOWN"))
    deps = defaultdict(set)
    for batch, members in batches.items():
        require(len({floors[k]["requiredLevel"] for k in members}) == 1, "CONFLICT")
        for k in members:
            deps[batch].update(cards[p]["receiptBatchId"] for p in cards[k]["depends"])
    TopologicalSorter(deps).prepare()  # A joint receipt cannot wait on itself.
    _execution_parents(cards, oracle["edges"])
    return cards, floors, {b: sorted(v) for b, v in batches.items()}, {r: sorted(v) for r, v in resources.items()}


def compilePlan(env, *, read, emit, read_oracle):
    """Project inputs in order: Baseline, ProviderPlan, Goal, Oracle, Request."""
    try:
        env = parse_envelope(canonical(env))
        project = env["projectRef"]
        oracle, request, requirements, snapshot, host = _inputs(env, read, read_oracle)
        rows = _validate(oracle, request, requirements, project, read)
        schedule = _schedule(oracle, request["cards"], requirements, snapshot)
        cards, floors, batches, resources = _freeze(oracle, request, rows, schedule, host)
        base, method, goal, catalog, _ = env["inputs"]
        plan = dict(baseRef=base, providerRef=method, goalHash=goal["digest"], policyHash=snapshot["policy"],
                    requirements=requirements, interfaces=oracle["interfaces"], consumers=oracle["consumers"],
                    cards=cards, edges=sorted(request["edges"], key=lambda e: (e["from"], e["to"])),
                    receiptBatches=batches, resources=resources, actionFloors=floors,
                    obligations={k: dict(c["acceptance"], oracleRef=catalog)
                                 for k, c in request["cards"].items()}, excluded=request["excluded"])
        plan = strict_loads(canonical(plan))
    except KeyError as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError("SCHEMA") from exc
    except ValueError as exc:
        if str(exc) in {"SCHEMA", "MISSING", "STALE", "SCOPE", "CONFLICT", "UNKNOWN", "STOPPED"}:
            raise
        raise ValueError("UNKNOWN" if str(exc) in {"UNAVAILABLE", "TIMEOUT"} else "CONFLICT") from exc
    ref = make_ref("Plan", env["opId"], plan, project_ref=project)
    emit(ref, plan)
    return ref


def _view(plan, *, approved=False):
    layers = defaultdict(list)
    for k, c in plan["cards"].items():
        layers[c["layer"]].append(k)
    edges = plan["edges"]
    if not approved:
        edges = [e for e in edges if e["kind"] != "RESOURCE" or
                 e["from"] in plan["cards"][e["to"]]["depends"]]
    return dict(batches=[dict(cards=sorted(layers[i])) for i in sorted(layers)], edges=edges)


def affected(plan, changed):
    """Transitive impact through consumers, receipt groups and conflicting resources."""
    return _impact(plan, changed, conflicts=True)


def repair_scope(plan, changed):
    """Invalidate receipt groups and directed successors on the approved plan."""
    return _impact(plan, changed, conflicts=False)


def _impact(plan, changed, *, conflicts):
    held = set(changed)
    require(held <= plan["cards"].keys(), "MISSING")
    # An explicit A1 incident/repair hold protects the complete approved graph.
    # Missing live prerequisite evidence is handled separately by I11.
    view = _view(plan, approved=True)
    while held:
        before = len(held)
        held.update(graph.affected(view, held))
        if conflicts:
            for k in tuple(held):
                held.update(plan["cards"][k]["conflicts"])
        for members in plan["receiptBatches"].values():
            if not held.isdisjoint(members):
                held.update(members)
        if len(held) == before:
            break
    return sorted(held)


def ready(plan, verified, *, held=(), busy=()):
    """Pure projection. Callers authenticate proofs, leases and live A03 checks."""
    done, running = set(verified), set(busy)
    require(done | running <= plan["cards"].keys() and done.isdisjoint(running), "CONFLICT")
    for members in plan["receiptBatches"].values():
        require(done.isdisjoint(members) or done.issuperset(members), "MISSING")
    frozen = set(held) | set(plan["excluded"]) | {k for k, c in plan["cards"].items()
                                                if c["support"] != "PROVED"}
    blocked = affected(plan, frozen)
    occupied = {k for active in running for k in plan["cards"][active]["conflicts"]}
    return [k for k in graph.ready(_view(plan), done, held=blocked, busy=running) if k not in occupied]


def compileBound(tx, *, ports, expected=None, capture=None):
    """Freeze a recompiled A07 plan in the caller's I03 transaction, without dispatch."""
    from bridge.obligations import bind
    return bind(tx, ports, expected, capture, mode="freeze")


def readyBound(tx, *, ports, expected, env, capture=None):
    """Revalidate both admissions and actual parent deliveries. No execution right."""
    from bridge.obligations import bind
    return bind(tx, ports, expected, capture, mode="ready", env=env)
