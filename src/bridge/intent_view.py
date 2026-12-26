"""Pure EW12/I09 projection over checked requirements, host events and I28 rows."""
from datetime import datetime
import re

from core.clarify import answer, resolveDecisions
from core.store import digest, ident, natural, require


def _text(value):
    require(type(value) is str and value and value.strip() == value, "SCHEMA")
    return value


def _ids(values):
    require(type(values) is list and len({ident(v) for v in values}) == len(values), "SCHEMA")
    return values


def _date(value):
    require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value), "CLOCK")
    datetime.fromisoformat(value)
    return value[:19], value[20:-1].rstrip("0")


def checkExpiry(fields, at):
    now = _date(at)
    for field in fields:
        if "until" in field:
            require(now < _date(field["until"]), "STALE")


def _definition(f, text, ctx):
    keys = {"requirement", "field", "version", "prompt", "impact", "mode", "span", "choices"}
    require(type(f) is dict and keys <= f.keys() <= keys | {"when", "depends", "until", "settings"},
            "SCHEMA")
    span = f["span"]
    require(type(span) is dict and span.keys() == {"start", "end", "text"}, "SCHEMA")
    start, end = natural(span["start"]), natural(span["end"])
    require(start < end <= len(text) and text[start:end] == _text(span["text"]), "SCOPE")
    ident(f["version"])
    _text(f["prompt"])
    require(_ids(f["impact"]), "SCOPE")
    _ids(f.get("settings", []))
    _ids(f.get("depends", []))
    require(type(f.get("when", {})) is dict and f["mode"] in ("QUESTION", "FACT", "RESTRICT"),
            "SCHEMA")
    choices = f["choices"]
    require(type(choices) is list and choices, "SCHEMA")
    for c in choices:
        require(type(c) is dict and c.keys() ==
                {"value", "scope", "meaning", "allow", "deny", "exception"}, "SCHEMA")
        require(c["scope"] in ctx["scopes"] and c["scope"] in
                ("PRODUCT", "USER", "PROJECT", "PHASE", "ROUND", "CARD"), "SCOPE")
        ident(c["value"])
        _text(c["exception"])
        require(_text(c["allow"]) != _text(c["deny"]), "CONFLICT")
        require(re.search("[一-鿿]", _text(c["meaning"])), "SCHEMA")
    require(len({(c["meaning"], c["scope"]) for c in choices}) == len(choices), "CONFLICT")
    core = {k: f[k] for k in ("requirement", "field", "impact", "depends", "when") if k in f}
    core["choices"] = _ids([c["value"] for c in choices])
    if f["mode"] != "QUESTION":
        require(len(choices) == 1 and not f.get("when") and not f.get("depends")
                and not f.get("settings"), "SCOPE")
        core["fact"] = choices[0]["value"]
    else:
        require(len(choices) >= 2, "SCHEMA")
    return core


def _render(binding, draft, items, pending):
    # Include the exact structured evidence, even where two interpretations
    # happen to have the same human-readable wording.
    lines = [f"项目 {binding['project']}，轮次 {binding['scopes']['ROUND']}，对象 {binding['target']}。",
             f"解释版本 {draft['engine']}。规则确认不授予实施权限。"]
    for item in items:
        q = item["question"]
        stage = {"NA": "不适用", "FACT": "已核实", "ANSWERED": "已答复",
                 "BLOCKED": "本次待答" if item["key"] in pending else "等待前置答复"}[item["status"]]
        if q["mode"] == "RESTRICT":
            stage = "立即限制"
        lines.append(f"{stage}，原句「{q['span']['text']}」  {q['prompt']}  影响 {', '.join(q['impact'])}。")
        for row in q["candidates"]:
            lines.append(f"依据 {row['ownerScope']} {row['scopeId']} 的 {row['key']} = {row['value']}，"
                         f"自 {row['from']} 至 {row.get('until', '范围结束或被替代')}。")
        for link in q.get("references", []):
            upper = link["upper"]
            lines.append(f"{link['ownerScope']} {link['scopeId']} 的 {link['key']} "
                         f"引用 {upper['scope']} {upper['scopeId']} 的 {upper['key']}。")
        for c in q["choices"]:
            lines.append(f"{c['value']}（{c['scope']}）{c['meaning']}。允许「{c['allow']}」，"
                         f"拒绝「{c['deny']}」。例外 {c['exception']}。")
        selected = item.get("answer", {}).get("value", "不适用" if item["status"] == "NA" else "待明确")
        lines.append(f"当前结论 {selected}，有效至 {q.get('until', '范围结束或被替代')}。")
    lines.append("依据摘要 " + digest([binding, draft, items]))
    return "\n".join(lines)


def projectQuestions(*, draft, quote, ctx, candidates, prior, event, eventRef, evidence, pendingSettings):
    """Fold only an exact answer to a currently answerable question.

    The existing core owns dependency order, conditional applicability and
    answer readiness. Question identity additionally includes the authored
    alternatives, source span, scope, candidate versions and parent answers.
    """
    require(type(draft) is dict and draft.keys() == {"quote", "engine", "fields"}, "SCHEMA")
    ident(draft["engine"])
    fields = draft["fields"]
    require(type(fields) is list and fields, "MISSING")
    core = [_definition(f, quote["text"], ctx) for f in fields]
    checkExpiry(fields, ctx["at"])
    defs = {f["requirement"] + "." + f["field"]: f for f in fields}
    require(len(defs) == len(fields), "CONFLICT")
    for f in fields:
        for k, value in f.get("when", {}).items():
            require(k in defs and any(c["value"] == value for c in defs[k]["choices"]), "SCOPE")
    project = ctx["scopes"]["PROJECT"]
    binding = dict(project=project, **{k: v for k, v in ctx.items() if k != "at"})
    task = dict(goal=quote["text"])
    ordered = resolveDecisions(task, project, core, [])["items"]
    previous = {i["key"]: i for i in prior.get("items", [])}
    updates = {}
    if event and event["type"] == "ANSWERS":
        for row in event["answers"]:
            require(type(row) is dict and row.keys() == {"question", "value"}, "SCHEMA")
            token = digest(row["question"])
            require(token not in updates, "CONFLICT")
            updates[token] = ident(row["value"])
    items, history, values, refs = {}, [], {}, {}
    for item in ordered:
        k, ds = item["key"], item["depends"]
        f = defs[k]
        parents = {p: values[p] for p in ds if p in values}
        rows = [row for row in candidates if row["key"] in f.get("settings", [])]
        sources = [row for row in rows if "value" in row]
        references = [row for row in rows if "upper" in row]
        require(set(f.get("settings", [])) == {row["key"] for row in sources}, "MISSING")
        q = dict(f, key=k, quote=draft["quote"], engine=draft["engine"], binding=binding,
                 parents={p: refs[p] for p in parents}, candidates=sources)
        if references:
            q["references"] = references
        qr = evidence("IntentQuestion", q)
        out = items[k] = dict(key=k, questionRef=qr, question=q, depends=ds)
        old = previous.get(k, {})
        if old.get("questionRef") != qr:
            old = {}
        response = old.get("answer")
        if f["mode"] != "QUESTION":
            value = f["choices"][0]["value"]
            response = dict(question=qr, value=value, revision=1, message=draft["quote"])
        elif digest(qr) in updates:
            require(old.get("status") == "ANSWERED" or k in prior["frontier"]["unresolved"], "SCOPE")
            value = updates.pop(digest(qr))
            require(value in [c["value"] for c in f["choices"]], "SCOPE")
            response = dict(question=qr, value=value, revision=(response or {}).get("revision", 0) + 1,
                            message=event["message"], decision=eventRef)
        if response:
            require(response["question"] == qr and len(parents) == len(ds), "STALE")
            value = response["value"]
            selected = next(c for c in f["choices"] if c["value"] == value)
            scope = selected["scope"]
            response = dict(response, scope=scope, scopeId=ctx["scopes"][scope], choice=selected)
            values[k] = answer(project, k, value, parents, revision=response["revision"])
            if f["mode"] == "QUESTION":
                history.append(values[k])
            refs[k] = evidence("IntentAnswer", response)
            out.update(answer=response, answerRef=refs[k])
        out["scenarios"] = [evidence("IntentScenario", dict(question=qr, choice=c)) for c in f["choices"]]
    require(not updates, "STALE")
    result = resolveDecisions(task, project, core, history)
    for row in result["items"]:
        k = row["key"]
        require((row["status"] in ("FACT", "ANSWERED")) == (k in refs), "STALE")
        items[k]["status"] = row["status"]
    ordered = list(items.values())
    pending = result["unresolved"]
    rendering = _render(binding, draft, ordered, pending)
    frontier = dict(quote=draft["quote"], questions=[i["questionRef"] for i in ordered],
                    answers=list(refs.values()), rendering=digest(rendering),
                    scenarios=[s for i in ordered for s in i["scenarios"]], unresolved=pending)
    immediate = [k for k, f in defs.items() if f["mode"] == "RESTRICT"]
    held = {x for i in ordered if i["status"] == "BLOCKED" for x in i["question"]["impact"]}
    groups = {}
    for k in pending:
        groups.setdefault(tuple(items[k]["depends"]), []).append(k)
    # Uncovered I28 conflicts require a scoped question before confirmation.
    # Even a confirmed answer needs a separate settings reconciliation.
    covered = {row["key"] for i in ordered if i["status"] != "NA" for row in i["question"]["candidates"]}
    pending.extend(sorted(set(pendingSettings) - covered))
    held.update(pendingSettings)
    view = dict(binding=binding, quote=quote, frontier=frontier, items=ordered, immediate=immediate,
                groups=list(groups.values()), rendering=rendering, configPending=bool(pendingSettings))
    if event and event["type"] == "CONFIRM_RULES":
        previous_frontier = prior["frontier"]
        require(not pending and previous_frontier["unresolved"] == ["confirm"] and
                previous_frontier["rendering"] == event["rendering"] == frontier["rendering"], "STALE")
        frontier["confirmed"] = eventRef
        view["confirmation"] = event
    elif not pending and not event and prior.get("frontier", {}).get("rendering") == frontier["rendering"]:
        if "confirmation" in prior:
            frontier["confirmed"] = prior["frontier"]["confirmed"]
            view["confirmation"] = prior["confirmation"]
    needsConfirmation = any(i["status"] == "ANSWERED" or
                            i.get("answer", {}).get("scope") in ("PRODUCT", "PROJECT", "USER")
                            for i in ordered)
    if needsConfirmation and not pending and "confirmed" not in frontier:
        pending.append("confirm")
        held.update(x for i in ordered if i["status"] == "ANSWERED" for x in i["question"]["impact"])
    view["held"] = sorted(held)
    return view
