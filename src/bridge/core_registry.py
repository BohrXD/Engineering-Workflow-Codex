"""I32 正式通道只接受 I07 唯一冻结核心。独立试验不进入本模块。

控制器在原 I03 事务借出 assets、inspect，并以 current(tx) 从受信控制区
选取本次 EW12.CoreSelection 引用。archive 是独立授权的原 C 归档。
Journal.authorize 的 READ_CORE 和 VERIFY_CORE 须核实真实来源、主体、
控制区、范围、补丁全集、消费者原件及两份非作者实审。历史、项目、
待验介质和 CLI 均没有选择权。成功只返回可供 I01 登记的载荷与输入。
"""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import sqlite3
from typing import Callable

from bridge.assets import readAsset
from bridge.config_history import resolveAsOf
from bridge.origin import readOrigin
from bridge.patch_lifecycle import readPatch
from bridge.providers import BASE_ARCHIVE, compatibility, selectCompatible
from bridge.registry import validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.store import digest, require
from pack.build import MANIFEST, RUNTIME, SBOM, sha, trusted_lock
from pack.restore import _verified


_DEFS = strict_loads((Path(__file__).resolve().parents[1] /
                      "contracts/core-release.schema.json").read_bytes())["$defs"]


@dataclass(frozen=True)
class CoreContext:
    assets: object
    inspect: Callable
    current: Callable
    archive: Path


def selectedCore():
    """I19/I21 用来核对组合的固定值，不是安装授权。"""
    return compatibility()[0]["core"]


def releaseFacts(archive):
    """从原 C 实物重建父件和运行来源，不调用验收器或外层安装脚本。"""
    matrix, rows = compatibility()
    row = rows["engineering-workflow"]
    core = matrix["core"]
    header = dict(manifest=row["core"]["manifestSHA256"], edition="C", platform=matrix["platform"],
                  sbom=dict(kind="SBOM", key="core.spdx", version="1.0.0",
                            digest="43e4ec83c4f5fc19154ed3b2750fa4369c31c719e5e21bae7da66082c8a7b610"))
    files = _verified(archive, core["archive"], header)
    trusted_lock(files)
    require(sha(files[row["core"]["lockMember"]]) == core["lock"]
            and strict_loads(files[MANIFEST])["version"] == core["version"], "STALE")
    parent = dict(package=BASE_ARCHIVE, material=matrix["releaseLock"], core=core)
    source = dict(archive=core["archive"], manifest=sha(files[MANIFEST]), sbom=sha(files[SBOM]),
                  runtime=digest({k: sha(files[k]) for k in RUNTIME}), license=row["license"])
    return parent, source


def _time(value):
    require(type(value) is str and re.fullmatch(_DEFS["utc"]["pattern"], value), "CLOCK")
    datetime.fromisoformat(value)
    return value[:19], value[20:-1].rstrip("0")


def _check(schema, value):
    if "$ref" in schema:
        return _check(_DEFS[schema["$ref"].rsplit("/", 1)[-1]], value)
    if "enum" in schema:
        require(value in schema["enum"], "SCHEMA")
    elif "const" in schema:
        require(value == schema["const"], "SCHEMA")
    elif schema["type"] == "object":
        require(type(value) is dict and value.keys() == schema["properties"].keys(), "SCHEMA")
        for key, field in schema["properties"].items():
            _check(field, value[key])
    elif schema["type"] == "array":
        require(type(value) is list and schema["minItems"] <= len(value) <= schema.get("maxItems", len(value))
                and len({digest(x) for x in value}) == len(value), "SCHEMA")
        for item in value:
            _check(schema["items"], item)
    elif schema["type"] == "integer":
        require(type(value) is int and value >= schema["minimum"], "SCHEMA")
    else:
        require(type(value) is str and re.fullmatch(schema["pattern"], value), "SCHEMA")


def _copy(value):
    return strict_loads(canonical(value))


def _one(read, tx, *args, **kwargs):
    seen = []
    result = read(tx, *args, **kwargs, capture=seen.append)
    require(result["result"] == "OK" and len(seen) == 1, result["reason"])
    return seen[0], result["refs"]


def _verify(tx, context, expected):
    journal = context.assets.journal
    history = journal.history
    seq, epoch = tx.seq, tx.epoch
    ref = validateRef(expected, "EW12.CoreSelection")
    ctx = _copy(history.current(tx))
    request = dict(selection=ref, archive=str(context.archive))
    originals = {}
    deadlines = []

    def authorize(mode):
        require(journal.authorize(tx, mode, _copy(ctx), _copy(request)) is True, "REVOKED")
        require(validateRef(context.current(tx)) == ref, "STALE")

    def original(link, kind, schema=None):
        checked = validateRef(link, kind)
        obj = history.resolve(tx, checked.copy())
        require(obj is not None and digest(obj) == checked["digest"], "MISSING")
        if schema:
            _check(_DEFS[schema], obj)
        originals[digest(checked)] = checked
        return _copy(obj)

    authorize("READ_CORE")
    selection = original(ref, "EW12.CoreSelection", "selection")
    base = selection["basis"]
    require(base["project"] == tx.project and base["run"] == ctx["run"]
            and base["epoch"] == epoch and base["root"] == ctx["root"]
            and base["version"] == ctx["scopes"]["PRODUCT"], "STALE")
    config, _ = _one(resolveAsOf, tx, history=history, expected=base["config"])
    require(config["effective"] is not None, "MISSING")
    if "nextChange" in config:
        deadlines.append(config["nextChange"])
    assets, _ = _one(readAsset, tx, assets=context.assets, expected=base["asset"])
    origin, _ = _one(readOrigin, tx, assets=context.assets, expected=base["origins"])
    require(origin["asset"] == base["asset"] and any(
        x.get("productRequirement") == base["product"] and x["subject"] == "PRODUCT"
        for x in origin["origins"]), "SCOPE")
    requirement = original(base["product"], "EW12.ProductRequirement")
    require(requirement["version"] == base["version"], "STALE")
    capability, probes = _one(selectCompatible, tx, "engineering-workflow", history=history,
                              inspect=context.inspect, expected=base["config"])
    cap = capability["verdict"]
    require(cap["status"] == "PROVED" and cap["fingerprint"] == base["fingerprint"], "STALE")
    deadlines.extend([cap["expires"], selection["until"]])
    for proof in probes[1:]:
        original(proof, "Evidence")

    # 补丁零项也须从当前真实清单计算，逐个来源和消费者查 I33 当前头。
    patches = {}
    users = set()
    for item in assets["role"]["items"]:
        if item["path"] not in assets["runtime"]:
            continue
        source = item["source"]
        for use in item["consumers"]:
            name = original(use, "EW12.AssetUse")["consumer"]
            if source in requirement["sources"]:
                users.add(name)
            if assets["details"][item["path"]]["purpose"] == "patch":
                patches[digest(source), name] = source
    require(base["consumer"] in users, "SCOPE")
    for entry in base["patches"]:
        key = (digest(entry["source"]), entry["consumer"])
        require(patches.pop(key, None) == entry["source"], "SCOPE")
        view, _ = _one(readPatch, tx, assets=context.assets, expectedOrigins=base["origins"],
                       expectedConfig=base["config"], inspect=context.inspect, expected=entry["head"],
                       version=base["version"], consumer=entry["consumer"])
        proposal = original(view["proposal"], "EW12.PatchProposal")
        action = original(proposal["plan"], "EW12.PatchPlan")
        for key, kind in (("review", "PatchReview"), ("report", "PatchReport")):
            deadlines.append(original(proposal[key], "EW12." + kind)["until"])
        if view["entries"]["state"] == "ACTIVE":
            grant = original(proposal["approval"], "EW12.PatchApproval")
            deadlines.extend((action["reviewAt"], action["expires"], grant["expires"]))
        require(action["source"] == entry["source"] and view["candidate"] == entry["candidate"]
                and view["entries"]["state"] in {"ACTIVE", "REMOVED"}, "STALE")
    require(not patches, "MISSING")

    parent, source = releaseFacts(context.archive)
    require(original(selection["parent"], "EW12.CoreParent") == parent
            and original(selection["source"], "EW12.CoreSource") == source, "STALE")
    pin = parent["core"]
    scope = digest([base, parent, source])
    for purpose in ("migration", "consumers", "rollback"):
        fact = original(selection[purpose], "EW12.CoreFact", "fact")
        observation = original(fact["observation"], "EW12.CoreObservation", "observation")
        require(fact["purpose"] == observation["purpose"] == purpose
                and fact["scope"] == observation["scope"] == scope, "STALE")
        deadlines.append(observation["until"])
    subject = digest({k: v for k, v in selection.items() if k != "reviews"})
    reviewers = {selection["author"], ctx["actor"]}
    for role, link in zip(("CODE", "TOTAL"), selection["reviews"], strict=True):
        review = original(link, "EW12.CoreReview", "review")
        require(review["role"] == role and review["subject"] == subject
                and review["reviewer"] not in reviewers, "REVIEW")
        reviewers.add(review["reviewer"])
        deadlines.append(review["until"])

    refs = [base["root"], base["asset"], *base["origins"], *config["revisions"],
            *(p["head"] for p in base["patches"]), *originals.values()]
    request.update(subject=subject, inputs=list({digest(x): x for x in refs}.values()))
    authorize("VERIFY_CORE")
    for link in originals.values():
        obj = history.resolve(tx, link.copy())
        require(obj is not None and digest(obj) == link["digest"], "STALE")
    require(releaseFacts(context.archive) == (parent, source), "STALE")
    _one(resolveAsOf, tx, history=history, expected=base["config"])
    authorize("VERIFY_CORE")
    live = _copy(history.current(tx))
    require(tx.seq == seq and tx.epoch == epoch and live == dict(ctx, at=live["at"]), "STALE")
    require(_time(ctx["at"]) <= _time(live["at"]) < min(map(_time, deadlines)), "EXPIRED")
    links = {key: selection[key] for key in ("parent", "source", "migration", "consumers", "rollback")}
    payload = validatePayload("CoreVersion", dict(candidate=dict(
        channel="RELEASE", version=pin["version"], artifact=pin["archive"], lock=pin["lock"],
        api="ew/1", dataVersion=1, result="VERIFIED", **links)))
    return request["inputs"], payload


def validateCore(tx, *, context, expected, capture=None):
    """只读当前签收。capture 收到 CoreVersion 的 body，refs 为 I01 inputs。"""
    try:
        require(isinstance(context, CoreContext), "SCOPE")
        refs, body = _verify(tx, context, expected)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "UNKNOWN"
        if reason not in {"STALE", "CONFLICT", "SCOPE", "MISSING", "UNKNOWN", "REVOKED",
                          "IDENTITY", "INCOMPATIBLE", "REVIEW", "CLOCK", "EXPIRED", "SCHEMA"}:
            reason = "UNKNOWN"
        status = reason if reason in {"STALE", "CONFLICT"} else (
            "HOLD" if reason in {"MISSING", "UNKNOWN", "CLOCK", "EXPIRED"} else "DENY")
        return dict(result=status, reason=reason, refs=[], held=["CoreVersion"], next=["QUERY"])
    if capture is not None:
        capture(body)
    return dict(result="OK", reason="VERIFIED", refs=refs, held=[], next=[])
