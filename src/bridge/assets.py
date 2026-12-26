"""EW12/I05. A controller-only classification, never a write or release permit.

Assets.current(tx) selects the authenticated EW12.AssetCatalog independently
of any client request. It attests complete provenance (including excluded
prior implementations) and owners of every raw change. Source, use and
retirement originals are scoped, immutable observations read via I28.resolve.
The host verifies their origin and actual consumers, not file extensions.
authorize(tx, mode, context, request) attests the pinned Git installation,
exclusive read fence, catalog and READ_ASSET or RECORD_ASSET rights. The
allow(tx, absolute_path) predicate additionally gates each path. As with I28,
callbacks are read-only and serialize source invalidation under the same I03
transaction. A consumer must call readAsset in its own effect transaction.
"""
from dataclasses import dataclass
from pathlib import Path
import re
import sqlite3
import subprocess
from typing import Callable

from adapters.isolation import _dir
from bridge.asset_view import gitView
from bridge.journal import Journal, readBasis, readJournal
from bridge.project import readSnapshot, verifyBaseline
from bridge.protocol import make_ref
from bridge.registry import makeRef, readRecord, record, validatePayload, validateRef
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, ident, natural, require


@dataclass(frozen=True)
class Assets:
    root: Path
    git: Path
    journal: Journal
    current: Callable
    authorize: Callable
    allow: Callable


_CHANNELS = {
    "runtime": {"runtime", "dependency", "current_docs"},
    "development": {"development", "build", "engineering_docs"},
    "test": {"test", "fixture"},
    "retained": {"history", "local_state", "evidence", "release"},
}
_ERRORS = (ValueError, TypeError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError)


def _copy(value):
    return strict_loads(canonical(value))


def _failure(exc):
    reason = str(exc)
    if reason in {"STALE", "CONFLICT"}:
        status = reason
    elif reason in {"IDENTITY", "SCHEMA", "REVOKED", "SCOPE"}:
        status = "DENY"
    else:
        status = "HOLD"
        if reason not in {"PENDING", "MISSING", "CLOCK", "CONFLICT_PENDING"}:
            reason = "UNKNOWN"
    return dict(result=status, reason=reason, refs=[], held=["Asset"], next=["QUERY"])


def _ok(ref):
    return dict(result="OK", reason="CURRENT", refs=[ref], held=[], next=[])


def _owner(value):
    require(ident(value).casefold() not in {"absent", "unknown", "unassigned"}, "MISSING")
    return value


def _source(session, ref):
    src = session.original(ref, "EW12.AssetSource")
    require(src.keys() == {"project", "owner", "origin", "path", "roles", "purpose", "digest"}
            and src["project"] == session.tx.project, "SCOPE")
    _owner(src["owner"])
    _owner(src["origin"])
    safe_relative(src["path"])
    require(type(src["digest"]) is str and re.fullmatch("[0-9a-f]{64}", src["digest"]), "SCHEMA")
    roles = src["roles"]
    require(type(roles) is list and roles and len(set(roles)) == len(roles), "SCHEMA")
    require(set(roles) <= set.union(*_CHANNELS.values()), "MISSING")
    require(src["purpose"] in {"ordinary", "self_check", "product_default", "patch"}, "SCHEMA")
    require(src["purpose"] == "ordinary" or "runtime" in roles, "CONFLICT")
    return src


def _item(session, entry, src, work):
    require(entry.keys() in ({"source", "consumers"}, {"source", "consumers", "retirement"}), "SCHEMA")
    roles = set(src["roles"])
    require(type(entry["consumers"]) is list and
            len({digest(r) for r in entry["consumers"]}) == len(entry["consumers"]), "SCHEMA")
    used = set()
    for ref in entry["consumers"]:
        use = session.original(ref, "EW12.AssetUse")
        require(use.keys() == {"source", "role", "channel", "consumer", "method"}
                and use["source"] == entry["source"], "SCOPE")
        _owner(use["consumer"])
        require(use["role"] in _CHANNELS.get(use["channel"], ()), "CONFLICT")
        require(use["method"] in ({"retention"} if use["channel"] == "retained"
                                  else {"import", "build", "load", "execution"}), "SCHEMA")
        used.add(use["role"])
    require(used == roles, "MISSING")
    if "retirement" in entry:
        retired = session.original(entry["retirement"], "EW12.AssetRetirement")
        require(retired.keys() == {"source", "version", "migration", "exitTest"}
                and retired["source"] == entry["source"] and "history" in roles, "CONFLICT")
        for key in ("version", "migration", "exitTest"):
            _owner(retired[key])
    return dict(path=src["path"], roles=src["roles"], **work, **entry)


def _classify(session, catalog, git):
    paths = git["paths"]
    owners = catalog["owners"]
    require(type(owners) is dict and owners.keys() == {p for p, r in paths.items() if r["changes"]},
            "CONFLICT")
    for owner in owners.values():
        _owner(owner)
    entries = catalog["entries"]
    require(type(entries) is dict and entries.keys() == {p for p, r in paths.items() if "worktree" in r},
            "MISSING")
    items, details, excluded = [], {}, set()
    lists = dict(source=[], runtime=[], tests=[], history=[], selfChecks=[])
    require(type(catalog["excluded"]) is list, "SCHEMA")
    for ref in catalog["excluded"]:
        excluded.add(_source(session, ref)["digest"])
    for name, row in paths.items():
        if "worktree" not in row:
            continue
        entry = entries[name]
        require(type(entry) is dict, "SCHEMA")
        src = _source(session, entry["source"])
        work = row["worktree"]
        require(name == src["path"] and work["digest"] == src["digest"], "STALE")
        items.append(_item(session, entry, src, work))
        details[name] = src
        roles = set(src["roles"])
        if roles & _CHANNELS["retained"]:
            require(roles <= _CHANNELS["retained"], "CONFLICT")
            excluded.add(src["digest"])
            if "history" in roles:
                lists["history"].append(name)
            continue
        lists["source"].append(name)
        if roles & _CHANNELS["test"]:
            lists["tests"].append(name)
        if roles & _CHANNELS["runtime"]:
            require(roles <= _CHANNELS["runtime"] and "ignored" not in row["changes"], "CONFLICT")
            lists["runtime"].append(name)
            if src["purpose"] == "self_check":
                lists["selfChecks"].append(name)
    # Do not admit the same historical or test implementation under a new name.
    for name in lists["source"]:
        require(details[name]["digest"] not in excluded, "CONFLICT")
    test_bytes = {details[p]["digest"] for p in lists["tests"]}
    for name in lists["runtime"]:
        require(details[name]["digest"] not in test_bytes, "CONFLICT")
    body = validatePayload("Asset", dict(role=dict(items=items, base=catalog["base"],
                                                   inventory=digest(git))))
    return dict(**body, git=git, details=details, owners=owners, **lists)


class _Session:
    def __init__(self, tx, assets, writing):
        self.tx, self.assets = tx, assets
        self.history = assets.journal.history
        self.ctx = _copy(self.history.current(tx))
        self.writing = writing
        self.seq = tx.seq
        self.proofs = {}
        self.paths = set()
        self.request = dict(root=str(assets.root), git=str(assets.git),
                            catalog=validateRef(assets.current(tx), "EW12.AssetCatalog"))
        self.check()
        self.head = tx.get("control", ["EW12", tx.project, self.ctx["run"], "Asset", "assets"])

    def check(self):
        tx, assets = self.tx, self.assets
        ctx = _copy(self.history.current(tx))
        require(tx.seq == self.seq and tx.epoch == natural(ctx["epoch"])
                and ctx == dict(self.ctx, at=ctx["at"]) and ctx["scopes"]["PROJECT"] == tx.project
                and ctx["root"] == tx.get("control", ["EW12", "root"])
                and self.request["catalog"] == assets.current(tx), "STALE")
        modes = ["READ_ASSET", "RECORD_ASSET"] if self.writing else ["READ_ASSET"]
        for mode in modes:
            require(assets.authorize(tx, mode, _copy(ctx), _copy(self.request)) is True, "REVOKED")
        require(assets.allow(tx, assets.root) is True and digest(_dir(assets.root)) == tx.project, "IDENTITY")

    def original(self, ref, kind=None):
        ref = validateRef(ref, kind)
        body = self.history.resolve(self.tx, ref.copy())
        require(body is not None, "MISSING")
        require(type(body) is dict and digest(body) == ref["digest"], "STALE")
        self.proofs[digest(ref)] = ref
        return _copy(body)

    def journal(self, expected=None):
        views = []
        reader = readJournal if self.writing else readBasis
        result = reader(self.tx, journal=self.assets.journal, expected=expected, capture=views.append)
        require(result["result"] == "OK", result["reason"])
        page, = views
        # Both paths recheck I28 against the live projection, including
        # the live configuration token, revision list and expiry checks.
        config = page["status"]["config"]
        require(config["state"] == "CURRENT", config["state"])
        return result["refs"][0], page["current"], config

    def observe(self, expected=None):
        tx, ctx, assets = self.tx, self.ctx, self.assets
        self.document, page, config = self.journal(expected)
        anchor = readRecord(tx, ctx["root"], run=ctx["run"], kind="Root")["body"]["anchor"]
        volume, directory, _ = _dir(assets.root)
        require((volume, directory) == (anchor["volume"], anchor["dirId"])
                and page["root"] == ctx["root"] and page["baseline"] == anchor["baseline"], "IDENTITY")
        ref = self.request["catalog"]
        catalog = self.original(ref)
        scope = dict(project=tx.project, run=ctx["run"], root=ctx["root"],
                     round=ctx["scopes"]["ROUND"], base=anchor["baseline"])
        require(catalog.keys() == scope.keys() | {"entries", "owners", "excluded"}
                and all(catalog[k] == v for k, v in scope.items()), "STALE")
        baseline = verifyBaseline(assets.root, anchor["baseline"], read=self.original, fresh=False)
        workspace = baseline["workspace"]
        require(workspace["changes"] == digest(catalog["owners"]), "CONFLICT")
        project = make_ref("Project", tx.project, {"root": tx.project})
        snap = readSnapshot(workspace["snapshotRef"], self.original, project_ref=project)

        def allow(path):
            allowed = assets.allow(tx, path) is True
            if allowed:
                self.paths.add(path)
            return allowed

        git = gitView(assets.root, assets.git, snap, workspace["branch"], allow)
        self.inputs = [ctx["root"], self.document, *config["revisions"], ref]
        self.view = _classify(self, catalog, git)

    def confirm(self, *_):
        for ref in list(self.proofs.values()):
            self.original(ref)
        require(all(self.assets.allow(self.tx, p) is True for p in self.paths), "SCOPE")
        self.journal(self.document)
        self.check()
        return True

    def current(self):
        env = readRecord(self.tx, self.head, run=self.ctx["run"], kind="Asset")
        require(env["opId"] == "assets" and env["expectedSeq"] < self.tx.seq
                and env["epoch"] == self.tx.epoch, "STALE")
        if not self.writing:
            # Only the authenticated head can supply the original Journal.
            require(len(env["inputs"]) >= 3 and env["inputs"][0] == self.ctx["root"], "STALE")
            self.observe(env["inputs"][1])
        require(self.tx.get("evidence", ["EW12", "I05", self.head["key"]]) == self.view["git"]
                and env["body"] == {"role": self.view["role"]} and env["inputs"] == self.inputs, "STALE")

    def commit(self, expected, epoch):
        tx, ctx = self.tx, self.ctx
        require(natural(expected) == tx.seq and natural(epoch) == tx.epoch, "STALE")
        self.observe()
        revision = 1
        if self.head:
            old = readRecord(tx, self.head, run=ctx["run"], kind="Asset")
            if old["epoch"] == tx.epoch and old["inputs"] == self.inputs:
                self.current()
                self.confirm()
                return self.head
            revision = old["revision"] + 1
        env = dict(schema="EW12/1", project=tx.project, run=ctx["run"], kind="Asset", opId="assets",
                   actor=ctx["actor"], epoch=tx.epoch, expectedSeq=tx.seq, at=ctx["at"],
                   revision=revision, inputs=self.inputs, body=dict(role=self.view["role"]))
        ref = makeRef(env)
        tx.once("evidence", ["EW12", "I05", ref["key"]], self.view["git"])
        return record(tx, env, before=self.head, authorize=self.confirm, resolve=self.history.resolve)


def classifyAsset(store, *, assets, expectedSeq, epoch):
    """Record an immutable inventory and its Git preimage in one controller event."""
    try:
        with store._tx() as tx:
            ref = _Session(tx, assets, True).commit(expectedSeq, epoch)
        return _ok(ref)
    except _ERRORS as exc:
        return _failure(exc)


def readAsset(tx, *, assets, expected, capture=None):
    """Recheck an exact inventory in the caller's transaction, without writes."""
    try:
        session = _Session(tx, assets, False)
        require(session.head is not None and validateRef(expected, "Asset") == session.head, "STALE")
        session.current()
        session.confirm()
        view = _copy(session.view)
    except _ERRORS as exc:
        return _failure(exc)
    if capture is not None:
        capture(view)
    return _ok(session.head)
