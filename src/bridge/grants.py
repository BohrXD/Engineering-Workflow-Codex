"""Controller-only I04/I17 adapter. Decisions carry no bearer authority."""
import os
from pathlib import Path
import subprocess
from datetime import datetime, timezone

from adapters.isolation import _dir
from bridge.assurance import observe, assess
from bridge.host import _time
from bridge.protocol import make_ref, parse_envelope, validate_ref, _hash
from core.decode import canonical, strict_loads
from core.policy import _file, EngineError
from core.store import digest, require

ROOT = Path(__file__).resolve().parents[1]


class ActionGate:
    """Bootstrap with authenticated ports only (see tests/a11/test_scope.py).

    current(tx, env) resolves fresh controller facts from the authorized request,
    including its exact resource, plan, tool lock, review and risk attributes.
    It must never derive these from worker assertions. read(ref) checks read
    rights. emit(ref, body) records immutable control evidence, never business
    effects. Controller calls check inside the owning Store transaction before
    each effect, using the exact request it is about to execute.
    """
    def __init__(self, authority, *, current, read, emit, opa, opa_digest, profile):
        self.authority = authority
        self.current, self.read, self.emit = current, read, emit
        self.opa, self.opa_digest = opa, opa_digest
        self.profile = strict_loads(canonical(profile))

    def _permit(self, facts):
        # I17 pins each file. Load dispatch and its A1 narrowing rule in one OPA call.
        cmd = [str(_file(self.opa, self.opa_digest)), "eval", "--format=raw", "--stdin-input"]
        names = ["dispatch", "action"]
        if facts["action"] == "PUBLIC_QUERY":
            names.append("egress")
        for name in names:
            row = self.profile[name]
            require(row["path"] == f"policy/{name}.rego", "SCOPE")
            cmd += ["--data", str(_file(ROOT / row["path"], row["digest"]))]
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
        result = subprocess.run(cmd + ["data.ew_action.permitted"], input=canonical(facts),
                                cwd=ROOT, env=env, capture_output=True, timeout=5)
        if result.returncode or result.stderr or result.stdout.strip() not in (b"true", b"false"):
            raise EngineError("UNAVAILABLE")
        return result.stdout.strip() == b"true"

    def _snapshot(self, tx, env):
        require(tx._db.execute("SELECT seq,epoch FROM project WHERE name=?", (tx.project,)).fetchone()
                == (tx.seq, tx.epoch), "STALE")
        require(tx.project == self.authority.store.project and tx.epoch == env["epoch"], "SCOPE")
        require(tx.seq == env["expectedSeq"], "STALE")
        ctx = strict_loads(canonical(self.current(tx, strict_loads(canonical(env)))))
        project = env.get("projectRef")
        require(ctx["projectRef"] == project and (project is None or project["key"] == tx.project)
                and ctx["request"] == digest(env), "SCOPE")
        target = validate_ref(ctx["target"], "Resource", project_ref=project)
        require(target in env["inputs"], "SCOPE")
        _hash(ctx["lock"])
        if project is not None and ctx["plan"] is None:
            require(ctx["effect"] == "read" and env["action"] in {
                "READ", "INSPECT", "AUDIT", "PLAN", "DESIGN", "REVIEW",
                "READINESS", "REPORT", "DIAGNOSE", "LOOKUP"}, "MISSING")
        if ctx["plan"] is not None:
            _hash(ctx["plan"])
        probe = parse_envelope(canonical(ctx["probe"]))
        require(probe["actor"] == env["actor"] and probe["scope"] == "setup"
                and probe["action"] == "probeHost" and probe["epoch"] == tx.epoch, "SCOPE")
        grant, owner = self.authority._verified(tx, ctx["grant"], env["actor"], ctx["run"],
                                                 ctx["baseline"], env["action"])
        root = Path(ctx["root"])
        require(any(root == Path(p) or Path(p) in root.parents for p in owner["roots"]), "SCOPE")
        observation = observe(ctx, self.read, project, digest(_dir(root)))
        return ctx, grant, owner, observation

    def _evaluate(self, tx, env):
        ctx, grant, owner, observation = self._snapshot(tx, env)
        policy = ctx["policy"]
        require(type(policy["required"]) is list and type(policy["proofs"]) is dict, "SCHEMA")
        require(set(policy) == set("review isolated budget resourcesFree inputVerified held disputes "
                                   "missing required proofs".split()) |
                ({"query"} if env["action"] == "PUBLIC_QUERY" else set()), "SCHEMA")
        facts = dict(**policy, action=env["action"], epoch=tx.epoch, phase=owner["phase"],
                     scope=grant["scope"], live=True, current=True, hostVerified=True,
                     stopped=ctx["stopped"], effect=ctx["effect"], scopeType=env["scope"],
                     separate=ctx["separate"])
        permitted = not ctx["stopped"] and self._permit(facts)
        # Re-read after OPA so waiting for policy evaluation cannot preserve stale authority.
        fresh = self._snapshot(tx, env)
        require(canonical(fresh[0]) == canonical(ctx) and fresh[1] == grant and fresh[2] == owner, "STALE")
        policy_digest = digest([self.opa_digest, self.profile, ctx])
        assurance = assess(env, ctx, observation, permitted, policy_digest)
        project = env.get("projectRef")
        key = digest([env, policy_digest])
        scope_ref = make_ref("Grant", key, grant, project_ref=project)
        assurance_ref = make_ref("Assurance", key, assurance, project_ref=project)
        expires = min(grant["expires"], observation[0]["validUntil"], key=_time)
        decision = dict(action=env["action"], scopeRef=scope_ref, principal=env["actor"],
                        epoch=tx.epoch, policyDigest=policy_digest, assuranceRef=assurance_ref,
                        expires=expires, result={"HOLD": "UNKNOWN"}.get(assurance["outcome"], assurance["outcome"]),
                        origin=grant["origin"])
        ref = make_ref("Decision", env["opId"], decision, project_ref=project)
        return ref, decision, observation[-1] + [(scope_ref, grant), (assurance_ref, assurance)]

    def check(self, tx, env, decision_ref):
        env = parse_envelope(canonical(env))
        validate_ref(decision_ref, "Decision", project_ref=env.get("projectRef"))
        require(tx._db.in_transaction and Path(tx._db.execute("PRAGMA database_list").fetchone()[2])
                .samefile(self.authority.store.path), "SCOPE")
        ref, body, rows = self._evaluate(tx, env)
        require(ref == decision_ref and body["result"] == "ALLOW", "SCOPE")
        try:
            for proof, _ in rows + [(ref, body)]:
                require(digest(self.read(proof)) == proof["digest"], "STALE")
        except KeyError as exc:
            raise ValueError("MISSING") from exc
        # Evidence lookups may block. Recheck host receipts, then finish with live
        # controller facts and the owner source, without any later evidence callback.
        ctx, grant, _, _ = self._snapshot(tx, env)
        require(digest([self.opa_digest, self.profile, ctx]) == body["policyDigest"], "STALE")
        require(canonical(self.current(tx, strict_loads(canonical(env)))) == canonical(ctx), "STALE")
        require(self.authority.resolve(ctx["grant"], actor=env["actor"], run=ctx["run"],
                                       baseline=ctx["baseline"], action=env["action"], tx=tx) == grant,
                "SCOPE")
        require(tx._db.in_transaction and tx.epoch == env["epoch"] and tx.seq == env["expectedSeq"]
                and _time(body["expires"]) > datetime.now(timezone.utc), "STALE")
        return body


def decideAction(env, *, gate):
    env = parse_envelope(canonical(env))
    with gate.authority.store._tx() as tx:
        ref, body, rows = gate._evaluate(tx, env)
    for r, value in rows:
        gate.emit(r, value)
    gate.emit(ref, body)
    return ref
