"""Authorized project reads. The controller supplies an isolated, stable root.

Resource bodies are authenticated controller records, never project proposals.
A progress request reads only scoped status references. For a full scan the
owner approves the exact I08 inventory plus the independently determined
changes (including deletions). Unknown ownership cannot certify a baseline.
"""
from pathlib import Path

from adapters.isolation import _dir
from bridge.protocol import make_ref, parse_envelope, validate_ref, verify_ref
from core.decode import MAX_BYTES, canonical, strict_loads
from core.snapshot import captureSnapshot, _read, safe_relative
from core.store import digest, ident, require

_CHANNELS = ("formal", "draft", "accepted", "errors")


def manifestFor(snapshot, *, owners, page_size=256, branch="absent"):
    """Build, never authorize. Only pass {} after independently proving clean."""
    require(type(page_size) is int and page_size > 0 and type(owners) is dict, "SCHEMA")
    paths = [row["path"] for row in snapshot["files"]]
    pages = [dict(offset=i, paths=paths[i:i+page_size], final=i+page_size >= len(paths))
             for i in range(0, max(1, len(paths)), page_size)]
    return dict(branch=branch, dirty=snapshot["dirty"], total=len(paths), pages=pages,
                changes=sorted(owners), owners=owners.copy())


def _matches(manifest, snapshot, branch):
    if manifest in ("absent", "unknown"):
        return False
    require(type(manifest) is dict and set(manifest) == {
        "branch", "dirty", "total", "pages", "changes", "owners"}, "SCHEMA")
    owners = manifest["owners"]
    require(type(owners) is dict and type(manifest["pages"]) is list, "SCHEMA")
    if manifest["changes"] != sorted(owners):
        return False
    for path, name in owners.items():
        safe_relative(path)
        if not name or ident(name).casefold() in ("unknown", "absent", "unassigned"):
            return False
    expected = [row["path"] for row in snapshot["files"]]
    if (manifest["branch"] != branch or manifest["dirty"] != snapshot["dirty"] or type(manifest["total"]) is not int
            or manifest["total"] != len(expected) or not manifest["pages"]):
        return False
    cursor = 0
    for n, page in enumerate(manifest["pages"]):
        require(type(page) is dict and set(page) == {"offset", "paths", "final"}
                and type(page["paths"]) is list, "SCHEMA")
        end = cursor + len(page["paths"])
        if (type(page["offset"]) is not int or page["offset"] != cursor
                or page["final"] is not (n == len(manifest["pages"]) - 1)
                or (end == cursor and (expected or n or not page["final"]))
                or page["paths"] != expected[cursor:end]):
            return False
        cursor = end
    return cursor == len(expected)


def _bounded(body):
    raw = canonical(body)
    require(len(raw) < MAX_BYTES, "SCOPE")
    return strict_loads(raw)


def _seal(snapshot, project, op):
    records = []
    body = snapshot
    if len(canonical(snapshot)) >= MAX_BYTES:
        rows = snapshot["files"]
        whole = digest(snapshot)
        refs = []
        start = 0
        while start < len(rows):
            end = start
            # Reserve space for the fixed page header, then verify actual wire bytes.
            size = 512
            while end < len(rows):
                size += len(canonical(rows[end]))
                if size >= MAX_BYTES:
                    break
                end += 1
            require(end > start, "SCOPE")
            page = _bounded(dict(snapshot=whole, offset=start, final=end == len(rows),
                                 files=rows[start:end]))
            ref = make_ref("Input", digest([op, whole, start]), page, project_ref=project)
            records.append((ref, page))
            refs.append(ref)
            start = end
        require(refs, "SCOPE")
        body = dict(parts=refs, total=len(rows), snapshot=whole,
                    metadata={k: v for k, v in snapshot.items() if k != "files"})
    body = _bounded(body)
    ref = make_ref("Snapshot", op, body, project_ref=project)
    records.append((ref, body))
    return ref, records


def readSnapshot(ref, read, *, project_ref):
    """Reassemble I08 only via a currently authorized, project-scoped reader."""
    def fetch(item, kind):
        validate_ref(item, kind, project_ref=project_ref)
        try:
            body = _bounded(read(item))
        except KeyError as exc:
            raise ValueError("MISSING") from exc
        require(digest(body) == item["digest"], "STALE")
        require(type(body) is dict, "SCHEMA")
        return body

    body = fetch(ref, "Snapshot")
    keys = {"head", "dirty", "answers", "policy"}
    if "files" in body:
        require(set(body) == keys | {"files"} and type(body["files"]) is list, "SCHEMA")
        return body
    require(set(body) == {"parts", "total", "snapshot", "metadata"}
            and type(body["metadata"]) is dict and set(body["metadata"]) == keys
            and type(body["parts"]) is list and body["parts"]
            and type(body["total"]) is int and body["total"] > 0, "SCHEMA")
    files = []
    seen = set()
    for i, item in enumerate(body["parts"]):
        page = fetch(item, "Input")
        require(item["key"] not in seen, "CONFLICT")
        seen.add(item["key"])
        require(set(page) == {"snapshot", "offset", "final", "files"}
                and page["snapshot"] == body["snapshot"]
                and type(page["offset"]) is int and page["offset"] == len(files)
                and page["final"] is (i == len(body["parts"]) - 1)
                and type(page["files"]) is list and page["files"], "STALE")
        files.extend(page["files"])
    result = dict(body["metadata"], files=files)
    require(len(files) == body["total"] and digest(result) == body["snapshot"], "STALE")
    return result


def _snapshotAccess(root):
    def allow(path):
        if not path.is_relative_to(root) or ".." in path.parts:
            return False
        name = path.name.casefold()
        return path == root or not (
            name.startswith((".env", "id_rsa", "id_ed25519", "credentials", "secrets"))
            or name in {".ssh", ".aws", ".azure", ".gnupg", ".netrc", ".npmrc",
                        ".pypirc", ".git-credentials", ".codex", ".agents"}
            or name.endswith((".pem", ".key", ".pfx", ".p12", ".kdbx")))
    return allow


def _workspace(root, identity, resource, decision, project, op):
    workspace = dict(root=identity, branch="unknown", commit="unknown", tree="unknown",
                     changes="unknown", snapshotRef="unknown")
    if resource["mode"] == "progress":
        return workspace, False, None
    require(resource["mode"] == "snapshot", "SCOPE")

    allow = _snapshotAccess(root)
    snapshot = captureSnapshot(root, decision["policyDigest"], decision, allow)
    head = snapshot["head"]
    branch = "absent"
    if head != "NO_GIT":
        line = _read(root / ".git" / "HEAD", allow, True).decode("ascii").strip()
        if line.startswith("ref: refs/heads/"):
            branch = safe_relative(line[len("ref: refs/heads/"):])
        else:
            require(line == head, "STALE")
    approved = _matches(resource["manifest"], snapshot, branch)
    ref, records = _seal(snapshot, project, op)
    workspace.update(branch=branch, commit=head if head not in ("NO_GIT", "UNBORN") else "absent",
                     tree=digest([[r["path"], r["digest"]] for r in snapshot["files"]]),
                     changes=digest(resource["manifest"]["owners"]) if approved else "unknown",
                     snapshotRef=ref)
    return workspace, approved, records


def _pin(env, decision_ref, gate):
    project = env["projectRef"]
    with gate.authority.store._tx() as tx:
        decision = gate.check(tx, env, decision_ref)
        ctx = strict_loads(canonical(gate.current(tx, env)))
        require(digest([gate.opa_digest, gate.profile, ctx]) == decision["policyDigest"]
                and ctx["effect"] == "read", "STALE")
        _, owner = gate.authority._verified(tx, ctx["grant"], env["actor"], ctx["run"],
                                            ctx["baseline"], env["action"])

        def read(ref, kind):
            validate_ref(ref, kind, project_ref=project)
            body = strict_loads(canonical(gate.read(ref)))
            require(digest(body) == ref["digest"], "STALE")
            return body

        resource = read(ctx["target"], "Resource")
        require(type(resource) is dict and set(resource) == {"roots", "mode", "manifest", *_CHANNELS},
                "SCHEMA")
        roots = resource["roots"]
        require(type(roots) is list and roots, "MISSING")
        require(len(roots) == 1, "CONFLICT")
        root = Path(ctx["root"])
        require(Path(roots[0]) == root and root.is_absolute() and ".." not in root.parts
                and not root.drive.startswith("\\") and any(
                    root.is_relative_to(Path(p)) for p in owner["roots"]), "SCOPE")
        identity = digest(_dir(root))
        verify_ref(project, "Project", tx.project, {"root": identity})
        assurance = read(decision["assuranceRef"], "Assurance")
        host = read(assurance["hostRef"], "HostFacts")
        require(host["root"] == identity, "STALE")
        channels = {k: resource[k] for k in _CHANNELS}
        for value in channels.values():
            if value not in ("absent", "unknown"):
                read(value, "Input")
        workspace, approved, snapshot = _workspace(root, identity, resource, decision,
                                                   project, env["opId"])
        complete = approved and "unknown" not in channels.values()
        body = dict(projectId=tx.project, hostRef=assurance["hostRef"], workspace=workspace,
                    completeness="complete" if complete else "incomplete", **channels)
        ref = make_ref("Baseline", env["opId"], body, project_ref=project)
        require(digest(_dir(root)) == identity, "STALE")
        gate.check(tx, env, decision_ref)
        if snapshot:
            for record in snapshot:
                gate.emit(*record)
            readSnapshot(workspace["snapshotRef"], gate.read, project_ref=project)
        gate.emit(ref, _bounded(body))
        return ref


def pinProject(env, decision_ref, *, gate):
    """Use an existing ActionGate and its external evidence sink. No project writes."""
    env = parse_envelope(canonical(env))
    require(env["scope"] == "project" and env["action"] in {
        "READ", "INSPECT", "AUDIT", "LOOKUP", "REPORT"}, "SCOPE")
    try:
        return _pin(env, decision_ref, gate)
    except (KeyError, FileNotFoundError) as exc:
        raise ValueError("MISSING") from exc
    except (TypeError, UnicodeError) as exc:
        raise ValueError("SCHEMA") from exc
    except OSError as exc:
        raise ValueError("UNKNOWN") from exc
    except ValueError as exc:
        if str(exc) in {"SCHEMA", "MISSING", "STALE", "SCOPE", "CONFLICT", "UNKNOWN", "STOPPED"}:
            raise
        raise ValueError("SCOPE" if str(exc) in {"IDENTITY", "REVOKED"} else "UNKNOWN") from exc


def verifyBaseline(root, baseline, *, read, fresh=True):
    """Verify pinProject's complete A1 snapshot in an already authorized scope.

    A new registration checks current bytes and branch. A read-only lookup or
    settlement verifies the original evidence without treating subsequent edits
    as permission to detach the ledger.
    """
    root = Path(root)
    identity = digest(_dir(root))
    project = make_ref("Project", identity, {"root": identity})

    def original(ref, kind):
        validate_ref(ref, kind, project_ref=project)
        value = _bounded(read(ref))
        require(digest(value) == ref["digest"], "STALE")
        return value

    body = original(baseline, "Baseline")
    require(body["projectId"] == identity and body["completeness"] == "complete", "STALE")
    require(original(body["hostRef"], "HostFacts")["root"] == identity, "STALE")
    workspace = body["workspace"]
    require(workspace["root"] == identity and workspace["changes"] != "unknown", "STALE")
    snapshot = readSnapshot(workspace["snapshotRef"], read, project_ref=project)
    commit = snapshot["head"]
    require(workspace["commit"] == (commit if commit not in ("NO_GIT", "UNBORN") else "absent")
            and workspace["tree"] == digest([[r["path"], r["digest"]] for r in snapshot["files"]]),
            "STALE")
    if fresh:
        allow = _snapshotAccess(root)
        current = captureSnapshot(root, snapshot["policy"], {}, allow)
        require(all(current[k] == snapshot[k] for k in ("files", "head", "dirty")), "STALE")
        branch = "absent"
        if current["head"] != "NO_GIT":
            line = _read(root / ".git" / "HEAD", allow, True).decode("ascii").strip()
            if line.startswith("ref: refs/heads/"):
                branch = safe_relative(line[len("ref: refs/heads/"):])
            else:
                require(line == current["head"], "STALE")
        require(workspace["branch"] == branch, "STALE")
    require(digest(_dir(root)) == identity, "STALE")
    return body
