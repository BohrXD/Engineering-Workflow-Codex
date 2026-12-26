"""I05 read-only Git observations, under the controller's exclusive read fence.

Only the host's pinned Git executable is allowed. Never ask Git for a worktree
diff: that can invoke clean filters and obscure the bytes that were actually
read. Compare raw blobs from the tree and index with captureSnapshot instead.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

from core.snapshot import _probe, _read, captureSnapshot, safe_relative
from core.store import digest, require


def _path(name):
    safe_relative(name)
    require(not re.search(r"~[0-9]", name) and
            all(part.casefold() != ".git" for part in name.split("/")), "IDENTITY")
    return name


def _spellings(paths):
    seen = {}
    for path in paths:
        parents = _path(path).split("/")
        for i in range(1, len(parents) + 1):
            name = "/".join(parents[:i])
            for key in (name.casefold(), name.upper()):
                require(seen.setdefault(key, name) == name, "CONFLICT")


def _metadata(root, allow):
    """Reject linked repositories and shared objects before starting Git."""
    git = root / ".git"
    require([p.name for p in root.iterdir() if p.name.casefold() == ".git"] == [".git"], "IDENTITY")
    identities = {}
    forbidden = {"commondir", "worktrees", "modules", "config.worktree", "index.lock",
                 "objects/info/alternates", "objects/info/http-alternates", "info/sparse-checkout"}

    def visit(path):
        name = path.relative_to(git).as_posix()
        folded = name.casefold()
        require(folded not in forbidden and not folded.startswith("sharedindex."), "IDENTITY")
        s = _probe(path, allow)
        identities[name] = [str(s.st_dev), str(s.st_ino), str(s.st_size), str(s.st_mtime_ns),
                            str(getattr(s, "st_birthtime_ns", s.st_ctime_ns))]
        if stat.S_ISDIR(s.st_mode):
            for child in path.iterdir():
                visit(child)

    visit(git)
    require({"objects", "refs", "HEAD", "config"} <= identities.keys(), "IDENTITY")
    _spellings(identities.keys() - {"."})
    config = _read(git / "config", allow, True)
    # No config includes, not even conditionals. Never follow external
    # worktrees or interpret object stores with unsupported extensions.
    require(not re.search(rb"\[\s*include|\\\r?\n", config, re.I), "SCOPE")
    head = _read(git / "HEAD", allow, True).decode("ascii").strip()
    branch = "absent"
    if head.startswith("ref: "):
        require(head.startswith("ref: refs/heads/"), "IDENTITY")
        branch = _path(head.removeprefix("ref: refs/heads/"))
    index = _read(git / "index", allow)[0] if "index" in identities else "absent"
    return dict(branch=branch, index=index, metadata=digest(identities),
                objects=digest({k: v for k, v in identities.items() if k.startswith("objects/")}))


class _Git:
    def __init__(self, root, exe):
        exe = Path(exe)
        require(exe.is_absolute() and exe.is_file() and exe.resolve(strict=True) == exe
                and not exe.is_relative_to(root), "SCOPE")
        self.command = [str(exe), "--no-pager", "--no-optional-locks", "--no-lazy-fetch",
                        "--no-replace-objects", "--git-dir=" + str(root / ".git"),
                        "--work-tree=" + str(root), "-c", "core.fsmonitor=false",
                        "-c", "core.untrackedCache=false",
                        "-c", "core.excludesFile=" + os.devnull,
                        "-c", "core.attributesFile=" + os.devnull, "-c", "core.hooksPath=" + os.devnull]
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
                   GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", LC_ALL="C")
        self.options = dict(cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def rows(self, *args):
        p = subprocess.run(self.command + list(args), stdin=subprocess.DEVNULL,
                           timeout=60, **self.options)
        require(p.returncode == 0 and (not p.stdout or p.stdout.endswith(b"\0")), "UNKNOWN")
        return p.stdout.decode("utf-8").split("\0")[:-1]

    def blobs(self, ids):
        """Stream individual blobs, keeping only their digests, never the raw contents."""
        hashes = {}
        with subprocess.Popen(self.command + ["cat-file", "--batch"], stdin=subprocess.PIPE,
                              **self.options) as proc:
            try:
                for oid in sorted(ids):
                    proc.stdin.write((oid + "\n").encode("ascii"))
                    proc.stdin.flush()
                    name, kind, length = proc.stdout.readline(256).strip().split(b" ")
                    require(name.decode("ascii") == oid and kind == b"blob" and length.isdigit(), "STALE")
                    check = hashlib.new("sha1" if len(oid) == 40 else "sha256",
                                        b"blob " + length + b"\0")
                    sha = hashlib.sha256()
                    left = int(length)
                    while left:
                        part = proc.stdout.read(min(left, 1 << 18))
                        require(part, "STALE")
                        check.update(part)
                        sha.update(part)
                        left -= len(part)
                    require(proc.stdout.read(1) == b"\n" and check.hexdigest() == oid, "STALE")
                    hashes[oid] = sha.hexdigest()
                proc.stdin.close()
                require(proc.wait(timeout=60) == 0, "UNKNOWN")
            finally:
                if proc.poll() is None:
                    proc.kill()
        return hashes


def _entries(rows, *, index):
    entries = {}
    for row in rows:
        info, name = row.split("\t", 1)
        mode, mid, last = info.split(" ")
        oid = mid if index else last
        require((last == "0" if index else mid == "blob") and mode in ("100644", "100755")
                and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid), "CONFLICT")
        require(_path(name) not in entries, "CONFLICT")
        entries[name] = dict(mode=mode, oid=oid)
    return entries


def _observe(root, git, head, allow):
    meta = _metadata(root, allow)
    client = _Git(root, git)
    tree = {} if head == "UNBORN" else _entries(
        client.rows("ls-tree", "-r", "-z", "--full-tree", head), index=False)
    index = _entries(client.rows("ls-files", "-z", "--stage"), index=True)
    # Git applies the repository's core.ignoreCase to ignore patterns.
    # Independently check aliases across tree, index and physical paths below.
    ignored = set(client.rows("ls-files", "-z", "--others", "--ignored", "--exclude-standard"))
    # Missing paths never reach captureSnapshot's worktree callback. Their
    # old bytes still require explicit read scope before cat-file sees an ID.
    for name in tree.keys() | index.keys():
        require(allow(root / name) is True, "SCOPE")
    rows = [*tree.values(), *index.values()]
    hashes = client.blobs({row["oid"] for row in rows})
    for row in rows:
        row["digest"] = hashes[row["oid"]]
    return meta, tree, index, ignored


def gitView(root, git, snapshot, branch, allow):
    """Join three independently read states. Deleted files remain in the preimage."""
    require(snapshot["head"] != "NO_GIT", "MISSING")
    observations, entities = [], {}

    def observe():
        observations.append(_observe(root, git, snapshot["head"], allow))

    def remember(ref, fact):
        device, inode, _, _, birth = fact["identity"]
        entities[fact["path"]] = digest([device, inode, birth])

    live = captureSnapshot(root, snapshot["policy"], {}, allow, record=remember, after_scan=observe)
    require(all(live[k] == snapshot[k] for k in ("head", "dirty", "files")), "STALE")
    meta, tree, index, ignored = observations[0]
    require(meta["branch"] == branch and meta == _metadata(root, allow), "STALE")
    work = {row["path"]: dict(entity=entities[row["path"]], digest=row["digest"])
            for row in live["files"]}
    names = tree.keys() | index.keys() | work.keys()
    _spellings(names | ignored)
    require(ignored <= (work.keys() - index.keys()), "CONFLICT")
    result = {}
    for name in sorted(names, key=str.encode):
        changes = []
        if tree.get(name) != index.get(name):
            changes.append("staged")
        if name in index:
            if name not in work or index[name]["digest"] != work[name]["digest"]:
                changes.append("unstaged")
        elif name in work:
            changes.append("ignored" if name in ignored else "untracked")
        row = dict(changes=changes)
        for key, table in (("head", tree), ("index", index), ("worktree", work)):
            if name in table:
                row[key] = table[name]
        result[name] = row
    return dict(meta, head=live["head"], dirty=live["dirty"], paths=result)
