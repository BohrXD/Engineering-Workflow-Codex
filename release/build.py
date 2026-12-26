"""Build the preview from an exact Git object, independent of checkout and history."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CHANNEL = "91ca04bab534d523bef7a808d2be69173a343ed27d10bfa6807642624fcf39f6"
SUBTREES = {
    "kit": "e94150f4611a6adc8deb804ae2b52da8e2267295",
    "src": "f5baa4b752f354a6d03cfc0f268c6766cfffc384",
}
FILES = set("""
.gitattributes .gitignore AGENTS.md README.md README.en.md CHANGELOG.md
Install-EW.ps1 Prepare-EW.ps1 LICENSE NOTICE.md
.agents/skills/install-ew/SKILL.md .codex-plugin/plugin.json skills/install-ew/SKILL.md
.github/workflows/preview.yml
release/about.json release/about.py release/Acquire-EW.ps1 release/build.py
release/origin.json release/preview.md release/README.md
setup/channel.json setup/resolve.mjs setup/common.mjs setup/evidence.mjs
setup/machine.mjs setup/requirements.mjs setup/reader.mjs setup/retry.mjs setup/engine.mjs setup/inspect.ps1 setup/trial.mjs
setup/runner.mjs setup/store.mjs setup/entry.mjs setup/host.mjs setup/host.ps1 setup/host.md
tests/distribution.test.mjs tests/evidence.test.mjs tests/engine.test.mjs tests/machine.test.mjs
tests/trial.test.mjs tests/runner.test.mjs tests/readiness.test.mjs tests/reader.test.mjs tests/retry.test.mjs tests/host.test.mjs tests/acceptance.test.mjs
""".split())
OPTIONAL = {
    "README.en.md", "CHANGELOG.md", ".codex-plugin/plugin.json",
    "skills/install-ew/SKILL.md", ".agents/skills/install-ew/SKILL.md", "setup/host.md",
}
GIT = ["git", "--no-replace-objects", "-C", str(ROOT)]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def git(*args):
    return subprocess.check_output([*GIT, *args])


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inventory(commit):
    require(re.fullmatch("[a-f0-9]{40}", commit), "Supply the full lowercase commit ID.")
    require(git("cat-file", "-t", commit) == b"commit\n", "Expected commit.")
    tree = git("rev-parse", commit + "^{tree}").decode().strip()
    for directory, expected in SUBTREES.items():
        actual = git("rev-parse", commit + ":" + directory).decode().strip()
        require(actual == expected, "Changed approved tree: " + directory)
    rows = {}
    seen = set()
    for line in git("ls-tree", "-rz", "--full-tree", tree).split(b"\0")[:-1]:
        item, name = line.split(b"\t", 1)
        mode, kind, oid = item.decode().split()
        path = name.decode()
        require((mode, kind) == ("100644", "blob"), "Unsupported Git mode: " + path)
        require(path.casefold() not in seen, "Case collision: " + path)
        seen.add(path.casefold())
        if not re.fullmatch(r"docs/[\w-][\w.-]*\.md", path):
            require(path in FILES or path.split("/")[0] in SUBTREES, "Unlisted file: " + path)
        rows[path] = oid
    missing = FILES - OPTIONAL - rows.keys()
    require(not missing, "Missing delivery files: " + ", ".join(sorted(missing)))
    require(any(name.endswith("/install-ew/SKILL.md") for name in rows), "Missing setup skill")
    return tree, rows


def material(rows, destination):
    """Read blobs, never Git filters, LFS smudges, local files or mtime values."""
    files = {}
    with zipfile.ZipFile(destination, "x", allowZip64=False) as package, \
            subprocess.Popen([*GIT, "cat-file", "--batch"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE) as batch:
        for path in sorted(rows, key=str.encode):
            oid = rows[path]
            batch.stdin.write((oid + "\n").encode())
            batch.stdin.flush()
            ident, kind, size = batch.stdout.readline().decode().split()
            require((ident, kind) == (oid, "blob") and 0 < int(size) <= 128 * 1024**2,
                    "Invalid Git input: " + path)
            data = batch.stdout.read(int(size))
            require(len(data) == int(size) and batch.stdout.read(1) == b"\n", "Short Git input")
            info = zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            package.writestr(info, data, compress_type=zipfile.ZIP_STORED)
            files[path] = sha(data)
        batch.stdin.close()
        require(batch.wait() == 0, "Git read failed")
    return files


def verify(files, archive, channel):
    require(files["Prepare-EW.ps1"] ==
            "bf2afcaa0962de150f299bc657658047d234487a6904945c09f8e21287c65436",
            "Changed original media preparer")
    expected = {
        "setup/channel.json": CHANNEL,
        "release/origin.json": channel["origin"],
        "kit/approval.json": channel["approval"],
        "kit/layout.json": channel["layout"],
        "kit/EW-Dependencies/supply.json": channel["rid"],
        **channel["licenses"],
    }
    for name, digest in expected.items():
        require(files[name] == digest, "Changed material: " + name)
    with zipfile.ZipFile(archive) as package:
        require(package.namelist() == list(files), "ZIP inventory mismatch")
        for name, digest in files.items():
            require(sha(package.read(name)) == digest, "ZIP digest mismatch: " + name)
        layout = json.loads(package.read("kit/layout.json"))
        origin = json.loads(package.read("release/origin.json"))
        require(layout["archiveSHA256"] == channel["release"], "Wrong runtime")
        require(all(origin[key] == channel[key] for key in ("release", "rid", "source", "approval")),
                "Wrong origin")


def asset(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest(), str(path.stat().st_size)


def build(commit, output, verify_tag):
    tree, rows = inventory(commit)
    raw = git("cat-file", "blob", rows["setup/channel.json"])
    require(sha(raw) == CHANNEL, "Wrong channel")
    c = json.loads(raw)
    destination = output.resolve()
    require(destination != ROOT and ROOT not in destination.parents, "Output must be external")
    destination.mkdir(exist_ok=False)
    archive = destination / c["asset"]
    files = material(rows, archive)
    verify(files, archive, c)
    manifest = destination / "EW-FILES.txt"
    manifest.write_bytes("".join(f"{digest}  {name}\n" for name, digest in files.items()).encode())
    sums = destination / "SHA256SUMS"
    a, m = asset(archive), asset(manifest)
    sums.write_bytes(f"{a[0]}  {archive.name}\n{m[0]}  {manifest.name}\n".encode())
    fields = ["EW.Setup/1", str(c["repositoryId"]), c["tag"], commit, tree, *a, *m, *asset(sums)]
    message = (" ".join(fields) + "\n").encode("ascii")
    if verify_tag:
        raw_tag = git("cat-file", "tag", "refs/tags/" + c["tag"])
        header, _, body = raw_tag.partition(b"\n\n")
        preamble = f'object {commit}\ntype commit\ntag {c["tag"]}\n'.encode()
        require(header.startswith(preamble) and body == message, "Tag does not seal these bytes")
    (destination / "tag-message.txt").write_bytes(message)
    print(message.decode(), end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-tag", action="store_true")
    build(**vars(parser.parse_args()))
