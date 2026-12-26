"""I05 host inventory and grant-gated, metadata-only project layout probes."""

from hashlib import sha256
from pathlib import Path
import re
import stat

from core.decode import MAX_BYTES

_METHODS = ("bmad", "spec-kit", "superpowers", "gstack", "omx")
_HOST_CAPABILITIES = ("tool-list", "write-boundary", "independent-trace")
_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_GPT = re.compile(r"gpt-[0-9][A-Za-z0-9._-]{0,123}")


def _absolute(path):
    path = Path(path)
    if (not path.is_absolute() or ".." in path.parts
            or path.drive.startswith("\\") or any(":" in part for part in path.parts[1:])):
        raise ValueError("SCOPE")
    return path


def _is_kind(path, kind):
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise ValueError("UNAVAILABLE") from exc
    # Windows junctions and other reparse points are not always symlinks.
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return kind(info.st_mode)


def _plain_directory(path):
    return all(_is_kind(part, stat.S_ISDIR)
               for part in (*reversed(path.parents), path))


def _matches_entry(root, digest):
    if not _plain_directory(root):
        return False
    entry = root / "SKILL.md"
    if not _is_kind(entry, stat.S_ISREG):
        return False
    try:
        with entry.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except OSError:
        return False
    return 0 < len(raw) <= MAX_BYTES and sha256(raw).hexdigest() == digest


def _ids(values, pattern, gap, gaps):
    result = set()
    for value in values:
        if isinstance(value, str) and pattern.fullmatch(value):
            result.add(value)
        else:
            gaps.append(gap)
    return sorted(result)


def inspect_host(trusted_roots, models, surfaces):
    """Return Inventory from controller data, never from a project or user payload.

    trusted_roots maps known method IDs to (absolute SKILL.md parent, verified
    Artifact). Only controller-protected roots and upstream verified artifacts
    may be passed. The digest binds the installed entry, not its execution.
    models and surfaces are positive observations supplied by the trusted host.
    The three capability IDs require separate observations: reading the tool
    list, enforcing a worker write boundary, and independently verifying the
    activity trace. A surface identity alone proves none of these capabilities.
    """
    methods = []
    gaps = []
    if any(method not in _METHODS for method in trusted_roots):
        gaps.append("unknown-method")
    for method in _METHODS:
        binding = trusted_roots.get(method)
        if binding is not None:
            root, artifact = binding
            if artifact["name"] == method and _matches_entry(_absolute(root), artifact["digest"]):
                methods.append(artifact)
                continue
        gaps.append("missing-method." + method)
    models = _ids(models, _GPT, "unsupported-model", gaps)
    surfaces = _ids(surfaces, _ID, "unsupported-surface", gaps)
    if not models:
        gaps.append("missing-model")
    gaps.extend("missing-surface." + capability for capability in _HOST_CAPABILITIES
                if capability not in surfaces)
    return {"methods": methods, "models": models, "surfaces": surfaces, "gaps": sorted(set(gaps))}


def inspect_project(path, authorize_read):
    """Return ordered relative documentation entries, using I04-backed authority.

    authorize_read(absolute_path) must return True for the project root and
    each candidate. This is a layout observation only. A later file reader
    must reauthorize and check the file identity at its own use boundary.
    """
    root = _absolute(path)
    if not callable(authorize_read) or authorize_read(root) is not True:
        raise ValueError("SCOPE")
    if not _plain_directory(root):
        raise ValueError("UNAVAILABLE")

    def present(relative, kind):
        parent = root
        parts = Path(relative).parts
        for part in parts[:-1]:
            parent = parent / part
            if authorize_read(parent) is not True or not _is_kind(parent, stat.S_ISDIR):
                return False
        entry = root / relative
        return authorize_read(entry) is True and _is_kind(entry, kind)

    entries = ["AGENTS.md"] if present("AGENTS.md", stat.S_ISREG) else []
    if present(".specify", stat.S_ISDIR):
        layout = "spec-kit"
        candidates = ((".specify/memory/constitution.md", stat.S_ISREG), ("specs", stat.S_ISDIR))
    else:
        layout = "ordinary"
        candidates = (("README.md", stat.S_ISREG), ("docs", stat.S_ISDIR))
    entries.extend(relative for relative, kind in candidates if present(relative, kind))
    return {"layout": layout, "entries": entries}
