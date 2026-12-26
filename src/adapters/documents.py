"""Single-writer document adapter for a pre-provisioned private local directory.

The controller serializes ownership and revocation, pins directoryId, and
checks the preimage. No directory or file name ever comes from disk content.
Only CURRENT.json is replaced. Keep old generations as immutable archives.
"""
from pathlib import Path
import os
import stat
import tempfile

from core.decode import MAX_BYTES, canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, natural, require

_PAGES = ("current", "status", "handoff")
_ENTRY = "CURRENT.json"
_INDEX = "index.json"


def _identity(info):
    return [str(info.st_dev), str(info.st_ino), str(getattr(info, "st_birthtime_ns", 0))]


def _check(path, directory=False):
    info = path.lstat()
    require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "IDENTITY")
    if directory:
        require(stat.S_ISDIR(info.st_mode), "IDENTITY")
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "IDENTITY")
    return info


def directoryId(root):
    root = Path(root)
    require(root.is_absolute() and root.name and not root.drive.startswith("\\")
            and "~" not in str(root), "SCOPE")
    safe_relative("/".join(root.parts[1:]))
    for path in (*reversed(root.parents), root):
        info = _check(path, True)
    require(root.resolve(strict=True) == root, "IDENTITY")
    return digest([str(root), _identity(info)])


def _index(pages):
    require(pages.keys() == set(_PAGES), "SCHEMA")
    return {name + ".json": digest(pages[name]) for name in _PAGES}


def filesDigest(pages):
    return digest(_index(pages))


def documentEntry(cursor, ref):
    """A pointer computed from the committed Journal, never from a path hint."""
    generation = natural(cursor["generation"])
    return dict(schema="EW12/1", journal=ref, generation=generation,
                directory=f"generation-{generation}", files=cursor["files"])


def _read(path):
    before = _check(path)
    with path.open("rb") as stream:
        require(os.path.samestat(before, os.fstat(stream.fileno())), "IDENTITY")
        raw = stream.read(MAX_BYTES + 1)
    after = _check(path)
    require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns, "CONFLICT")
    try:
        value = strict_loads(raw)
        require(raw == canonical(value), "CONFLICT")
    except ValueError as exc:
        raise ValueError("CONFLICT") from exc
    return value, _identity(after)


def _generation(folder, entry):
    identity = _identity(_check(folder, True))
    names = {name + ".json" for name in _PAGES}
    require({p.name for p in folder.iterdir()} == names | {_INDEX}, "CONFLICT")
    index, index_id = _read(folder / _INDEX)
    require(type(index) is dict and index.keys() == names and digest(index) == entry["files"],
            "CONFLICT")
    pages, ids = {}, [identity, index_id]
    for name in _PAGES:
        filename = name + ".json"
        pages[name], file_id = _read(folder / filename)
        require(digest(pages[name]) == index[filename], "CONFLICT")
        ids.append(file_id)
    require(_identity(_check(folder, True)) == identity, "IDENTITY")
    return pages, ids


def inspectDocuments(root, rootId, *allowed):
    """Verify the one pointer and its exact four files. Never scan archives."""
    root = Path(root)
    require(directoryId(root) == rootId, "IDENTITY")
    try:
        pointer, pointer_id = _read(root / _ENTRY)
    except FileNotFoundError:
        require(None in allowed, "CONFLICT")
        return None, None, None
    expected = next((item for item in allowed if item and canonical(item) == canonical(pointer)), None)
    require(expected is not None, "CONFLICT")
    require(expected["directory"] == f"generation-{natural(expected['generation'])}", "IDENTITY")
    try:
        pages, ids = _generation(root / expected["directory"], expected)
    except FileNotFoundError as exc:
        raise ValueError("CONFLICT") from exc
    require(directoryId(root) == rootId and _identity(_check(root / _ENTRY)) == pointer_id, "IDENTITY")
    return expected, pages, digest([pointer, pointer_id, ids])


def inspectInterrupted(root, rootId, previous, before, entry):
    """Reconcile a pending generation without writing or advancing the pointer."""
    pointer, _, image = inspectDocuments(root, rootId, previous, entry)
    if pointer != entry:
        require(before == image, "CONFLICT")
        folder = Path(root) / entry["directory"]
        if os.path.lexists(folder):
            _generation(folder, entry)
    return pointer, image


def _write(path, data):
    raw = canonical(data)
    require(len(raw) <= MAX_BYTES, "SCOPE")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def publishDocuments(root, rootId, previous, before, entry, pages, *, check):
    """Resume the exact intent. An already switched pointer needs only a receipt."""
    root = Path(root)
    require(filesDigest(pages) == entry["files"], "STALE")
    pointer, _, image = inspectDocuments(root, rootId, previous, entry)
    if pointer == entry:
        return image
    require(before == image, "CONFLICT")
    check()
    folder = root / entry["directory"]
    with tempfile.TemporaryDirectory(prefix=".publish-", dir=root) as temp:
        stage = Path(temp)
        if not os.path.lexists(folder):
            new = stage / "new"
            new.mkdir()
            for name in _PAGES:
                _write(new / (name + ".json"), pages[name])
            _write(new / _INDEX, _index(pages))
            _generation(new, entry)
            check()
            require(directoryId(root) == rootId and not os.path.lexists(folder), "CONFLICT")
            os.rename(new, folder)
        _generation(folder, entry)
        candidate = stage / _ENTRY
        _write(candidate, entry)
        check()
        require(inspectDocuments(root, rootId, previous)[2] == before, "CONFLICT")
        check()
        os.replace(candidate, root / _ENTRY)
    return inspectDocuments(root, rootId, entry)[2]
