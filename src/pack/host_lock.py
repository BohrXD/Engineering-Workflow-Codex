"""Cross-project exclusion. A Windows kernel object follows the physical directory."""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import stat

from adapters.discovery import _absolute, _plain_directory
from core.snapshot import _probe, _identity, safe_relative
from core.store import require


def directory(value):
    path = _absolute(value)
    require(len(path.parts) > 1, 'SCOPE')
    safe_relative('/'.join(path.parts[1:]))
    require(_plain_directory(path) and path.resolve(strict=True) == path, 'IDENTITY')
    return path


def plain_read(path, limit=4 << 20):
    path = _absolute(path)
    directory(path.parent)
    safe_relative(path.name)
    before = _probe(path, lambda _: True)
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, 'SCOPE')
    with path.open('rb') as handle:
        expected = _identity(before)
        require(_identity(os.fstat(handle.fileno())) == expected, 'IDENTITY')
        data = handle.read(limit + 1)
        require(len(data) == before.st_size and _identity(os.fstat(handle.fileno())) == expected, 'STALE')
    require(_identity(_probe(path, lambda _: True)) == expected, 'STALE')
    return data


@contextmanager
def host_lock(root):
    require(os.name == 'nt', 'INCOMPATIBLE')
    path = directory(root)
    st = path.stat()
    require(st.st_dev and st.st_ino, 'IDENTITY')
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    create = api.CreateMutexW
    create.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    create.restype = wintypes.HANDLE
    close = api.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # Existence, not recursive mutex ownership, is the exclusion primitive.
    ctypes.set_last_error(0)
    handle = create(None, False, f'Global\\EngineeringWorkflow-{st.st_dev:x}-{st.st_ino:x}')
    error = ctypes.get_last_error()
    require(handle, 'UNAVAILABLE')
    try:
        require(error != 183, 'CONFLICT')  # ERROR_ALREADY_EXISTS
        require(os.path.samestat(st, directory(path).stat()), 'IDENTITY')
        yield
    finally:
        require(close(handle), 'UNAVAILABLE')
