"""I21 用户技能登记。原件、活动引用和身份属于本机，不随发行内容复制。"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import os

from adapters.isolation import _dir
from core.decode import canonical, strict_loads
from core.store import digest, require
from distribution.transaction import _present, _read_optional, _set, ensure, inventory
from pack.build import sha
from pack.host_lock import directory, plain_read


@contextmanager
def exclusive(sid):
    """PS 在启动子进程后交出同一个用户互斥。子进程取得后独立重查原件。"""
    require(os.name == "nt", "INCOMPATIBLE")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMutexW
    create.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    create.restype = wintypes.HANDLE
    wait = kernel.WaitForSingleObject
    wait.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    wait.restype = wintypes.DWORD
    release, close = kernel.ReleaseMutex, kernel.CloseHandle
    release.argtypes = close.argtypes = [wintypes.HANDLE]
    handle = create(None, False, "Global\\EW.D01.Setup." + sid)
    require(handle, "CONFLICT")
    try:
        status = wait(handle, 5000)
        require(status in (0, 128), "CONFLICT")
        try:
            require(status == 0, "UNKNOWN")
            yield
        finally:
            require(release(handle), "UNKNOWN")
    finally:
        require(close(handle), "UNKNOWN")


def require_access(path):
    """检查现存父目录的实际创建权限，既不开文件目标，也不落探测文件。"""
    while not _present(path):
        require(path != path.parent, "SCOPE")
        path = path.parent
    directory(path)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    # FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY, share all, OPEN_EXISTING,
    # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
    handle = create(str(path), 0x06, 7, None, 3, 0x02200000, None)
    require(handle != wintypes.HANDLE(-1).value, "SCOPE")
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    require(kernel.CloseHandle(handle), "UNKNOWN")


class Bro:
    """只有签收的暂存目录可改名到空位。原有同内容目录从不转移所有权。"""

    def __init__(self, setup, checksum):
        self.setup = setup
        self.target = setup.home / ".codex/skills/bro"
        self.path = setup.inputs / "bro.json"
        self.op = setup.plan["operation"]
        self.checksum = checksum
        self.owner = dict(schema="EW.Bro/1", home=_dir(setup.home), account=digest(setup.account),
                          release=setup.artifact, supply=setup.slot.binding, sha256=checksum, before=None)
        self.record = self._read()

    def _read(self):
        raw = _read_optional(self.path)
        if raw is None:
            return None
        value = strict_loads(raw)
        require(raw == canonical(value) and value["phase"] in ("PREPARED", "BOUND", "RETIRING", "RETIRED")
                and all(value["owner"][k] == self.owner[k] for k in ("schema", "home", "account")), "IDENTITY")
        # A completed withdrawal owns no live path. The same user may install a rebuilt slot.
        if value["phase"] != "RETIRED":
            require(value["owner"] == self.owner, "IDENTITY")
        if value["phase"] in ("PREPARED", "RETIRING"):
            require(value["operation"] == self.op, "PENDING")
        return value

    def _update(self, **changes):
        before = self.record
        data = dict(before or {}, **changes)
        self.setup.guard()
        _set(self.path, canonical(before) if before else None, canonical(data))
        self.record = self._read()
        require(self.record == data, "STALE")

    def _actual(self, folder):
        require({p.name for p in directory(folder).iterdir()} == {"SKILL.md"}, "CONFLICT")
        raw = plain_read(folder / "SKILL.md")
        require(sha(raw) == self.checksum, "CONFLICT")
        rows = inventory(folder)
        require(rows["SKILL.md"][-1] == self.checksum, "STALE")
        return dict(folder=rows["/"][:2], file=rows["SKILL.md"])

    def _location(self, retiring=False):
        label = "kept-" if retiring else "new-"
        return self.setup.inputs / ("bro-" + label + digest(self.record["created"]))

    def inspect(self):
        require(self.setup.plan["access"]["bro"] is True and
                not _present(self.setup.home / ".agents/skills/bro"), "CONFLICT")
        record = self.record
        present = _present(self.target)
        if not record or record["phase"] == "RETIRED":
            if present:
                self._actual(self.target)
                return "SHARED"
            return "RETIRED" if record else "ABSENT"
        phase = record["phase"]
        if phase == "BOUND":
            require(present and record["identity"] == self._actual(self.target), "STALE")
        else:
            staging = self._location(phase == "RETIRING")
            if record["identity"] is None:
                require(phase == "PREPARED" and not present, "CONFLICT")
            else:
                require(present != _present(staging) and
                        self._actual(self.target if present else staging) == record["identity"], "STALE")
        return phase

    def ensure(self):
        phase = self.inspect()
        if phase in ("SHARED", "BOUND"):
            return phase
        require(self.setup.operation in ("samples", "stage", "restage")
                and "INSTALL" in self.setup.original["scope"] and phase != "RETIRING", "SCOPE")
        data = plain_read(self.setup.slot.file("skills/bro/SKILL.md"))
        require(sha(data) == self.checksum, "STALE")
        if phase != "PREPARED":
            require(not self.record or self.record["created"] != self.op, "CONFLICT")
            require(not any(_present(self.setup.inputs / ("bro-" + tag + digest(self.op)))
                            for tag in ("kept-", "new-")), "CONFLICT")
            if self.record:
                self.setup.guard()
                history = self.setup.inputs / ("bro-log-" + digest(self.record) + ".json")
                if not _present(history):
                    _set(history, None, canonical(self.record))
                require(plain_read(history) == canonical(self.record), "STALE")
            self._update(phase="PREPARED", operation=self.op, created=self.op, owner=self.owner,
                         identity=None, prior=digest(self.record))
        staging = self._location()
        if self.record["identity"] is None:
            if not _present(staging):
                self.setup.guard()
                staging.mkdir()
            require({p.name for p in directory(staging).iterdir()} <= {"SKILL.md"}, "CONFLICT")
            source = staging / "SKILL.md"
            if not _present(source):
                self.setup.guard()
                _set(source, None, data)
            self._update(identity=self._actual(staging))
        if not _present(self.target):
            ensure(self.target.parent, self.setup.guard)
            self.setup.guard()
            require(self.inspect() == "PREPARED", "STALE")
            staging.rename(self.target)
        require(self.inspect() == "PREPARED", "STALE")
        self._update(phase="BOUND")
        return self.inspect()

    def retire(self):
        phase = self.inspect()
        if phase in ("SHARED", "RETIRED", "ABSENT"):
            return phase
        require(self.setup.operation in ("trial-cancel", "uninstall", "rollback", "recover")
                and "RESTORE" in self.setup.original["scope"], "SCOPE")
        if self.setup.plan["references"]:
            return "REFERENCED"
        if phase == "PREPARED":
            # No unknown staging content is moved or discarded. Keep it for reconciliation.
            if not _present(self.target):
                self._update(phase="RETIRED", retained=_present(self._location()))
                return self.inspect()
            require(self.record["identity"] == self._actual(self.target), "STALE")
            phase = "BOUND"
        if phase == "BOUND":
            require(not _present(self._location(True)), "CONFLICT")
            self._update(phase="RETIRING", operation=self.op)
        require(self.inspect() == "RETIRING", "PENDING")
        if _present(self.target):
            self.setup.guard()
            self.target.rename(self._location(True))
        require(self.inspect() == "RETIRING", "STALE")
        self._update(phase="RETIRED")
        return self.inspect()
