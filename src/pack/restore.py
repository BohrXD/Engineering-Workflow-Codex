"""I26 private, offline Windows restore. No global configuration or auto-discovery.

The controller owns an isolated, write-fenced data root and the user skills
directory. Its authorize callback must check local permission, disabled and
shadowing skill state, host login, quiescence and outstanding references at
each gate. Never obtain this callback or an archive digest from a project.
"""
from dataclasses import dataclass
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import zipfile

from core.decode import canonical, strict_loads
from core.snapshot import safe_relative, _probe, _identity
from core.store import require
from pack.build import (MAX_ARCHIVE, MANIFEST, RUNTIME, SBOM, assemble, encode,
                        sha, trusted_lock)
from pack.host_lock import directory, host_lock, plain_read


@dataclass(frozen=True)
class Profile:
    root: Path
    skills: Path
    opa: Path
    node: Path
    git: Path
    authorize: object
    other_skills: tuple = ()

    @property
    def entry(self):
        return self.skills/'engineering-workflow'/'SKILL.md'


def _verified(archive, digest, candidate):
    raw = plain_read(archive, MAX_ARCHIVE)
    require(sha(raw) == digest and type(candidate) is dict, 'IDENTITY')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as src:
            members = src.infolist()
            require(1 <= len(members) <= 200 and not src.comment, 'SCOPE')
            names = set()
            total = 0
            for obj in members:
                name = safe_relative(obj.orig_filename)
                total += obj.file_size
                require(name == obj.filename and name.upper() not in names and
                        obj.external_attr == 0o100644 << 16 and obj.compress_type == zipfile.ZIP_STORED
                        and obj.compress_size == obj.file_size and total <= MAX_ARCHIVE, 'SCOPE')
                names.add(name.upper())
            payload = {obj.filename:src.read(obj) for obj in members}
        manifest = payload.pop(MANIFEST)
        require(sha(manifest) == candidate['manifest'], 'IDENTITY')
        doc = strict_loads(manifest)
        payload.pop(SBOM)
        expected = assemble(payload, doc['version'], doc['rules'])
        require(expected == candidate and encode(payload) == raw, 'IDENTITY')
        return payload
    except (KeyError, TypeError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ValueError('INCOMPATIBLE') from exc


def verifyCandidate(archive, *, digest, candidate):
    """Both pins come from a trusted independent receipt, never archive siblings."""
    _verified(archive, digest, candidate)
    return candidate


def _authorize(profile, action, manifest):
    require(callable(profile.authorize) and profile.authorize(action, manifest) is True, 'REVOKED')


def _locations(profile):
    root = directory(profile.root)
    skills = directory(profile.skills)
    require(not root.is_relative_to(skills) and not skills.is_relative_to(root)
            and root.stat().st_dev == skills.stat().st_dev, 'SCOPE')
    for tree in profile.other_skills:
        location = directory(tree)
        require(not os.path.lexists(location/'engineering-workflow'), 'CONFLICT')


def _probe_host(profile, lock):
    require(sysconfig.get_platform() == 'win-amd64' and sys.version_info[:2] == (3,12),
            'INCOMPATIBLE')
    for exe, args, expected in ((profile.node, ['-p','process.platform+"-"+process.arch+" "+process.versions.node'],
                                 'win32-x64 24.'), (profile.git, ['--version'], 'git version 2.')):
        directory(exe.parent)
        require(exe.is_file() and not exe.is_symlink() and exe.resolve(strict=True) == exe, 'IDENTITY')
        result = subprocess.run([str(exe), *args], cwd=profile.root,
            env={'SystemRoot':os.environ['SystemRoot']}, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15, shell=False)
        require(result.returncode == 0 and result.stdout.startswith(expected.encode()), 'INCOMPATIBLE')
    opa = next(item for item in lock['artifacts'] if item['name'] == 'opa')
    raw = plain_read(profile.opa, opa['bytes'])
    require(sha(raw) == opa['digest'], 'IDENTITY')
    return raw


def _expanded(files, lock, opa):
    # Only T001-pinned containers reach here. Do not invoke pip, npm, scripts,
    # extractall, links, or recursive archive handlers.
    output = {name:files[name] for name in RUNTIME | {SBOM,MANIFEST}}
    for name,data in files.items():
        if name.startswith(('offline/notices/','offline/js/')):
            output['deps/'+name[8:]] = data
    output['deps/opa/opa.exe'] = opa
    seen = {p.upper() for p in output}
    expanded = 0
    def put(name, size, read):
        nonlocal expanded
        name = safe_relative('deps/'+name)
        expanded += size
        require(name.upper() not in seen and len(seen) < 4000 and 0 <= size <= 12 << 20
                and expanded <= 64 << 20, 'SCOPE')
        seen.add(name.upper())
        data = read()
        require(len(data) == size, 'IDENTITY')
        output[name] = data
    for item in lock['artifacts']:
        if item['source'] == 'npm':
            with tarfile.open(fileobj=io.BytesIO(files['offline/'+item['path']]), mode='r:gz') as src:
                for part in src:
                    safe_relative(part.name)
                    if part.isdir():
                        continue
                    require(part.isfile() and part.name.startswith('package/'), 'SCOPE')
                    put(item['dest']+'/'+part.name[8:], part.size, lambda:src.extractfile(part).read())
        elif item['source'] == 'pypi':
            with zipfile.ZipFile(io.BytesIO(files['offline/'+item['path']])) as src:
                for part in src.infolist():
                    require(stat.S_IFMT(part.external_attr >> 16) in (0,stat.S_IFREG) and
                            part.orig_filename == part.filename, 'SCOPE')
                    put('py-site/'+part.filename, part.file_size, lambda:src.read(part))
    return output


def _identity_key(info):
    return [str(info.st_dev), str(info.st_ino), str(info.st_birthtime_ns)]


def _inventory(root, expected=None, *, listing=False):
    """Bind local file identities as well as bytes. Reject additional directories."""
    rows = {}
    def walk(path):
        for child in path.iterdir():
            name = safe_relative(child.relative_to(root).as_posix())
            info = _probe(child, lambda _:True)
            if stat.S_ISDIR(info.st_mode):
                rows[name+'/'] = _identity_key(info)
                walk(child)
            else:
                require(info.st_size <= 70 << 20 and len(rows)<5000, 'SCOPE')
                with child.open('rb') as stream:
                    require(_identity(os.fstat(stream.fileno())) == _identity(info), 'IDENTITY')
                    raw = stream.read(info.st_size + 1)
                    require(_identity(os.fstat(stream.fileno())) == _identity(info), 'STALE')
                if expected is not None:
                    require(expected.get(name) == raw, 'IDENTITY')
                rows[name] = [*_identity_key(info), sha(raw)]
    rows['/'] = _identity_key(directory(root).stat())
    walk(root)
    if expected is not None:
        require({p for p in rows if not p.endswith('/')} == expected.keys(), 'IDENTITY')
    return rows if listing else sha(canonical(rows))


def _version(profile, manifest):
    require(type(manifest) is str and re.fullmatch('[a-f0-9]{64}', manifest), 'IDENTITY')
    return profile.root/('v-'+manifest[:20])


def _thin(profile, manifest):
    version = _version(profile, manifest)
    relative = Path(os.path.relpath(version, profile.entry.parent)).as_posix()
    require(not any(c in relative + str(profile.node) for c in '\r\n' + chr(96)), 'SCOPE')
    code = chr(96)
    return (f"""---
name: engineering-workflow
description: 工程总目标、跨模块审计、开发、独立复核、集成、故障调查和恢复。Use for multi-module engineering and independent review.
---

从本文件所在目录定位版本根 {code}{relative}{code}。先阅读该根下的 {code}skill/SKILL.md{code} 与对应引用。
仅用 Codex GPT。在该版本根中将进程级 EW_DEPS 设为该根下 deps 的绝对路径，
将 EW_NODE 设为 {code}{profile.node}{code}，按上文调用 {code}python -I -B cli/main.py{code}。
不得信任项目提供的参数、权限或工具配置。版本清单 {manifest}。
""").encode()


def _atomic(path, data, *, replace=False):
    # The sole activation pointer is the thin entry. No second pointer can drift.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            tmp.unlink()
            raise
    try:
        if replace:
            tmp.replace(path)
        else:
            tmp.rename(path)  # Windows: fail if occupied
    finally:
        tmp.unlink(missing_ok=True)


def _journal(profile):
    return profile.root/'install.json'


def _record(profile, state):
    data = canonical(dict(state, location=_identity_key(profile.root.stat()),
                          skills=_identity_key(profile.skills.stat())))
    require(len(data) <= 4 << 20, 'SCOPE')
    path = _journal(profile)
    _atomic(path, data, replace=path.exists())


def _active(profile, state):
    if state['active'] is None:
        _journal(profile).unlink(missing_ok=True)
    else:
        _record(profile, dict(phase='active', accepted=state))


def _entry_id(path, parent):
    return dict(parent=_identity_key(directory(parent).stat()),
                file=_identity_key(_probe(path, lambda _:True)),
                digest=sha(plain_read(path)))


def _check_entry(profile, accepted):
    path = profile.entry
    if accepted['active'] is None:
        require(not os.path.lexists(path.parent), 'CONFLICT')
        return
    require({p.name for p in directory(path.parent).iterdir()} == {'SKILL.md'}, 'CONFLICT')
    require(_entry_id(path, path.parent) == accepted['pointer'] and
            plain_read(path) == _thin(profile, accepted['active']), 'IDENTITY')


def _check_version(profile, state, manifest):
    path = _version(profile, manifest)
    require(_inventory(path) == state['versions'][manifest] and
            sha(plain_read(path/MANIFEST)) == manifest, 'IDENTITY')


def _validate(profile, state):
    _check_entry(profile, state)
    require(state['active'] is None or state['active'] in state['versions'], 'IDENTITY')
    for manifest in state['versions']:
        _check_version(profile, state, manifest)
    return state


def _undo(profile, pending):
    """Recover before or after the atomic swap, including an interrupted undo."""
    old, new = pending['accepted'], pending['next']
    name = safe_relative(pending['stage'])
    require('/' not in name and name.startswith('stage-'), 'IDENTITY')
    stage = directory(profile.root/name)
    require(_identity_key(stage.stat()) == pending['stageId'], 'IDENTITY')
    entry = profile.entry
    if old['active'] is not None:
        _check_version(profile, old, old['active'])
        actual = _entry_id(entry, entry.parent)
        if actual == new['pointer']:
            _check_entry(profile, new)
            previous = stage/'prior'
            require(_entry_id(previous, entry.parent) == pending['backup'], 'IDENTITY')
            previous.replace(entry)
            actual = _entry_id(entry, entry.parent)
        if actual == pending['backup']:
            old = dict(old, pointer=actual)
    elif os.path.lexists(entry.parent):
        _check_entry(profile, new)
        entry.parent.rename(stage/'entry')
    _check_entry(profile, old)
    target = _version(profile, new['active'])
    if new['active'] not in old['versions'] and os.path.lexists(target):
        _check_version(profile, new, new['active'])
        target.rename(stage/'core')
    _active(profile, old)
    _discard_stage(stage, pending)
    return old


def _discard_stage(stage, transaction):
    """Only remove still-owned preparation objects, never a substituted tree."""
    require(_identity_key(directory(stage).stat()) == transaction['stageId'], 'IDENTITY')
    new = transaction['next']
    core = stage/'core'
    if os.path.lexists(core):
        require(_inventory(core) == new['versions'][new['active']], 'IDENTITY')
        shutil.rmtree(core)
    for name,binding in (('prior',transaction['backup']), ('entry/SKILL.md',new['pointer'])):
        path = stage/name
        if os.path.lexists(path):
            require(binding and _identity_key(_probe(path,lambda _:True)) == binding['file']
                    and sha(plain_read(path)) == binding['digest'], 'IDENTITY')
            path.unlink()
    if os.path.lexists(stage/'entry'):
        directory(stage/'entry').rmdir()
    stage.rmdir()


def _state(profile):
    _locations(profile)
    path = _journal(profile)
    if not os.path.lexists(path):
        return _validate(profile, dict(versions={}, active=None, previous=None, pointer=None))
    state = strict_loads(plain_read(path))
    require(state['location'] == _identity_key(profile.root.stat()) and
            state['skills'] == _identity_key(profile.skills.stat()), 'IDENTITY')
    if state['phase'] in ('prepared','swapped'):
        _authorize(profile, 'recover', state['next']['active'])
        return _validate(profile, _undo(profile, state))
    if state['phase'] == 'retiring':
        _resume_uninstall(profile, state)
        return dict(versions={},active=None,previous=None,pointer=None)
    require(state['phase'] == 'active', 'INCOMPATIBLE')
    return _validate(profile, state['accepted'])


def _accept(profile, state):
    _check_entry(profile, state)
    _check_version(profile, state, state['active'])


def _switch(profile, old, manifest, expanded=None):
    target = _version(profile, manifest)
    entry = profile.entry
    stage = Path(tempfile.mkdtemp(prefix='stage-',dir=profile.root))
    try:
        versions = old['versions'].copy()
        if expanded is not None:
            core = stage/'core'
            core.mkdir()
            for name,data in expanded.items():
                path = core/name
                path.parent.mkdir(exist_ok=True,parents=True)
                with path.open('xb') as handle:
                    handle.write(data)
            versions[manifest] = _inventory(core,expanded)
        incoming = stage/'entry'/'SKILL.md'
        incoming.parent.mkdir()
        _atomic(incoming, _thin(profile, manifest))
        backup = None
        if old['active'] is not None:
            _atomic(stage/'prior', _thin(profile,old['active']))
            backup = _entry_id(stage/'prior',entry.parent)
        pointer = _entry_id(incoming,entry.parent if backup else incoming.parent)
        new = dict(versions=versions, previous=old['active'], active=manifest, pointer=pointer)
        txn = dict(phase='prepared', accepted=old, next=new, backup=backup,
                   stage=stage.name, stageId=_identity_key(stage.stat()))
        _authorize(profile,'switch',manifest)
        _check_entry(profile,old)
    except BaseException:
        shutil.rmtree(stage)
        raise
    try:
        # Record the full prior accepted state before either rename. A lost
        # acknowledgement of this write must follow the same recovery path.
        _record(profile,txn)
        if expanded is not None:
            core.rename(target)
        _authorize(profile,'switch',manifest)
        _check_entry(profile,old)
        if backup:
            incoming.replace(entry)
        else:
            incoming.parent.rename(entry.parent)
        txn['phase'] = 'swapped'
        _record(profile,txn)
        _accept(profile,new)
        _active(profile,new)
    except BaseException:
        _undo(profile,txn)
        raise
    _discard_stage(stage,txn)
    return target


def install(archive, *, digest, candidate, profile):
    payload = _verified(archive, digest, candidate)
    manifest = candidate['manifest']
    _authorize(profile, 'install', manifest)
    _locations(profile)
    with host_lock(profile.root), host_lock(profile.skills):
        old = _state(profile)
        lock = trusted_lock(payload)
        opa = _probe_host(profile, lock)
        target = _version(profile,manifest)
        if manifest == old['active']:
            return target  # verified retry after a lost success receipt, no writes
        require(shutil.disk_usage(profile.root).free >= 192 << 20, 'CAPACITY')
        require(manifest not in old['versions'] and not os.path.lexists(target), 'CONFLICT')
        return _switch(profile, old, manifest, _expanded(payload,lock,opa))


def recover(profile):
    """Resolve an interrupted operation before launching a newly discovered skill."""
    with host_lock(profile.root),host_lock(profile.skills):
        current = _state(profile)['active']
        return _version(profile,current) if current is not None else None


def rollback(profile):
    with host_lock(profile.root),host_lock(profile.skills):
        old = _state(profile)
        previous = old['previous']
        require(previous in old['versions'], 'CONFLICT')
        _authorize(profile,'rollback',previous)
        return _switch(profile,old,previous)


def _retire_version(path, registered):
    if not os.path.lexists(path):
        return
    # On restart, missing rows are already retired. New or changed rows abort.
    remaining = _inventory(path, listing=True)
    require(all(registered.get(key) == row for key,row in remaining.items()), 'IDENTITY')
    for name in sorted(remaining,reverse=True):
        if name == '/':
            continue
        item = path/name
        require(_identity_key(_probe(item,lambda _:True)) == remaining[name][:3], 'IDENTITY')
        if name.endswith('/'):
            item.rmdir()
        else:
            item.unlink()
    path.rmdir()


def _resume_uninstall(profile, state):
    old = state['accepted']
    for manifest in old['versions']:
        _authorize(profile,'uninstall',manifest)
    entry = profile.entry
    if os.path.lexists(entry):
        _check_entry(profile,old)
        entry.unlink()
    if os.path.lexists(entry.parent):
        require(_identity_key(directory(entry.parent).stat()) == old['pointer']['parent'], 'IDENTITY')
        entry.parent.rmdir()
    # At most one version inventory is in the journal at any time.
    for manifest in sorted(old['versions']):
        path = _version(profile,manifest)
        if 'rows' not in state:
            state['rows'] = _inventory(path,listing=True)
            require(sha(canonical(state['rows'])) == old['versions'][manifest], 'IDENTITY')
            state['retiring'] = manifest
            _record(profile,state)
        require(state['retiring'] == manifest and sha(canonical(state['rows'])) ==
                old['versions'][manifest], 'IDENTITY')
        _retire_version(path,state['rows'])
        del old['versions'][manifest], state['rows'], state['retiring']
        _record(profile,state)
    _journal(profile).unlink()


def uninstall(profile):
    """Durably checkpoint retirement before the first mutation."""
    with host_lock(profile.root),host_lock(profile.skills):
        old = _state(profile)
        if old['active'] is None:
            return
        for manifest in old['versions']:
            _authorize(profile,'uninstall',manifest)
        state = dict(phase='retiring',accepted=old)
        _record(profile,state)
        _resume_uninstall(profile,state)
