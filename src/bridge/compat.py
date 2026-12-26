"""Read-only host identity and capability discovery for EW/A1.

Only installed AppX registration and the live App's bundled server are sources.
The observation is evidence for the controller, never an execution grant.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from threading import Timer
import time
import xml.etree.ElementTree as ET

from core.decode import MAX_BYTES, canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, require

WINDOWS_APPS = Path("C:/Program Files/WindowsApps")
PLUGIN_PARENT = Path.home() / ".codex/plugins/cache/openai-curated-remote/superpowers"
_SYSTEM = Path("C:/Windows/System32")
_PS = _SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"
_APPX = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Appx\Appx.psd1'
$packages = @(Get-AppxPackage -Name OpenAI.Codex)
if ($packages.Count -ne 1) {exit 2}
$p = $packages[0]
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$processes = @(Get-Process | Where-Object {$_.SessionId -eq $session} | ForEach-Object {
    $path = $_.Path
    if ($path -like '*\OpenAI.Codex_*\app\*.exe') {
        [ordered]@{pid=$_.Id; path=$path}
    }
})
[ordered]@{
    name=$p.Name; publisher=$p.Publisher; family=$p.PackageFamilyName
    fullName=$p.PackageFullName; root=$p.InstallLocation; architecture=[string]$p.Architecture
    signature=[string]$p.SignatureKind; status=[string]$p.Status; version=[string]$p.Version
    processes=$processes
} | ConvertTo-Json -Compress -Depth 4
"""


def _environment():
    # Launch from the package or System32, never the caller's business tree.
    env = {key: os.environ[key] for key in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE")
           if key in os.environ}
    env.update(SystemRoot=str(_SYSTEM.parent), WINDIR=str(_SYSTEM.parent),
               PATH=str(_SYSTEM), PSModulePath=str(_PS.parent / "Modules"))
    return env


def _registration():
    current = subprocess.run([str(_PS), "-NoProfile", "-NonInteractive", "-Command", _APPX],
                             stdin=subprocess.DEVNULL, capture_output=True, cwd=_SYSTEM,
                             env=_environment(), timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
    require(current.returncode == 0, "MISSING")
    return strict_loads(current.stdout)


def _process_package(pid):
    """Return the live package identity, or None for a vanished or unpackaged helper."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = ctypes.c_void_p(kernel.OpenProcess(0x1000, False, pid))  # QUERY_LIMITED_INFORMATION
    if not handle.value and pid > 0 and ctypes.get_last_error() == 87:
        # ERROR_INVALID_PARAMETER for a PID gone since the process snapshot.
        return None
    require(handle.value, "STALE")
    try:
        code = ctypes.c_uint()
        require(kernel.GetExitCodeProcess(handle, ctypes.byref(code)), "STALE")
        if code.value != 259:  # STILL_ACTIVE
            return None
        name = ctypes.create_unicode_buffer(512)
        size = ctypes.c_uint(len(name))
        result = kernel.GetPackageFullName(handle, ctypes.byref(size), name)
        if result == 15700:  # APPMODEL_ERROR_NO_PACKAGE
            return None
        require(result == 0, "STALE")
        return name.value
    finally:
        kernel.CloseHandle(handle)


def checked_file(path, *, metadata=False):
    """Reject redirection at every component, including a substituted cache."""
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                "SCOPE")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and info.st_size > 0, "SCOPE")
    with path.open("rb") as file:
        require(os.path.samestat(info, os.fstat(file.fileno())), "STALE")
        if metadata:
            require(info.st_size <= MAX_BYTES, "SCOPE")
            result = file.read(MAX_BYTES + 1)
            require(len(result) == info.st_size, "STALE")
        else:
            result = hashlib.file_digest(file, "sha256").hexdigest()
    after = path.lstat()
    require(os.path.samestat(info, after) and after.st_size == info.st_size
            and after.st_mtime_ns == info.st_mtime_ns, "STALE")
    return result


def _desktop(component):
    current = _registration()
    contract = component["hostContract"]
    version = current["version"]
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version), "SCOPE")
    name = contract["name"]
    family = component["family"]
    full = f"{name}_{version}_{contract['architecture']}__{family.split('_')[-1]}"
    root = WINDOWS_APPS / full
    require(current["name"] == name and current["family"] == family and current["fullName"] == full
            and current["publisher"] == component["publisher"] and current["signature"] == contract["signature"]
            and current["architecture"].lower() == contract["architecture"]
            and current["status"] == "Ok" and Path(current["root"]) == root, "SCOPE")
    raw = checked_file(root / "AppxManifest.xml", metadata=True)
    manifest = ET.fromstring(raw)
    ns = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}"
    identities = manifest.findall(ns + "Identity")
    apps = manifest.findall(f"{ns}Applications/{ns}Application[@Id='App']")
    require(manifest.tag == ns + "Package" and len(identities) == len(apps) == 1, "SCOPE")
    identity = identities[0]
    require(identity.get("Name") == name and identity.get("Publisher") == component["publisher"]
            and identity.get("Version") == version and identity.get("ProcessorArchitecture") == contract["architecture"]
            and apps[0].get("EntryPoint") == "Windows.FullTrustApplication", "STALE")
    entry = safe_relative(apps[0].get("Executable", "").replace("\\", "/"))
    require(re.fullmatch(r"app/[^/]+\.exe", entry, re.IGNORECASE), "SCOPE")
    server = contract["server"]
    hashes = {key: checked_file(root / key) for key in (entry, server)}
    hashes["AppxManifest.xml"] = hashlib.sha256(raw).hexdigest()
    _check_processes(current, root, entry, server, full)
    return dict(version=version, root=str(root), family=family, fullName=full, entry=entry, files=hashes)


def _check_processes(current, root, entry, server, full):
    # A second read after App Server discovery prevents joining generations.
    require(current["fullName"] == full and Path(current["root"]) == root
            and current["status"] == "Ok", "STALE")
    live = {root / entry: [], root / server: []}
    for process in current["processes"]:
        path = Path(process["path"])
        require(path.is_relative_to(root), "STALE")
        if path in live:
            live[path].append(process["pid"])
    for ids in live.values():
        require(ids, "MISSING")
        # A standalone query can use the very same image as the App Server.
        # For each endpoint require a live packaged match and no other package.
        packages = {_process_package(pid) for pid in ids}
        packages.discard(None)
        require(packages == {full}, "STALE")


def _current_skills(exe):
    """Query the package's skills/list port without opening a conversation.

    Remote plugin discovery may finish after the initial handshake. Re-query
    the effective list, never pick the largest directory from cache.
    """
    cwd = exe.parent
    with subprocess.Popen([str(exe), "app-server", "--stdio"], cwd=cwd, env=_environment(),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as server:
        timeout = Timer(12, server.kill)
        timeout.start()

        def send(request):
            server.stdin.write(canonical(request))
            server.stdin.flush()

        def call(key, method, params):
            send(dict(id=key, method=method, params=params))
            while True:
                line = server.stdout.readline(MAX_BYTES + 1)
                require(line, "MISSING")
                row = strict_loads(line)
                if row.get("id") == key:
                    require("result" in row and "error" not in row, "MISSING")
                    return row["result"]

        try:
            call(1, "initialize", dict(clientInfo=dict(name="ew_probe", version="1.1.0")))
            send(dict(method="initialized"))
            for key, delay in enumerate((0, 0.5, 1.5, 2.5), 2):
                time.sleep(delay)
                data = call(key, "skills/list", dict(cwds=[str(cwd)], forceReload=True))["data"]
                require(len(data) == 1 and Path(data[0]["cwd"]) == cwd, "SCOPE")
                rows = data[0]["skills"]
                if any(skill["name"].startswith("superpowers:") for skill in rows):
                    return rows
            raise ValueError("MISSING")
        finally:
            try:
                server.stdin.close()
                server.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                server.kill()
                server.wait()
            finally:
                timeout.cancel()


def _plugin(component, entries, rows):
    contract = component["hostContract"]
    roots, skills = set(), {}
    for entry in sorted(entries):
        matches = [r for r in rows if r["name"] == "superpowers:" + entry]
        require(matches, "MISSING")
        require(len(matches) == 1, "CONFLICT")
        selected = matches[0]
        require(selected["pluginId"] == contract["pluginId"] and selected["scope"] == "user"
                and selected["enabled"] is True, "SCOPE")
        path = Path(selected["path"])
        require(path.is_relative_to(PLUGIN_PARENT), "SCOPE")
        parts = path.relative_to(PLUGIN_PARENT).parts
        require(len(parts) == 4 and parts[1:] == ("skills", entry, "SKILL.md"), "SCOPE")
        roots.add(parts[0])
    require(len(roots) == 1, "CONFLICT")
    version = roots.pop()
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version)
            and tuple(map(int, version.split("."))) >= tuple(map(int, component["version"].split(".")))
            and int(version.split(".")[0]) == contract["major"], "INCOMPATIBLE")
    root = PLUGIN_PARENT / version
    marker = strict_loads(checked_file(PLUGIN_PARENT / ".codex-remote-plugin-install.json", metadata=True))
    require(marker.get("schema_version") == 1 and marker.get("remote_plugin_id") == contract["remoteId"], "SCOPE")
    raw = checked_file(root / ".codex-plugin/plugin.json", metadata=True)
    manifest = strict_loads(raw)
    require(manifest.get("name") == component["id"] and manifest.get("version") == version
            and manifest.get("repository") == component["source"] and manifest.get("skills") == "./skills/", "SCOPE")
    for entry in sorted(entries):
        body = checked_file(root / "skills" / entry / "SKILL.md", metadata=True)
        lines = body.decode("utf-8-sig").splitlines()
        require(lines[0] == "---" and "---" in lines[1:], "SCOPE")
        header = lines[1:lines.index("---", 1)]
        require([line for line in header if line.startswith("name:")] == ["name: " + entry], "SCOPE")
        skills[entry] = hashlib.sha256(body).hexdigest()
    return dict(version=version, root=str(root), pluginId=contract["pluginId"], skills=skills,
                manifest=hashlib.sha256(raw).hexdigest(), installation=digest(marker))


def observe(components, entries):
    """Return fresh runtime evidence for just the requested host closure."""
    observed = {}
    try:
        if "codex" in components:
            desktop = observed["codex"] = _desktop(components["codex"])
        if "superpowers" in components:
            root = Path(desktop["root"])
            server = components["codex"]["hostContract"]["server"]
            observed["superpowers"] = _plugin(components["superpowers"], entries, _current_skills(root / server))
            _check_processes(_registration(), root, desktop["entry"], server, desktop["fullName"])
    except (OSError, subprocess.SubprocessError, ET.ParseError, KeyError, IndexError,
            TypeError, AttributeError) as exc:
        raise ValueError("MISSING") from exc
    return dict(components=observed, fingerprint=digest(observed))


def check_host(row, version, host):
    """Check the controller's current identity attestation against the A1 contract.

    The controller builds it from observe() after the OS/IPC checks above and
    binds the runtime fingerprint to its fresh capability probe.
    """
    contract = row.get("hostContract")
    if not contract:
        require(host == {}, "SCOPE")
        return
    require(type(host) is dict and type(version) is str, "SCHEMA")
    fingerprint = host.get("fingerprint")
    require(type(fingerprint) is str and re.fullmatch("[a-f0-9]{64}", fingerprint), "SCHEMA")
    if row["id"] == "codex":
        require(re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version), "SCOPE")
        expected = dict(family=row["family"], publisher=row["publisher"],
                        architecture=contract["architecture"], signature=contract["signature"])
    else:
        require(row["id"] == "superpowers" and
                re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version)
                and tuple(map(int, version.split("."))) >= tuple(map(int, row["version"].split(".")))
                and int(version.split(".")[0]) == contract["major"], "INCOMPATIBLE")
        expected = dict(pluginId=contract["pluginId"], remoteId=contract["remoteId"], enabled=True)
    require(canonical(host) == canonical(dict(expected, fingerprint=fingerprint)), "SCOPE")
