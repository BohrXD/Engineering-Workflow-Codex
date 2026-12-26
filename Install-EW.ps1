# EW.Setup/1. Run only from a separately verified release tree.
[CmdletBinding(DefaultParameterSetName='Coordinator')]
param(
    [Parameter(ParameterSetName='Coordinator')]
    [ValidateSet('Install','Prepare','Plan','Status','Resume','Update','Rollback','Uninstall','Check','Preflight','Withdraw','Trial-Cancel','Trial-Live','Repair','Recover','Rollback-Observe')]
    [string] $Action = 'Install',
    [Parameter(ParameterSetName='Coordinator')]
    [switch] $HostInput,
    [Parameter(ParameterSetName='Legacy',Mandatory=$true)]
    [string] $LegacyAction
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($PSCmdlet.ParameterSetName -eq 'Legacy') {
    [ordered]@{state='BLOCKED';code='LEGACY_DISABLED';next='-Action Install / setup/host.md'} | ConvertTo-Json -Compress
    exit 2
}
if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess) { throw 'WIN64_REQUIRED' }
if ($Action -ne 'Prepare' -and !$HostInput) {
    [ordered]@{state='WAIT_SOURCE'; action=$Action; next='setup/host.md'; installationStarted=$false;
        repository='BohrXD/Engineering-Workflow-Codex'; tag='v1.2.0-d01.7.setup.3'; channel='preview'} | ConvertTo-Json -Compress
    exit 0
}
$root = [IO.Path]::GetFullPath($PSScriptRoot)
# Nested Windows PowerShell can inherit the module list of a newer edition.
# Verify bootstrap bytes without depending on an autoloaded Utility module.
function Get-EwSetupHash([string]$file) {
    $stream = [IO.File]::OpenRead($file)
    try {
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','') }
        finally { $algorithm.Dispose() }
    } finally { $stream.Dispose() }
}
function Get-EwAvailableBytes([string]$Path) {
    return [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).AvailableFreeSpace
}
function Get-EwMediaAttributes([string]$Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $null }
    catch [IO.DirectoryNotFoundException] { return $null }
    catch {
        throw ('MEDIA_PATH: Windows cannot access the planned media path ({0}). Use a short, writable local release directory.' -f
            $_.Exception.GetBaseException().GetType().Name)
    }
}
function Confirm-EwPrepareCapacity([string]$Root) {
    # The original preparer repeats these integrity checks before it writes.
    $cache = Join-Path $Root '.ew-local'
    $layoutPath = Join-Path $Root 'kit/layout.json'
    foreach ($location in @($Root,(Join-Path $Root 'kit'),(Join-Path $Root 'kit/EW-Dependencies'),$cache,$layoutPath)) {
        if ((Get-EwMediaAttributes $location) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'MEDIA_PATH: Use a regular local release directory without links.'
        }
    }
    if ((Get-EwSetupHash $layoutPath) -ine
        '40b536c88b31d995e4ccdec0d1ad26f64e2825b30055444aaab69476148fec17') { throw 'MEDIA_LAYOUT_CHANGED' }
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $layout = [IO.File]::ReadAllText($layoutPath,$utf8) | ConvertFrom-Json
    $ready = Join-Path $cache $layout.version
    $state = Get-EwMediaAttributes $ready
    if ($state -band [IO.FileAttributes]::ReparsePoint) {
        throw 'MEDIA_PATH: Use a regular local release directory without links.'
    }
    if ($state -band [IO.FileAttributes]::Directory) { return }
    if ($null -ne $state) { throw 'MEDIA_PATH: Prepared media path is occupied. Use a new release directory.' }

    $indexName = 'kit/EW-Dependencies/supply.json'
    $indexPath = Join-Path $Root $indexName
    if ((Get-EwMediaAttributes $indexPath) -band [IO.FileAttributes]::ReparsePoint) {
        throw 'MEDIA_PATH: Use a regular local release directory without links.'
    }
    if ((Get-EwSetupHash $indexPath) -ine $layout.extra.$indexName) { throw 'MEDIA_SUPPLY_CHANGED' }
    $index = [IO.File]::ReadAllText($indexPath,$utf8) | ConvertFrom-Json
    # Prepare uses a GUID of the same width and rebuilds a stored ZIP with no
    # extra fields. Count both the expanded app and its ZIP and the extra files.
    $work = Join-Path $cache ('prepare-' + ('0' * 32))
    [long]$required = 22
    foreach ($entry in $layout.files) {
        $required += 2 * [long]$entry.length + 76 + 2 * $utf8.GetByteCount($entry.name)
        $null = Get-EwMediaAttributes (Join-Path $work ('app/' + $entry.name))
        $null = Get-EwMediaAttributes (Join-Path $ready ('app/' + $entry.name))
    }
    foreach ($entry in $layout.extra.PSObject.Properties) {
        $name = $entry.Name
        $relative = $name.Substring(4)
        if ($name -eq 'kit/EW-Dependencies/supply.bin.gz') {
            $required += [long]$index.streams.public.size
            $relative = $relative.Substring(0,$relative.Length-3)
        } else {
            $extraPath = Join-Path $Root $name
            if ((Get-EwMediaAttributes $extraPath) -band [IO.FileAttributes]::ReparsePoint) {
                throw 'MEDIA_PATH: Use a regular local release directory without links.'
            }
            if ($name -ne $indexName -and (Get-EwSetupHash $extraPath) -ine $entry.Value) {
                throw 'MEDIA_EXTRA_CHANGED'
            }
            $required += [IO.FileInfo]::new($extraPath).Length
        }
        $null = Get-EwMediaAttributes (Join-Path $work $relative)
        $null = Get-EwMediaAttributes (Join-Path $ready $relative)
    }
    $null = Get-EwMediaAttributes (Join-Path $work $layout.archive)
    $null = Get-EwMediaAttributes (Join-Path $ready $layout.archive)
    $volume = [IO.Path]::GetPathRoot($Root)
    try { $available = Get-EwAvailableBytes $Root }
    catch { throw "MEDIA_VOLUME: Cannot check available space on $volume. Use a writable local release directory." }
    if ($available -lt $required) {
        throw "MEDIA_SPACE: Preparing on $volume requires at least $required bytes. Available: $available bytes. Free space there or acquire the verified release on another local drive."
    }
}
$preparer = Join-Path $root 'Prepare-EW.ps1'
if ((Get-EwSetupHash $preparer) -ine
    'bf2afcaa0962de150f299bc657658047d234487a6904945c09f8e21287c65436') {throw 'PREPARER_CHANGED'}
Confirm-EwPrepareCapacity $root
Push-Location -LiteralPath $root
try {
    $json = .\Prepare-EW.ps1 -Action Prepare
    if ($LASTEXITCODE -ne 0) {throw 'MEDIA'}
    $media = ($json -join [Environment]::NewLine) | ConvertFrom-Json
    if ($media.State -cne 'MEDIA_VERIFIED' -or $media.Version -cne '1.2.0-d01.7') { throw 'MEDIA' }
    if ($Action -eq 'Prepare') { $json; exit 0 }
    $folder = Join-Path $root '.ew-local\1.2.0-d01.7\app\media\tools\bin'
    $node = Join-Path $folder 'node.exe'
    if ((Get-EwSetupHash $node) -ine
        '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e') { throw 'NODE' }
    $launch = [Diagnostics.ProcessStartInfo]::new()
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.FileName = $node
    $launch.WorkingDirectory = $root
    $launch.Arguments = '--disable-warning=ExperimentalWarning setup\entry.mjs '+$Action.ToLowerInvariant()
    foreach ($k in @('PSModulePath','NODE_OPTIONS','NODE_PATH','NODE_COMPILE_CACHE','NODE_EXTRA_CA_CERTS')) {
        $launch.EnvironmentVariables.Remove($k)
    }
    $launch.RedirectStandardInput = $true
    $launch.RedirectStandardOutput = $true
    $child = [Diagnostics.Process]::Start($launch)
    try {
        $copy = $child.StandardOutput.BaseStream.CopyToAsync([Console]::OpenStandardOutput())
        try { [Console]::OpenStandardInput().CopyTo($child.StandardInput.BaseStream) }
        finally { $child.StandardInput.Close() }
        $child.WaitForExit()
        $copy.GetAwaiter().GetResult() | Out-Null
        $rc = $child.ExitCode
    } finally { $child.Dispose() }
} finally { Pop-Location }
exit $rc
