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
        repository='BohrXD/Engineering-Workflow-Codex'; tag='v1.2.0-d01.7.setup.2'; channel='preview'} | ConvertTo-Json -Compress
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
$preparer = Join-Path $root 'Prepare-EW.ps1'
if ((Get-EwSetupHash $preparer) -ine
    'bf2afcaa0962de150f299bc657658047d234487a6904945c09f8e21287c65436') {throw 'PREPARER_CHANGED'}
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
