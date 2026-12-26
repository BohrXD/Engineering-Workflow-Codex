# Windows x64. Recreate the exact accepted ZIP from the checked-out source.
[CmdletBinding()]
param(
    [ValidateSet('Prepare','preflight','withdraw','samples','stage','trial-open','trial-bind','trial-close','trial-cancel','restage','activate','check','recover','rollback','rollback-observe','uninstall')]
    [string] $Action = 'Prepare'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -lt 5) { throw 'Windows PowerShell 5.1 or PowerShell 7 on Windows is required.' }
$root = [IO.Path]::GetFullPath($PSScriptRoot)
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$layoutHash = '40b536c88b31d995e4ccdec0d1ad26f64e2825b30055444aaab69476148fec17'
$archiveHash = '3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82'

function Assert-EwRegularPath([string]$path) {
    $cursor = [IO.Path]::GetFullPath($path)
    while ($cursor) {
        $attr = [IO.File]::GetAttributes($cursor)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Linked location rejected: $cursor" }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}
function Assert-EwBytes([string]$path, [string]$expected) {
    Assert-EwRegularPath $path
    $stream = [IO.File]::OpenRead($path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
    if ($actual -cne $expected) { throw "Digest mismatch: $path" }
}
function Copy-EwStream([IO.Stream]$from, [string]$to) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to))
    $dest = [IO.File]::Open($to,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try { $from.CopyTo($dest) } finally { $dest.Dispose() }
}
function Copy-EwInput([string]$path, [string]$to) {
    $stream = [IO.File]::OpenRead($path)
    try { Copy-EwStream $stream $to } finally { $stream.Dispose() }
}

# Exact ZIP32 encoding of distribution/build.py. The approved archive uses
# stored files, a fixed DOS date, Unix 0644 regular files and no extra fields.
function Write-EwHeader($writer,$entry,[bool]$central,[long]$offset) {
    $name = $utf8.GetBytes([string]$entry.name)
    if ($central) {
        $writer.Write([uint32]0x02014b50)
        $writer.Write([uint16]788)
    } else { $writer.Write([uint32]0x04034b50) }
    $writer.Write([uint16]20)
    $writer.Write([uint16]$entry.flags)
    $writer.Write([uint16]0)
    $writer.Write([uint16]0)
    $writer.Write([uint16]33)
    $writer.Write([uint32]$entry.crc)
    $writer.Write([uint32]$entry.length)
    $writer.Write([uint32]$entry.length)
    $writer.Write([uint16]$name.Length)
    $writer.Write([uint16]0)
    if ($central) {
        $writer.Write([uint16]0)
        $writer.Write([uint16]0)
        $writer.Write([uint16]0)
        $writer.Write([uint32]2175008768)
        $writer.Write([uint32]$offset)
    }
    $writer.Write($name)
}
function New-EwArchive([string]$app,[string]$path,$entries) {
    $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    $w = [IO.BinaryWriter]::new($stream)
    try {
        $positions = @{}
        foreach ($entry in $entries) {
            $positions.Add($entry.name,$stream.Position)
            Write-EwHeader $w $entry $false 0
            $source = [IO.File]::OpenRead((Join-Path $app $entry.name))
            try { $source.CopyTo($stream) } finally { $source.Dispose() }
        }
        $start = $stream.Position
        foreach ($entry in $entries) { Write-EwHeader $w $entry $true $positions[$entry.name] }
        $size = $stream.Position - $start
        $w.Write([uint32]0x06054b50)
        $w.Write([uint32]0)
        $w.Write([uint16]$entries.Count)
        $w.Write([uint16]$entries.Count)
        $w.Write([uint32]$size)
        $w.Write([uint32]$start)
        $w.Write([uint16]0)
    } finally { $w.Dispose(); $stream.Dispose() }
}
function Test-EwKit([string]$dir,$layout) {
    Assert-EwRegularPath $dir
    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $layout.files) {
        [void]$expected.Add('app/'+$entry.name)
    }
    foreach ($key in $outputs.Keys) { [void]$expected.Add($key) }
    [void]$expected.Add($layout.archive)
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($dir)
    while ($pending.Count -gt 0) {
        foreach ($item in [IO.Directory]::EnumerateFileSystemEntries($pending.Pop())) {
            $a = [IO.File]::GetAttributes($item)
            if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Linked item: $item" }
            $rel = $item.Substring($dir.Length+1).Replace('\','/')
            if (($a -band [IO.FileAttributes]::Directory) -ne 0) {
                if (!$folders.Contains($rel)) { throw "Unknown directory: $rel" }
                $pending.Push($item)
            } elseif (!$expected.Remove($rel)) { throw "Unknown file: $rel" }
        }
    }
    if ($expected.Count -ne 0) { throw "Missing files in $dir" }
    foreach ($entry in $layout.files) { Assert-EwBytes (Join-Path $dir ('app/'+$entry.name)) $entry.sha256 }
    foreach ($key in $outputs.Keys) { Assert-EwBytes (Join-Path $dir $key) $outputs[$key] }
    Assert-EwBytes (Join-Path $dir $layout.archive) $archiveHash
}

$mapPath=Join-Path $root 'kit/layout.json'
Assert-EwBytes $mapPath $layoutHash
$layout=[IO.File]::ReadAllText($mapPath,$utf8) | ConvertFrom-Json
if ($layout.archiveSHA256 -cne $archiveHash -or $layout.files.Count -ne 146) { throw 'Unexpected release.' }
$extra=$layout.extra.PSObject.Properties
$outputs=@{'EW-Dependencies/supply.bin'=$layout.content}
foreach ($e in $extra) {
    Assert-EwBytes (Join-Path $root $e.Name) $e.Value
    if (!$e.Name.EndsWith('.gz')) { $outputs.Add($e.Name.Substring(4),$e.Value) }
}
$approval=[IO.File]::ReadAllText((Join-Path $root 'kit/approval.json'),$utf8) | ConvertFrom-Json
foreach ($e in $approval.files.PSObject.Properties) { Assert-EwBytes (Join-Path $root ('src/'+$e.Name)) $e.Value }
$folders=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($entry in $layout.files) {
    if (!$entry.source.StartsWith('node-v')) { Assert-EwBytes (Join-Path $root $entry.source) $entry.sha256 }
    $dir='app/'+$entry.name
    while ($dir.Contains('/')) {
        $dir=$dir.Substring(0,$dir.LastIndexOf('/'))
        [void]$folders.Add($dir)
    }
}
[void]$folders.Add('EW-Dependencies')
[void]$folders.Add('notices')
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$base=Join-Path $root '.ew-local'
if (![IO.Directory]::Exists($base)) { [void][IO.Directory]::CreateDirectory($base) }
Assert-EwRegularPath $base
$final=Join-Path $base $layout.version
if (![IO.Directory]::Exists($final)) {
    $temp=Join-Path $base ('prepare-'+[guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($temp)
    Assert-EwRegularPath $temp
    $app=Join-Path $temp 'app'
    $node=[IO.Compression.ZipFile]::OpenRead((Join-Path $root 'kit/entries/media/tools/node.zip'))
    try {
        foreach ($entry in $layout.files) {
            $dest=Join-Path $app $entry.name
            if ($entry.source.StartsWith('node-v')) {
                $member=$node.GetEntry($entry.source)
                if (!$member -or $member.Length -ne $entry.length) { throw 'Unexpected Node member.' }
                $body=$member.Open()
                try { Copy-EwStream $body $dest } finally { $body.Dispose() }
            } else { Copy-EwInput (Join-Path $root $entry.source) $dest }
        }
    } finally { $node.Dispose() }
    foreach ($e in $extra) {
        $dest=Join-Path $temp $e.Name.Substring(4)
        if ($e.Name.EndsWith('.gz')) {
            $raw=[IO.File]::OpenRead((Join-Path $root $e.Name))
            try {
                $gz=[IO.Compression.GZipStream]::new($raw,[IO.Compression.CompressionMode]::Decompress)
                try { Copy-EwStream $gz ($dest.Substring(0,$dest.Length-3)) } finally { $gz.Dispose() }
            } finally { $raw.Dispose() }
        } else { Copy-EwInput (Join-Path $root $e.Name) $dest }
    }
    New-EwArchive $app (Join-Path $temp $layout.archive) $layout.files
    Test-EwKit $temp $layout
    [IO.Directory]::Move($temp,$final)
}
Test-EwKit $final $layout
$kit=Join-Path $final 'app'
$package=Join-Path $final $layout.archive
if ($Action -eq 'Prepare') {
    [pscustomobject]@{Version=$layout.version; State='MEDIA_VERIFIED'; Archive=$package; SHA256=$archiveHash
        Instructions=(Join-Path $kit 'INSTALL.md'); Dependencies=(Join-Path $final 'EW-Dependencies')
        BuildInputs=(Join-Path $final 'approval.json'); InstallationStarted=$false} | ConvertTo-Json
    exit 0
}
# The signed installer is a Windows PowerShell 5.1 script. Run it in its own
# process, as Install.cmd does, without carrying over this script's strict mode.
$installer=Join-Path $kit 'Install.ps1'
$engine=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0'
Push-Location -LiteralPath $engine
try {
    .\powershell.exe -NoProfile -NonInteractive -File $installer -Archive $package -Digest $archiveHash -Action ($Action.ToLowerInvariant())
    $exitStatus=$LASTEXITCODE
} finally { Pop-Location }
exit $exitStatus
