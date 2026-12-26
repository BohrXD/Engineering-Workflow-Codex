# Verify this script independently before running it. It never starts installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReviewedSeal,
    [Parameter(Mandatory)][string]$Destination,
    [string]$LocalAssets
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$repo = 'BohrXD/Engineering-Workflow-Codex'
$repoId = 1512546798
$tag = 'v1.2.0-d01.7.setup.3'
$asset = 'EW-1.2.0-d01.7-Setup-1.0.0-preview.3-win-x64.zip'
$names = @($asset, 'EW-FILES.txt', 'SHA256SUMS')
$api = "https://api.github.com/repos/$repo"
$downloads = "https://github.com/$repo/releases/download/$tag"
$offline = $PSBoundParameters.ContainsKey('LocalAssets')
$seal = $ReviewedSeal.TrimEnd([char]13,[char]10)

function Confirm-EwSource([bool]$Valid) {
    if (!$Valid) { throw ('WAIT_SOURCE check ' + $MyInvocation.ScriptLineNumber) }
}

function Test-EwPath([string]$Path) {
    while ($Path) {
        $attr = [IO.File]::GetAttributes($Path)
        Confirm-EwSource (($attr -band [IO.FileAttributes]::ReparsePoint) -eq 0)
        $Path = [IO.Path]::GetDirectoryName($Path)
    }
}

function Get-EwPath([string]$Path) {
    Confirm-EwSource ($Path -cmatch '^[A-Za-z]:[\\/]' -and $Path.Substring(2) -notmatch '[:*?\[\]]')
    $full = [IO.Path]::GetFullPath($Path).TrimEnd([char]92)
    Confirm-EwSource ($full.Length -gt 3)
    return $full
}

function Get-EwHash([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# Metadata is read only from the exact GitHub API endpoints. For file bytes,
# follow a bounded number of redirects to GitHub's own asset delivery hosts.
function Wait-EwTransfer([Threading.Tasks.Task]$Task,[Threading.Tasks.Task]$Deadline) {
    $finished = [Threading.Tasks.Task]::WhenAny([Threading.Tasks.Task[]]@($Task,$Deadline)).GetAwaiter().GetResult()
    if ([object]::ReferenceEquals($finished,$Deadline)) {
        throw 'WAIT_SOURCE NETWORK_TIMEOUT: GitHub did not complete the response. Retry acquisition or use independently verified local assets.'
    }
}
function Get-EwBytes([uri]$Uri, [long]$Limit, [bool]$IsAsset) {
    $clock = [Threading.CancellationTokenSource]::new()
    $deadline = [Threading.Tasks.Task]::Delay([TimeSpan]::FromMinutes(5),$clock.Token)
    try {
        for ($i = 0; $i -lt 4; $i++) {
            Confirm-EwSource ($Uri.Scheme -ceq 'https' -and $Uri.IsDefaultPort -and !$Uri.UserInfo)
            if ($i -gt 0) {
                Confirm-EwSource ($IsAsset -and $Uri.Host -cin @('release-assets.githubusercontent.com','objects.githubusercontent.com'))
            }
            $headers = $http.GetAsync($Uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$clock.Token)
            Wait-EwTransfer $headers $deadline
            $reply = $headers.GetAwaiter().GetResult()
            try {
                if ([int]$reply.StatusCode -in @(301,302,303,307,308)) {
                    $Uri = $reply.Headers.Location
                    continue
                }
                Confirm-EwSource ([int]$reply.StatusCode -eq 200 -and $reply.Content.Headers.ContentLength -le $Limit)
                $body = $reply.Content.LoadIntoBufferAsync($Limit)
                Wait-EwTransfer $body $deadline
                $body.GetAwaiter().GetResult() | Out-Null
                $data = $reply.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                Confirm-EwSource ($data.Length -gt 0 -and $data.Length -le $Limit)
                return ,$data
            } finally { $reply.Dispose() }
        }
        throw 'WAIT_SOURCE'
    } finally { $clock.Cancel(); $clock.Dispose() }
}

function Get-EwRecord([string]$Suffix) {
    $raw = Get-EwBytes ([uri]($api+$Suffix)) 4194304 $false
    # ConvertFrom-Json can silently keep the last duplicate. Inspect property
    # names while the original, bounded UTF-8 object is still available.
    $quotas = [Xml.XmlDictionaryReaderQuotas]::new()
    $quotas.MaxDepth = 40
    $quotas.MaxStringContentLength = 4194304
    $quotas.MaxNameTableCharCount = 131072
    $reader = [Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($raw, $quotas)
    $levels = @{}
    try {
        while ($reader.Read()) {
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            $depth = $reader.Depth
            $type = $reader.GetAttribute('type')
            if ($depth -eq 0) { Confirm-EwSource ($type -ceq 'object') }
            elseif ($null -ne $levels[$depth-1]) {
                $name = $reader.GetAttribute('item')
                if ($null -eq $name) { $name = $reader.LocalName }
                Confirm-EwSource ($levels[$depth-1].Add($name))
            }
            $levels[$depth] = $null
            if ($type -ceq 'object') {
                $levels[$depth] = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
        }
    } finally { $reader.Dispose() }
    return ($utf8.GetString($raw) | ConvertFrom-Json)
}

function Get-EwRemote {
    $r = Get-EwRecord ''
    Confirm-EwSource ($r.id -isnot [string] -and $r.fork -is [bool])
    Confirm-EwSource ($r.id -eq $repoId -and $r.full_name -ceq $repo -and $r.owner.login -ceq 'BohrXD' -and $r.fork -eq $false)
    $ref = Get-EwRecord "/git/ref/tags/$tag"
    Confirm-EwSource ($ref.ref -ceq "refs/tags/$tag" -and $ref.object.type -ceq 'tag' -and $ref.object.sha -cmatch '^[a-f0-9]{40}$')
    $t = Get-EwRecord ("/git/tags/" + $ref.object.sha)
    Confirm-EwSource ($t.sha -ceq $ref.object.sha -and $t.tag -ceq $tag -and $t.object.type -ceq 'commit' -and $t.object.sha -ceq $pin.commit)
    Confirm-EwSource ($t.message -ceq $seal -or $t.message -ceq ($seal + [char]10))
    $c = Get-EwRecord ("/git/commits/" + $pin.commit)
    Confirm-EwSource ($c.sha -ceq $pin.commit -and $c.tree.sha -ceq $pin.tree)
    $release = Get-EwRecord "/releases/tags/$tag"
    Confirm-EwSource ($release.prerelease -is [bool] -and $release.draft -is [bool])
    Confirm-EwSource ($release.tag_name -ceq $tag -and $release.draft -eq $false -and $release.prerelease -eq $true)
    Confirm-EwSource ($release.target_commitish -ceq $pin.commit -and $release.assets.Count -eq 3)
    $items = foreach ($name in $names) {
        $a = @($release.assets | Where-Object { $_.name -ceq $name })
        Confirm-EwSource ($a.Count -eq 1)
        $a = $a[0]
        Confirm-EwSource ($a.state -ceq 'uploaded' -and $a.browser_download_url -ceq "$downloads/$name")
        Confirm-EwSource ($a.digest -ceq ('sha256:'+$expected[$name].hash) -and $a.size -eq $expected[$name].size)
        $a | Select-Object name,state,browser_download_url,digest,size
    }
    # Return only the fields used by resolveSource. No actor or download query strings.
    return @{
        repo=@{id=$r.id;full_name=$r.full_name;owner=@{login=$r.owner.login};fork=$r.fork}
        ref=@{ref=$ref.ref;object=@{type=$ref.object.type;sha=$ref.object.sha}}
        tag=@{tag=$t.tag;sha=$t.sha;object=@{type=$t.object.type;sha=$t.object.sha};message=$t.message}
        commit=@{sha=$c.sha;tree=@{sha=$c.tree.sha}}
        release=@{draft=$release.draft;prerelease=$release.prerelease;tag_name=$release.tag_name;target_commitish=$release.target_commitish;assets=$items}
    }
}

function Read-EwAsset([string]$Name) {
    $entry = $expected[$Name]
    if ($offline) {
        $path = [IO.Path]::Combine($local,$Name)
        Test-EwPath $path
        Confirm-EwSource ([IO.FileInfo]::new($path).Length -eq $entry.size)
        $data = [IO.File]::ReadAllBytes($path)
    } else {
        $data = Get-EwBytes ([uri]"$downloads/$Name") $entry.size $true
    }
    $memory = [IO.MemoryStream]::new($data,$false)
    try { $hash = Get-EwHash $memory } finally { $memory.Dispose() }
    Confirm-EwSource ($entry.size -eq $data.Length -and $hash -ceq $entry.hash)
    return ,$data
}

function Get-EwAvailableBytes([string]$Path) {
    return [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).AvailableFreeSpace
}
function Confirm-EwOutputPath([string]$Path) {
    try { [void][IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] {}
    catch [IO.DirectoryNotFoundException] {}
    catch {
        throw ('WAIT_SOURCE MEDIA_PATH: Windows cannot access the planned output ({0}). Choose a short, writable local destination.' -f
            $_.Exception.GetBaseException().GetType().Name)
    }
}
function Expand-EwFiles($Zip,[string]$Manifest) {
    $lines = $Manifest.Split([char]10)
    Confirm-EwSource ($lines[-1] -ceq '' -and $lines.Length -eq ($Zip.Entries.Count+1))
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [long]$required = 0
    for ($i = 0; $i -lt $Zip.Entries.Count; $i++) {
        $entry = $Zip.Entries[$i]
        $name = $entry.FullName
        Confirm-EwSource ($seen.Add($name) -and $name -cmatch '^[\w./-]+$')
        foreach ($segment in $name.Split([char]47)) {
            Confirm-EwSource ($segment -and !$segment.EndsWith('.') -and $segment -notmatch '^(\.git|\.ew-local|con|prn|aux|nul|com\d|lpt\d)(\.|$)')
        }
        Confirm-EwSource ($entry.Length -gt 0 -and $entry.Length -eq $entry.CompressedLength -and $entry.Length -le 134217728)
        Confirm-EwSource ($entry.ExternalAttributes -eq -2119958528)
        $path = [IO.Path]::GetFullPath([IO.Path]::Combine($out,$name))
        Confirm-EwSource ($path.StartsWith($out+'\',[StringComparison]::Ordinal))
        Confirm-EwOutputPath $path
        $required += $entry.Length
        $line = $lines[$i]
        Confirm-EwSource ($line.Length -gt 66 -and $line.Substring(64) -ceq ('  '+$name))
    }
    Confirm-EwSource ($seen.Contains('Install-EW.ps1') -and $seen.Contains('Prepare-EW.ps1') -and $seen.Contains('LICENSE'))
    $volume = [IO.Path]::GetPathRoot($out)
    try { $available = Get-EwAvailableBytes $out }
    catch { throw "WAIT_SOURCE MEDIA_VOLUME: Cannot check available space on $volume. Choose a writable local destination." }
    if ($available -lt $required) {
        throw "WAIT_SOURCE MEDIA_SPACE: Expanding on $volume requires at least $required bytes. Available: $available bytes. Free space there or choose another local destination."
    }
    New-Item -ItemType Directory -Path $out | Out-Null
    for ($i = 0; $i -lt $Zip.Entries.Count; $i++) {
        $entry = $Zip.Entries[$i]
        $path = [IO.Path]::GetFullPath([IO.Path]::Combine($out,$entry.FullName))
        $dir = [IO.Path]::GetDirectoryName($path)
        [void][IO.Directory]::CreateDirectory($dir)
        Test-EwPath $dir
        $dest = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            $src = $entry.Open()
            try { $src.CopyTo($dest) } finally { $src.Dispose() }
            $dest.Position = 0
            Confirm-EwSource ($dest.Length -eq $entry.Length -and (Get-EwHash $dest) -ceq $lines[$i].Substring(0,64))
        } finally { $dest.Dispose() }
    }
}

try {
    $fields = $seal.Split([char]32)
    Confirm-EwSource ($fields.Length -eq 11 -and $fields[0] -ceq 'EW.Setup/1' -and $fields[1] -ceq [string]$repoId -and $fields[2] -ceq $tag)
    foreach ($value in $fields[3..4]) {
        Confirm-EwSource ($value -cmatch '^[0-9a-f]{40}\z' -and $value -notmatch '^0+$')
    }
    $expected = @{}
    for ($i = 0; $i -lt 3; $i++) {
        $hash = $fields[5+2*$i]
        $count = $fields[6+2*$i]
        Confirm-EwSource ($hash -cmatch '^[0-9a-f]{64}\z' -and $hash -notmatch '^0+$' -and $count -cmatch '^[1-9][0-9]{0,8}\z')
        $max = if ($i -eq 0) { 536870912 } else { 4194304 }
        Confirm-EwSource ([long]$count -le $max)
        $expected[$names[$i]] = @{hash=$hash;size=[long]$count}
    }
    $pin = @{repository=$repo;repositoryId=$repoId;tag=$tag;commit=$fields[3];tree=$fields[4];sha256=$fields[5];size=[long]$fields[6]}
    $out = Get-EwPath $Destination
    Test-EwPath ([IO.Path]::GetDirectoryName($out))
    Confirm-EwSource (!(Test-Path -LiteralPath $out))
    Add-Type -AssemblyName System.IO.Compression
    if ($offline) {
        $local = Get-EwPath $LocalAssets
        Test-EwPath $local
    } else {
        Add-Type -AssemblyName System.Net.Http,System.Runtime.Serialization
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $http = [Net.Http.HttpClient]::new($handler)
        $http.Timeout = [Threading.Timeout]::InfiniteTimeSpan
        $http.DefaultRequestHeaders.UserAgent.ParseAdd('EW-Setup/1.0')
    }
    try {
        if (!$offline) { $remote = Get-EwRemote }
        $sums = $utf8.GetString((Read-EwAsset 'SHA256SUMS'))
        $text = $fields[5]+'  '+$asset+[char]10+$fields[7]+'  EW-FILES.txt'+[char]10
        Confirm-EwSource ($sums -ceq $text)
        $manifest = $utf8.GetString((Read-EwAsset 'EW-FILES.txt'))
        $archive = Read-EwAsset $asset
    } finally { if (!$offline) { $http.Dispose() } }
    $memory = [IO.MemoryStream]::new($archive,$false)
    try {
        $zip = [IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read,$true)
        try { Expand-EwFiles $zip $manifest } finally { $zip.Dispose() }
        $memory.Position = 0
        $observed = $pin.Clone()
        $observed.sha256 = Get-EwHash $memory
        $observed.size = $memory.Length
    } finally { $memory.Dispose() }
    $result = @{channel='preview';offline=$offline;observed=$observed}
    if (!$offline) { $result.remote = $remote }
    $result | ConvertTo-Json -Depth 9 -Compress
} catch {
    # Never print redirect URLs or claim an incomplete extraction is suitable.
    if ($_.Exception.Message -cmatch '^WAIT_SOURCE (?:check [0-9]+$|(?:NETWORK_TIMEOUT|MEDIA_PATH|MEDIA_VOLUME|MEDIA_SPACE):)') { throw $_.Exception.Message }
    throw ('WAIT_SOURCE: verification stopped at line ' + $_.InvocationInfo.ScriptLineNumber)
}
