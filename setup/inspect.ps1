# Read only OS identity. The signed application and installer repeat their checks.
[CmdletBinding()]param([string]$MeasurePath)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if (![Environment]::Is64BitProcess) { throw 'X64_REQUIRED' }
Add-Type -TypeDefinition @"
using Microsoft.Win32.SafeHandles;
using System;
using System.Runtime.InteropServices;
public static class EwSetupIdentity {
    [DllImport("kernel32.dll", EntryPoint="CreateFileW", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle OpenDirectory(string path, uint access, uint share, IntPtr sec, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int info, IntPtr result, uint length);
    public static string[] Read(string path) {
        using (var file=OpenDirectory(path,128,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)) {
            if(file.IsInvalid) throw new InvalidOperationException("FOLDER_ID");
            IntPtr buf=Marshal.AllocHGlobal(40);
            try {
                if(!GetFileInformationByHandleEx(file,18,buf,24)) throw new InvalidOperationException("VOLUME_ID");
                string v=unchecked((ulong)Marshal.ReadInt64(buf,0)).ToString();
                string n=unchecked((ulong)Marshal.ReadInt64(buf,8)).ToString();
                if(Marshal.ReadInt64(buf,16)!=0) throw new InvalidOperationException("UNSUPPORTED_FILE_ID");
                if(!GetFileInformationByHandleEx(file,0,buf,40)) throw new InvalidOperationException("BIRTH");
                string b=checked((Marshal.ReadInt64(buf,0)-116444736000000000L)*100L).ToString();
                return new string[]{v,n,b};
            } finally {Marshal.FreeHGlobal(buf);}
        }
    }
}
"@
if ($MeasurePath) {
    if (!(Test-Path -LiteralPath $MeasurePath -PathType Container)) {throw 'DIRECTORY'}
    ConvertTo-Json -InputObject ([EwSetupIdentity]::Read($MeasurePath)) -Compress
    exit 0
}
$profileDir=[Environment]::GetFolderPath('UserProfile')
$local=[Environment]::GetFolderPath('LocalApplicationData')
if ($profileDir -cne $env:USERPROFILE -or $local -cne [IO.Path]::Combine($profileDir,'AppData\Local')) {throw 'USER_DOMAIN'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Test-EwAccess([string]$Path) {
    while (!(Test-Path -LiteralPath $Path)) {
        $Path = [IO.Path]::GetDirectoryName($Path)
        if (!$Path) {return $false}
    }
    $cursor=$Path
    while ($cursor) {
        if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {return $false}
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
    if (![IO.Directory]::Exists($Path)) {return $false}
    $token = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sids = @($token.User.Value) + @($token.Groups | ForEach-Object {$_.Value})
    $acl = Get-Acl -LiteralPath $Path
    $needed = [int][Security.AccessControl.FileSystemRights]::CreateDirectories -bor
              [int][Security.AccessControl.FileSystemRights]::CreateFiles
    $allowed = 0
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference.Value -notin $sids -or
            ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {continue}
        $bits = [int]$ace.FileSystemRights -band $needed
        if ($ace.AccessControlType -eq 'Deny' -and $bits) {return $false}
        $allowed = $allowed -bor $bits
    }
    return $allowed -eq $needed
}

$missing=@()
foreach ($part in @('.codex','.codex\skills','.codex\skills\bro','AppData\Local\EngineeringWorkflow\Setup','AppData\Local\EngineeringWorkflow\A1','AppData\Local\EngineeringWorkflow\P1','AppData\Local\EngineeringWorkflow\R')) {
    try {if (!(Test-EwAccess (Join-Path $profileDir $part))) { $missing += $part }}
    catch {$missing += $part}
}
$desktop=$null
try {
    Import-Module "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\Appx\Appx.psd1"
    $apps=@(Appx\Get-AppxPackage -Name OpenAI.Codex)
    if ($apps.Count -eq 1) {
        $app=$apps[0]
        $same=[Diagnostics.Process]::GetCurrentProcess().SessionId
        $entries=@([Diagnostics.Process]::GetProcessesByName('codex') | ForEach-Object {
            try { if ($_.SessionId -eq $same -and $_.MainModule.FileName.StartsWith($app.InstallLocation+'\',[StringComparison]::OrdinalIgnoreCase)) {
                $_.MainModule.FileName.Substring($app.InstallLocation.Length+1).Replace('\','/')
            } } catch {}
        })
        $desktop=[ordered]@{name=$app.Name;family=$app.PackageFamilyName;publisher=$app.Publisher;signature=[string]$app.SignatureKind;architecture=[string]$app.Architecture;status=[string]$app.Status;version=[string]$app.Version;entries=$entries}
    }
} catch { $desktop=$null }
[ordered]@{home=$profileDir;user=$sid;computer=[Environment]::MachineName;identity=[EwSetupIdentity]::Read($profileDir);denied=$missing;desktop=$desktop;alternate=([bool]$env:CODEX_HOME -and [IO.Path]::GetFullPath($env:CODEX_HOME) -ine [IO.Path]::Combine($profileDir,'.codex'))} | ConvertTo-Json -Depth 6 -Compress
