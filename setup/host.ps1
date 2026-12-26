# Read the current Store registration and the identity of both live images.
# This probe neither opens a conversation nor reads any account information.
[CmdletBinding()]param([switch]$TrialLive)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Send-EwHost($Value) {
    [Console]::WriteLine((ConvertTo-Json -InputObject $Value -Depth 6 -Compress))
}
# OS identity is never taken from the request or a profile environment variable.
function Get-EwTrialProfile {
    return @{home=[Environment]::GetFolderPath('UserProfile')
             user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
             local=[Environment]::GetFolderPath('LocalApplicationData')}
}

function Invoke-EwTrialLive {
    $profileInfo=Get-EwTrialProfile
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $stream=[Console]::OpenStandardInput()
    $buffer=[byte[]]::new(8MB+1)
    $used=0
    while ($used -lt $buffer.Length) {
        $n=$stream.Read($buffer,$used,$buffer.Length-$used)
        if (!$n) {break}
        $used+=$n
    }
    if (!$used -or $used -gt 8MB) {throw 'TRIAL_SIZE'}
    $q=ConvertFrom-Json -InputObject $utf8.GetString($buffer,0,$used)
    if ($q.home -cne $profileInfo.home -or $q.user -cne $profileInfo.user -or
        $profileInfo.local -cne [IO.Path]::Combine($profileInfo.home,'AppData\Local') -or
        $q.release -cne '3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82' -or
        $q.project -cnotmatch '\A[a-f0-9]{64}\z' -or $q.identity.Count -ne 3) {throw 'TRIAL_USER'}

    Add-Type -TypeDefinition @'
using Microsoft.Win32.SafeHandles;
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
public sealed class EwTrial : IDisposable {
    [DllImport("kernel32.dll", EntryPoint="CreateFileW", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle Open(string p,uint access,uint share,IntPtr sec,uint mode,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int kind,IntPtr info,uint size);
    readonly List<IDisposable> pins=new List<IDisposable>();
    public void Dispose() {
        for(int i=pins.Count-1;i>=0;i--) pins[i].Dispose();
        pins.Clear();
    }
    public static string Hex(byte[] hash) {return BitConverter.ToString(hash).Replace("-","").ToLowerInvariant();}
    public static string Hash(byte[] data) {using(var s=SHA256.Create()) return Hex(s.ComputeHash(data));}
    public static string DirectoryDigest(string[] id) {
        return Hash(Encoding.UTF8.GetBytes("[\""+String.Join("\",\"",id)+"\"]\n"));
    }
    static void Check(bool ok) {if(!ok) throw new IOException("TRIAL_IDENTITY");}
    static string[] Identity(SafeFileHandle h, bool folder) {
        IntPtr b=Marshal.AllocHGlobal(40);
        try {
            Check(!h.IsInvalid && GetFileInformationByHandleEx(h,0,b,40));
            int attrs=Marshal.ReadInt32(b,32);
            Check((attrs&0x400)==0 && ((attrs&0x10)!=0)==folder);
            var born=checked((Marshal.ReadInt64(b,0)-116444736000000000L)*100L);
            if(!folder) Check(GetFileInformationByHandleEx(h,1,b,24) && Marshal.ReadInt32(b,16)==1);
            Check(GetFileInformationByHandleEx(h,18,b,24) && Marshal.ReadInt64(b,16)==0);
            ulong dev=unchecked((ulong)Marshal.ReadInt64(b,0)), ino=unchecked((ulong)Marshal.ReadInt64(b,8));
            Check(dev!=0 && ino!=0);
            return new[]{dev.ToString(),ino.ToString(),born.ToString()};
        } finally {Marshal.FreeHGlobal(b);}
    }
    public static bool Present(string file) {
        try {File.GetAttributes(file);return true;}
        catch(FileNotFoundException){return false;}
        catch(DirectoryNotFoundException){return false;}
    }
    public string[] Folder(string path) {
        Check(path.Length>3 && path[1]==':' && path[2]=='\\' && Path.GetFullPath(path)==path);
        string cur=path.Substring(0,3);
        string[] id=null;
        // Deny renames of all ancestors, preserving the path until disposition.
        foreach(string part in path.Substring(3).Split('\\')) {
            Check(part.Length!=0 && !part.EndsWith(".") && !part.EndsWith(" ") && !part.Contains(":"));
            cur=Path.Combine(cur,part);
            var h=Open(cur,128,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            pins.Add(h);
            id=Identity(h,true);
        }
        return id;
    }
    public void Lock(string file) {
        var h=Open(file,0xc0000000,3,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        pins.Add(h);
        Identity(h,false);
        var s=new FileStream(h,FileAccess.ReadWrite);
        pins.Add(s);
        s.Lock(0,1);
    }
    public FileStream Verified(string file,string expected,bool held) {
        var h=Open(file,0x80000000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        try {
            Identity(h,false);
            var s=new FileStream(h,FileAccess.Read);
            if(held) pins.Add(s);
            Check(s.Length>0 && s.Length<=16777216);
            using(var hash=SHA256.Create()) {
                if(Hex(hash.ComputeHash(s))!=expected) throw new IOException("TRIAL_CHANGED");
            }
            s.Position=0;
            return s;
        } catch {h.Dispose();throw;}
    }
    public string Body(string file,string expected) {
        using(var s=Verified(file,expected,false))
        using(var r=new StreamReader(s,new UTF8Encoding(false,true))) return r.ReadToEnd();
    }
    public void Replace(string target,byte[] bytes,string previous,string next) {
        Check(bytes.Length>0 && bytes.Length<=4194304 && Hash(bytes)==next);
        string tmp=Path.Combine(Path.GetDirectoryName(target),".trial-live-"+Guid.NewGuid().ToString("N"));
        bool owns=false;
        try {
            using(var s=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                owns=true;
                s.Write(bytes,0,bytes.Length);
                s.Flush(true);
            }
            using(Verified(tmp,next,false)) {}
            using(Verified(target,previous,false)) {}
            File.Replace(tmp,target,null);
            owns=false;
            using(Verified(target,next,false)) {}
        } finally {if(owns) File.Delete(tmp);}
    }
}
'@
    $gate=[EwTrial]::new()
    $mutex=$null
    try {
        $actual=$gate.Folder($profileInfo.home)
        if (($actual -join '/') -cne ($q.identity -join '/')) {throw 'TRIAL_IDENTITY'}
        $name='Global\EngineeringWorkflow-'+([uint64]$actual[0]).ToString('x')+'-'+([uint64]$actual[1]).ToString('x')
        $created=$false
        $mutex=[Threading.Mutex]::new($false,$name,[ref]$created)
        if (!$created) {throw 'TRIAL_BUSY'}
        $ew=[IO.Path]::Combine($profileInfo.local,'EngineeringWorkflow')
        $p1=$ew+'\P1'
        $setup=$ew+'\Setup'
        $null=$gate.Folder($p1)
        $null=$gate.Folder($setup)
        $null=$gate.Folder($setup+'\d1')
        if ([EwTrial]::DirectoryDigest($gate.Folder($q.path)) -cne $q.project) {throw 'TRIAL_PROJECT'}
        $controls=$p1+'\controls'
        $folder=$controls+'\'+$q.project.Substring(0,16)
        if ([EwTrial]::Present($controls)) {$null=$gate.Folder($controls)}
        $exists=[EwTrial]::Present($folder)
        if ($exists) {
            $null=$gate.Folder($folder)
            try {$gate.Lock($folder+'\controller.lock')} catch {throw 'TRIAL_BUSY'}
        }
        $stage=$setup+'\stage-'+$q.release+'.json'
        $liveFile=$p1+'\trial-live.json'
        $pending=@('P1\transaction.json','P1\checking.json','P1\active.json','A1\transaction.json',
            'A1\checking.json','Setup\d1\samples-pending.json','R\.48156dc779c73292.json',
            'R\.48156dc779c73292.retired.pending','R\.48156dc779c73292.retired.intent')
        function Assert-EwTrialIdle {
            foreach ($dir in @($setup,($setup+'\d1'),$p1,($ew+'\A1'),$folder)) {
                if ([EwTrial]::Present($dir+'\STOP')) {throw 'STOPPED'}
            }
            foreach ($file in $pending) {
                if ([EwTrial]::Present($ew+'\'+$file)) {throw 'TRIAL_PENDING'}
            }
            foreach ($db in @('P1\routes.db','Setup\setup.db')) {
                foreach ($ext in @('-wal','-journal')) {
                    $side=$ew+'\'+$db+$ext
                    if ([EwTrial]::Present($side) -and [IO.FileInfo]::new($side).Length) {throw 'TRIAL_PENDING'}
                }
            }
            if ([EwTrial]::Present($folder) -ne $exists) {throw 'TRIAL_CHANGED'}
        }
        Assert-EwTrialIdle
        $null=$gate.Verified($stage,$q.before.stage,$true)
        $null=$gate.Verified($p1+'\routes.db',$q.before.registry,$true)
        $null=$gate.Verified($p1+'\trial.json',$q.before.trial,$true)
        $null=$gate.Verified($p1+'\trial-session.json',$q.before.session,$true)
        $trial=ConvertFrom-Json -InputObject $gate.Body($p1+'\trial.json',$q.before.trial)
        $session=ConvertFrom-Json -InputObject $gate.Body($p1+'\trial-session.json',$q.before.session)
        if ($session.session -cnotmatch '\A[A-Za-z0-9._-]{1,128}\z' -or
            $session.turn -cnotmatch '\A[A-Za-z0-9._-]{1,128}\z') {throw 'TRIAL_BINDING'}
        $run=[EwTrial]::Hash($utf8.GetBytes('["'+$session.session+'","'+$session.turn+'"]'+"`n"))
        $runDir=$folder+'\runs\'+$run.Substring(0,16)
        if ([EwTrial]::Present($runDir)) {$null=$gate.Folder($runDir)}
        if ([EwTrial]::Present($runDir+'\STOP')) {throw 'STOPPED'}
        $old=ConvertFrom-Json -InputObject $gate.Body($liveFile,$q.before.live)
        $bytes=[Convert]::FromBase64String($q.wire)
        $next=ConvertFrom-Json -InputObject $utf8.GetString($bytes)
        if ($trial.project -cne $q.project -or $trial.path -cne $q.path -or
            $trial.stageDigest -cne $q.before.stage -or $trial.stage.artifactDigest -cne $q.release -or
            ($trial.home -join '/') -cne ($actual -join '/') -or $session.trial -cne $q.before.trial -or
            $session.project -cne $trial.project -or $session.epoch -ne $trial.epoch -or
            $session.accountScope -cne $trial.accountScope -or
            $next.account -cne $old.account -or $next.account -cnotmatch '\A[a-f0-9]{64}\z' -or
            [EwTrial]::Hash($utf8.GetBytes('"'+$next.account+'"'+"`n")) -cne $trial.accountScope) {throw 'TRIAL_CHANGED'}
        foreach ($row in @($old,$next)) {
            if (($row.PSObject.Properties.Name -join ' ') -cne 'account authorized binding epoch observedAt session single source stopped trusted windows' -or
                $row.session -cne $session.session -or $row.source -cne 'app.get_usage_limits' -or
                $row.binding -cne $q.before.session -or $row.epoch -ne $session.epoch -or
                $row.stopped -isnot [bool] -or $row.stopped -or $row.authorized -isnot [bool] -or !$row.authorized -or
                $row.trusted -isnot [bool] -or !$row.trusted -or $row.single -isnot [bool] -or !$row.single) {throw 'TRIAL_LIVE'}
        }
        $windows=@($next.windows.PSObject.Properties)
        if (!$windows.Count -or $next.windows -isnot [PSCustomObject]) {throw 'TRIAL_QUOTA'}
        foreach ($item in $windows) {
            if ($item.Name -cnotmatch '\A[A-Za-z0-9._-]{1,128}\z' -or
               ($item.Value -isnot [int] -and $item.Value -isnot [long]) -or $item.Value -le 0 -or
               $item.Value -gt 100) {throw 'TRIAL_QUOTA'}
        }
        $now=[datetimeoffset]::UtcNow
        $seen=[datetimeoffset]$next.observedAt
        if ($seen -gt $now -or ($now-$seen).TotalSeconds -gt 600 -or
            $seen -lt [datetimeoffset]$old.observedAt -or [datetimeoffset]$session.expires -le $now -or
            [datetimeoffset]$trial.expires -lt [datetimeoffset]$session.expires) {throw 'TRIAL_EXPIRED'}
        Assert-EwTrialIdle
        $gate.Replace($liveFile,$bytes,$q.before.live,$q.sha256)
        Send-EwHost @{state='LIVE';sha256=$q.sha256}
    } finally {
        $gate.Dispose()
        if ($null -ne $mutex) {$mutex.Dispose()}
    }
}

if ($TrialLive) {
    try {
        if (![Environment]::Is64BitProcess) {throw 'TRIAL_IDENTITY'}
        Invoke-EwTrialLive
        exit 0
    } catch {
        $code=$_.Exception.GetBaseException().Message
        if ($code -cnotmatch '\A(?:TRIAL_[A-Z_]+|STOPPED)\z') {$code='TRIAL_CHANGED'}
        Send-EwHost @{code=$code}
        exit 2
    }
}

function Read-EwImage([string]$File) {
    $cursor=$File
    while ($cursor) {
        if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'APP_IDENTITY'
        }
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
    $stream=[IO.File]::OpenRead($File)
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {
        if (!$stream.Length) {throw 'APP_IDENTITY'}
        return [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $hasher.Dispose()
    }
}
function Test-EwGenerationConflict([string]$Current,[int]$Session) {
    # .7 treats another generation in the current session as stale. Require the
    # native package and image to agree before reporting a conflict.
    $pattern='\A[A-Za-z]:(?:\\[^\\]+)*\\(?<package>OpenAI[.]Codex_[0-9]+(?:[.][0-9]+){3}_x64__2p2nqsd0c76g0)\\app\\[^:]+[.]exe\z'
    $conflict=$false
    foreach ($process in (Get-Process)) {
        try {
            if ($conflict -or $process.SessionId -ne $Session) {continue}
            $image=$process.Path
            if ($image -imatch $pattern -and $Matches.package -ine $Current -and
                [EwAppProcess]::Matches($process.Id,$Matches.package,$image)) {$conflict=$true}
        } catch [InvalidOperationException] {
            # The process may have exited during discovery.
        } catch [ComponentModel.Win32Exception] {
            # An inaccessible unrelated process has no verified package image.
        } finally {$process.Dispose()}
    }
    return $conflict
}
try {
    if (![Environment]::Is64BitProcess) {throw 'APP_IDENTITY'}
    if ([Environment]::SystemDirectory -ine 'C:\Windows\System32') {throw 'APP_SYSTEM_LAYOUT'}
    Import-Module 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Appx\Appx.psd1'
    $packages=@(Appx\Get-AppxPackage -Name OpenAI.Codex)
    if (!$packages.Count) {throw 'APP_NOT_INSTALLED'}
    if ($packages.Count -ne 1) {throw 'APP_IDENTITY'}
    $app=$packages[0]
    $version=[string]$app.Version
    $full='OpenAI.Codex_'+$version+'_x64__2p2nqsd0c76g0'
    $root=[IO.Path]::Combine('C:\Program Files\WindowsApps',$full)
    if ($version -cnotmatch '\A[0-9]+(?:\.[0-9]+){3}\z' -or
        $app.Name -cne 'OpenAI.Codex' -or $app.PackageFamilyName -cne 'OpenAI.Codex_2p2nqsd0c76g0' -or
        $app.Publisher -cne 'CN=50BDFD77-8903-4850-9FFE-6E8522F64D5B' -or
        $app.PackageFullName -cne $full -or $app.InstallLocation -inotmatch '\A[A-Za-z]:\\' -or
        [IO.Path]::GetFileName($app.InstallLocation) -ine $full -or
        [string]$app.Architecture -ine 'x64' -or [string]$app.SignatureKind -cne 'Store' -or
        [string]$app.Status -cne 'Ok') {throw 'APP_IDENTITY'}

    # The signed .7 runtime still requires the default WindowsApps root.
    if ($app.InstallLocation -ine $root) {throw 'APP_INSTALL_LAYOUT'}

    $manifest=[IO.Path]::Combine($root,'AppxManifest.xml')
    $files=@{'AppxManifest.xml'=(Read-EwImage $manifest)}
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=4194304
    $reader=[Xml.XmlReader]::Create($manifest,$settings)
    $xml=[Xml.XmlDocument]::new()
    $xml.XmlResolver=$null
    try {$xml.Load($reader)} finally {$reader.Dispose()}
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('p','http://schemas.microsoft.com/appx/manifest/foundation/windows10')
    $identity=$xml.SelectNodes('/p:Package/p:Identity',$ns)
    $apps=$xml.SelectNodes('/p:Package/p:Applications/p:Application[@Id="App"]',$ns)
    if ($identity.Count -ne 1 -or $apps.Count -ne 1 -or
        $identity[0].GetAttribute('Name') -cne $app.Name -or
        $identity[0].GetAttribute('Publisher') -cne $app.Publisher -or
        $identity[0].GetAttribute('Version') -cne $version -or
        $identity[0].GetAttribute('ProcessorArchitecture') -cne 'x64' -or
        $apps[0].GetAttribute('EntryPoint') -cne 'Windows.FullTrustApplication') {throw 'APP_IDENTITY'}
    $entry=$apps[0].GetAttribute('Executable').Replace('\','/')
    # The signed package names the UI. It need not share the server's process name.
    if ($entry -inotmatch '\Aapp/[A-Za-z0-9][A-Za-z0-9._ -]*\.exe\z' -or
        (Read-EwImage $manifest) -cne $files['AppxManifest.xml']) {throw 'APP_IDENTITY'}

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class EwAppProcess {
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr handle, out uint status);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int GetPackageFullName(IntPtr handle, ref uint length, StringBuilder name);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr handle, uint flags, StringBuilder name, ref uint length);
    public static bool Matches(int id, string full, string image) {
        IntPtr h=OpenProcess(0x1000, false, id);
        if (h==IntPtr.Zero) return false;
        try {
            uint n=512, m=32768, status;
            var package=new StringBuilder((int)n);
            var path=new StringBuilder((int)m);
            return GetPackageFullName(h,ref n,package)==0 && package.ToString()==full &&
                QueryFullProcessImageName(h,0,path,ref m) &&
                String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase) &&
                GetExitCodeProcess(h,out status) && status==259;
        } finally { CloseHandle(h); }
    }
}
"@
    $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach ($key in @($entry,'app/resources/codex.exe')) {
        $file=[IO.Path]::Combine($root,$key.Replace('/','\'))
        $files[$key]=Read-EwImage $file
        $seen=$false
        $imageName=[IO.Path]::GetFileNameWithoutExtension($file)
        foreach ($process in [Diagnostics.Process]::GetProcessesByName($imageName)) {
            try {
                if ($process.SessionId -eq $session -and [EwAppProcess]::Matches($process.Id,$full,$file)) {
                    $seen=$true
                }
            } catch [InvalidOperationException] {
                # The process exited between enumeration and the identity check.
            } finally { $process.Dispose() }
        }
        if (!$seen) {throw 'APP_NOT_RUNNING'}
    }
    if (Test-EwGenerationConflict $full $session) {throw 'APP_GENERATION_CONFLICT'}
    Send-EwHost ([ordered]@{home=[Environment]::GetFolderPath('UserProfile')
        user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        name=$app.Name;family=$app.PackageFamilyName;publisher=$app.Publisher
        fullName=$full;version=$version;architecture=([string]$app.Architecture).ToLowerInvariant()
        signature=[string]$app.SignatureKind;status=[string]$app.Status;root=$root;entry=$entry;files=$files})
} catch {
    $code=$_.Exception.Message
    if ($code -cnotin @('APP_NOT_INSTALLED','APP_NOT_RUNNING','APP_IDENTITY',
        'APP_SYSTEM_LAYOUT','APP_INSTALL_LAYOUT','APP_GENERATION_CONFLICT')) {$code='APP_INSPECTION_FAILED'}
    Send-EwHost @{code=$code}
    exit 2
}
