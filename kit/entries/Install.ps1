[CmdletBinding()]
param([string]$Control = "$env:LOCALAPPDATA\EngineeringWorkflow\Setup",
      [string]$Archive, [string]$Digest,
      [ValidateSet('preflight','withdraw','samples','stage','trial-open','trial-bind','trial-close','trial-cancel','restage','activate','check','recover','rollback','rollback-observe','uninstall')]
      [string]$Action = 'samples', [string]$HomeRoot = $env:USERPROFILE)
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$limit = 4MB

function Write-EwResult([string]$Text) {
    $data = $utf8.GetBytes($Text.TrimEnd() + [char]10)
    [Console]::OpenStandardOutput().Write($data,0,$data.Length)
}

function Confirm-EwPath([string]$Path) {
    if ($Path -cnotmatch '^[A-Za-z]:\\' -or $Path -match '["\x00-\x1F]|[. ](?:\\|$)|[:].*[:]' -or
        $Path.EndsWith('\') -or [IO.Path]::GetFullPath($Path) -cne $Path) {throw 'PATH'}
    $cursor = $Path.Substring(0,3)
    foreach ($part in $Path.Substring(3).Split('\')) {
        $cursor = [IO.Path]::Combine($cursor,$part)
        if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'REPARSE'}
    }
}
function Get-SetupFileDigest([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
    finally {$stream.Dispose(); $hash.Dispose()}
}
function Read-EwObject([string]$Path,[string]$Pin) {
    Confirm-EwPath $Path
    $f = Get-Item -Force -LiteralPath $Path
    if ($f.PSIsContainer -or $f.LinkType -or $f.Length -lt 2 -or $f.Length -gt $limit) {throw 'METADATA'}
    $raw = [IO.File]::ReadAllBytes($Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {$sum = [BitConverter]::ToString($hash.ComputeHash($raw)).Replace('-','').ToLowerInvariant()}
    finally {$hash.Dispose()}
    if ($Pin -and $sum -cne $Pin) {throw 'STALE'}
    $text = $utf8.GetString($raw)
    if (!$text.TrimStart().StartsWith('{')) {throw 'METADATA'}
    $o = ConvertFrom-Json -InputObject $text
    if ($o -isnot [PSCustomObject]) {throw 'METADATA'}
    return $o
}
function Confirm-EwPackage([string]$Kit,[string]$File,[string]$Expected) {
    Confirm-EwPath $Kit
    Confirm-EwPath $File
    $item = Get-Item -LiteralPath $File -Force
    if ($item.LinkType -or $item.Length -gt 200MB -or $item.Length -lt 1 -or
        $Expected -cnotmatch '\A[a-f0-9]{64}\z') {throw 'PACKAGE'}
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [IO.File]::Open($File,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $actual = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
        if ($actual -cne $Expected) {throw 'PACKAGE_DIGEST'}
        $stream.Position = 0
        $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
        try {
            if (!$zip.Entries.Count -or $zip.Entries.Count -gt 6000) {throw 'ENTRY_COUNT'}
            $files = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $dirs = [Collections.Generic.Stack[string]]::new()
            $dirs.Push($Kit)
            while ($dirs.Count) {
                $entries = @(Get-ChildItem -Force -LiteralPath $dirs.Pop())
                if (!$entries.Count) {throw 'EMPTY_DIRECTORY'}
                foreach ($p in $entries) {
                    $key = $p.FullName.Substring($Kit.Length+1).Replace('\','/')
                    if (($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $p.LinkType -or
                        !$seen.Add($key) -or $seen.Count -ge 6000) {throw 'MEDIA_PATH'}
                    if ($p.PSIsContainer) {$dirs.Push($p.FullName)} else {[void]$files.Add($key)}
                }
            }
            [long]$total = 0
            foreach ($member in $zip.Entries) {
                $key = $member.FullName
                $total += $member.Length
                if (!$files.Remove($key) -or $key -match '(^/|\\|:|(^|/)\.\.(/|$))' -or
                    $member.Length -ne $member.CompressedLength -or $total -gt 200MB) {throw 'ZIP_ENTRY'}
                $data = $member.Open()
                try {$expectedHash = [BitConverter]::ToString($hash.ComputeHash($data)).Replace('-','')}
                finally {$data.Dispose()}
                if ((Get-SetupFileDigest (Join-Path $Kit $key)) -ne $expectedHash) {throw 'MEDIA_CHANGED'}
            }
            if ($files.Count) {throw 'EXTRA_MEDIA'}
        } finally {$zip.Dispose()}
    } finally {$hash.Dispose(); $stream.Dispose()}
    # The entry is self-contained. Never follow an executable selection from PATH.
    if ((Get-SetupFileDigest (Join-Path $Kit 'media\tools\bin\node.exe')) -cne
        '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e') {throw 'NODE_IMAGE'}
}

function ConvertTo-EwArgument([string]$Value) {
    if ($Value -match '[\x00-\x1f]') {throw 'ARGUMENT'}
    return '"' + (($Value -replace '(\\*)"', '$1$1\"') -replace '(\\+)$','$1$1') + '"'
}
function Start-EwProcess([string]$Program,[string[]]$Arguments,[string]$Payload) {
    $pi = [Diagnostics.ProcessStartInfo]::new()
    $pi.FileName = $Program
    $pi.Arguments = ($Arguments | ForEach-Object {ConvertTo-EwArgument $_}) -join ' '
    $pi.UseShellExecute = $false
    $pi.CreateNoWindow = $true
    $pi.RedirectStandardInput = $true
    $pi.RedirectStandardOutput = $true
    $pi.RedirectStandardError = $true
    $pi.StandardOutputEncoding = $utf8
    $pi.StandardErrorEncoding = $utf8
    $pi.WorkingDirectory = $PSScriptRoot
    $vars = $pi.EnvironmentVariables
    $vars.Clear()
    $system = [Environment]::SystemDirectory
    $vars['SystemRoot'] = [IO.Path]::GetDirectoryName($system)
    $vars['WINDIR'] = $vars['SystemRoot']
    $vars['COMSPEC'] = [IO.Path]::Combine($system,'cmd.exe')
    $vars['PATH'] = $system
    $vars['PATHEXT'] = '.EXE;.CMD'
    $vars['USERPROFILE'] = $HomeRoot
    $vars['LOCALAPPDATA'] = [Environment]::GetFolderPath('LocalApplicationData')
    $vars['APPDATA'] = [Environment]::GetFolderPath('ApplicationData')
    $vars['TEMP'] = [IO.Path]::Combine($vars['LOCALAPPDATA'],'Temp')
    $vars['TMP'] = $vars['TEMP']
    $vars['NODE_DISABLE_COMPILE_CACHE'] = '1'
    $vars['NoDefaultCurrentDirectoryInExePath'] = '1'
    $p = [Diagnostics.Process]::Start($pi)
    $stdout = $p.StandardOutput.ReadToEndAsync()
    $stderr = $p.StandardError.ReadToEndAsync()
    try {
        if ($Payload) {
            $data = $utf8.GetBytes($Payload)
            $p.StandardInput.BaseStream.Write($data,0,$data.Length)
        }
    } finally {$p.StandardInput.Close()}
    return @{process=$p; stdout=$stdout; stderr=$stderr}
}
function Wait-EwProcess($Child) {
    $p = $Child.process
    try {
        $p.WaitForExit()
        $text = $Child.stdout.GetAwaiter().GetResult()
        $err = $Child.stderr.GetAwaiter().GetResult()
        if (!$text -or $utf8.GetByteCount($text) -gt $limit -or $p.ExitCode -notin @(0,2)) {throw 'CHILD_FAILED'}
        $result = ConvertFrom-Json -InputObject $text
        if ($result -isnot [PSCustomObject]) {throw 'CHILD_RESULT'}
        return @{code=$p.ExitCode; text=$text; result=$result}
    } finally {$p.Dispose()}
}

function Confirm-EwAuthority {
        $fresh = Read-EwObject "$Control\d1\owner.json" $ownerDigest
        $live = Read-EwObject "$Control\d1\live.json" $liveDigest
        $ownerFields = 'source turn session account home artifactDigest expires scope review approved'.Split(' ')
        $liveFields = 'source session account observedAt windows stopped authorized leases'.Split(' ')
        $scopes = 'INSTALL RESTORE PYTHON_HTTPS OPA_HTTPS SAMPLES TRIAL RESTAGE READ QUERY'.Split(' ')
        if ($fresh.PSObject.Properties.Name -ccontains 'budgetControls') {
            $ownerFields += 'budgetControls'
        }
        if (@($fresh.PSObject.Properties).Count -ne $ownerFields.Count -or
            @($live.PSObject.Properties).Count -ne $liveFields.Count) {throw 'APPROVAL_FIELDS'}
        foreach ($key in $ownerFields) {
            if ($fresh.PSObject.Properties.Name -cnotcontains $key) {throw 'APPROVAL_FIELDS'}
        }
        foreach ($key in $liveFields) {
            if ($live.PSObject.Properties.Name -cnotcontains $key) {throw 'LIVE_FIELDS'}
        }
        foreach ($scope in $fresh.scope) {
            if ($scope -isnot [string] -or $scopes -cnotcontains $scope) {throw 'SCOPE'}
        }
        foreach ($timestamp in @($fresh.expires, $live.observedAt)) {
            if ($timestamp -isnot [string] -or
                $timestamp -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z\z') {throw 'TIME'}
        }
        $windows = @($live.windows.PSObject.Properties)
        $age = ([datetimeoffset]::UtcNow - [datetimeoffset]$live.observedAt).TotalSeconds
        foreach ($identity in @($fresh.session,$fresh.account,$fresh.turn)) {
            if ($identity -isnot [string] -or $identity -cnotmatch '\A[A-Za-z0-9._-]{1,128}\z' -or
                $identity -eq 'unknown') {throw 'IDENTITY'}
        }
        $permission = 'INSTALL'
        if ($Action -cin @('preflight','rollback-observe')) {$permission='READ'}
        if ($Action -cin @('withdraw','rollback','recover','uninstall','trial-cancel')) {$permission='RESTORE'}
        if ($fresh.source -isnot [string] -or $fresh.source -cne 'app.userMessage' -or
            $live.source -isnot [string] -or $live.source -cne 'app.get_usage_limits' -or
            $fresh.approved -isnot [bool] -or !$fresh.approved -or
            $fresh.artifactDigest -isnot [string] -or $fresh.artifactDigest -cne $Digest -or
            $fresh.home -isnot [string] -or $fresh.home -cne $HomeRoot -or $fresh.scope -isnot [array] -or
            $fresh.scope -cnotcontains $permission -or
            ($Action -cin @('samples','restage') -and $fresh.scope -cnotcontains $Action.ToUpperInvariant()) -or
            ($Action.StartsWith('trial-') -and $fresh.scope -cnotcontains 'TRIAL') -or
            ($Action -ceq 'rollback-observe' -and ($fresh.scope.Count -ne 2 -or $fresh.scope -cnotcontains 'QUERY')) -or
            [datetimeoffset]$fresh.expires -le [datetimeoffset]::UtcNow -or
            $live.authorized -isnot [bool] -or !$live.authorized -or
            $live.stopped -isnot [bool] -or $live.stopped -or $fresh.session -ceq $fresh.account -or
            $live.session -isnot [string] -or $live.session -cne $fresh.session -or
            $live.account -isnot [string] -or $live.account -cne $fresh.account -or
            $live.windows -isnot [PSCustomObject] -or !$windows.Count -or
            $live.leases -isnot [array] -or $live.leases.Count -ne 0 -or
            $age -lt 0 -or $age -gt 600 -or (Test-Path -LiteralPath "$Control\STOP") -or
            (Test-Path -LiteralPath "$Control\d1\STOP")) {throw 'REVOKED'}
        $quota = 100
        foreach ($entry in $windows) {
            $remaining = $entry.Value
            if (($remaining -isnot [int] -and $remaining -isnot [long]) -or
                $remaining -lt 0 -or $remaining -gt 100) {throw 'Current quota does not permit installation'}
            $quota = [Math]::Min([int]$quota, [int]$remaining)
        }
        . "$PSScriptRoot\distribution\budget.ps1"
        $controls = $fresh.budgetControls
        if ($ownerFields -cnotcontains 'budgetControls') {
            $controls = @{ rule = @{enabled=$false}; pending = $false; hardLimitReached = $false }
        }
        $vector = @{quota=$quota; stopped=$live.stopped; pending=$controls.pending
            sameAccount=($fresh.account -ceq $live.account); hardLimitReached=$controls.hardLimitReached
            rule=$controls.rule}
        if ((Get-EwBudgetDecision $vector) -cne 'CONTINUE') {throw 'Installation suspended'}
        if ($fresh.review -isnot [string] -or $fresh.review -cnotmatch '\A[a-f0-9]{64}\z') {throw 'REVIEW'}
        $review = Read-EwObject "$Control\proofs\$($fresh.review)" $fresh.review
        $required = if ($Action -ceq 'rollback-observe') {'HISTORY_READ'} else {'RELEASE_CANDIDATE'}
        if ($review.scope -isnot [string] -or $review.scope -cne $required -or
            $review.action -isnot [string] -or $review.action -cne $Action -or
            $review.supply -isnot [string] -or $review.supply -cnotmatch '\A[a-f0-9]{64}\z' -or
            $review.manifest -isnot [string] -or $review.manifest -cne (Get-SetupFileDigest "$PSScriptRoot\release.json")) {
            throw 'REVIEW'
        }
        return $review
}

function Test-EwAccess([string]$Path) {
    while (!(Test-Path -LiteralPath $Path)) {
        $Path = [IO.Path]::GetDirectoryName($Path)
        if (!$Path) {return $false}
    }
    Confirm-EwPath $Path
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
function Test-EwDesktop {
    $lock = Read-EwObject "$PSScriptRoot\distribution\release.lock.json"
    $spec = $lock.components | Where-Object id -eq 'codex'
    $apps = @(Appx\Get-AppxPackage -Name $spec.hostContract.name)
    if ($apps.Count -ne 1) {return $false}
    $app = $apps[0]
    if ($app.PackageFamilyName -cne $spec.family -or $app.Publisher -cne $spec.publisher -or
        $app.SignatureKind -ne 'Store' -or $app.Status -ne 'Ok' -or $app.Architecture -ne 'X64') {return $false}
    $server = [IO.Path]::GetFullPath([IO.Path]::Combine($app.InstallLocation,$spec.hostContract.server))
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach ($candidate in [Diagnostics.Process]::GetProcessesByName('codex')) {
        try {if ($candidate.SessionId -eq $session -and $candidate.MainModule.FileName -eq $server) {return $true}}
        catch {continue}
        finally {$candidate.Dispose()}
    }
    return $false
}

# FileIdInfo exposes the 64-bit volume serial used by Python 3.12 st_dev.
# GetVolumeInformation / Node's dev only give the low 32 bits. This declaration
# runs in memory, avoiding the compiler temp files of Windows PowerShell Add-Type.
function Get-EwVolumeSerial([string]$Path) {
    $assembly = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
        [Reflection.AssemblyName]::new('EwVolume'),[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module = $assembly.DefineDynamicModule('Identity')
    $type = $module.DefineType('VolumeInfo',[Reflection.TypeAttributes]::Public)
    $method = $type.DefinePInvokeMethod('GetFileInformationByHandleEx','kernel32.dll',
        [Reflection.MethodAttributes]'Public,Static,PinvokeImpl',[Reflection.CallingConventions]::Standard,
        [int],[type[]]@([Microsoft.Win32.SafeHandles.SafeFileHandle],[int],[IntPtr],[uint32]),
        [Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode)
    $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
    $api = $type.CreateType()
    $f = [IO.File]::OpenRead($Path)
    $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(24)
    try {
        if (!$api::GetFileInformationByHandleEx($f.SafeFileHandle,18,$buffer,24)) {throw 'VOLUME_ID'}
        $bytes = [byte[]]::new(8)
        [Runtime.InteropServices.Marshal]::Copy($buffer,$bytes,0,8)
        return [BitConverter]::ToUInt64($bytes,0).ToString([Globalization.CultureInfo]::InvariantCulture)
    } finally {$f.Dispose(); [Runtime.InteropServices.Marshal]::FreeHGlobal($buffer)}
}

# Use only the verified Node and this fixed stdin program. No compiler or temp script.
function Get-EwContext {
    $inspect = @'
const fs=require('node:fs'), p=require('node:path'), crypto=require('node:crypto');
const [kit,home,ctl,action,release,user,computer,ownerPin,archive,volume]=process.argv.slice(2);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':
  v && typeof v==='object'?'{'+Object.keys(v).sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)))
    .map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
const digest=v=>sha(Buffer.from(canonical(v)+'\n'));
const must=(ok,code)=>{if(!ok)throw Error(code)};
const pin=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s) && !/^0+$/.test(s);
const stat=f=>fs.lstatSync(f,{bigint:true,throwIfNoEntry:false});
function checked(root,key) {
  let file=root;
  for(const part of key.split('/')) {
    must(part && !/[\\:\x00-\x1f]/.test(part) && !/[. ]$/.test(part),'PATH');
    file=p.join(file,part);
    const st=stat(file);
    if(!st) return null;
    must(st.isDirectory() || st.isFile() && st.nlink===1n,'REPARSE');
  }
  return file;
}
function read(f) {
  const st=f && stat(f);
  must(st && st.isFile() && st.nlink===1n && st.size<=4194304n,'METADATA');
  return fs.readFileSync(f);
}
function json(raw) {
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  let keys=0;
  const value=JSON.parse(text,(_,v)=>{
    if(v && typeof v==='object' && !Array.isArray(v)) keys+=Object.keys(v).length;
    if(typeof v==='number') must(Number.isSafeInteger(v),'NUMBER');
    return v;
  });
  for(const m of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g))if(m[1])keys--;
  must(value && !Array.isArray(value) && typeof value==='object' && !keys,'DUPLICATE');
  return value;
}
function proof(key) {
  must(pin(key),'EVIDENCE');
  const raw=read(checked(ctl,'proofs/'+key));
  must(sha(raw)===key,'EVIDENCE');return json(raw);
}
function approved() {
  const raw=read(checked(ctl,'d1/owner.json'));
  must(sha(raw)===ownerPin,'STALE');
  const owner=json(raw), review=proof(owner.review), plan=proof(review.supply);
  const image=read(checked(kit,'release.json')), doc=json(image);
  const decl=read(checked(kit,'distribution/supply-id.json')), id=json(decl);
  const device=digest([computer,volume]);
  const {approval,evidence,...body}=review;
  must(digest(proof(evidence))===digest(body) && pin(review.originMachine) &&
    review.targetMachine===device && review.action===action && plan.device===device &&
    plan.user===user && plan.action===action && plan.release===release && review.artifactDigest===release &&
    review.home===home && plan.home===home && ['account','session','turn'].every(k=>
      owner[k]===review[k] && owner[k]===plan[k]),'REVIEW');
  must(doc.schema==='EW12/I21' && doc.scope==='RELEASE_CANDIDATE' &&
    review.manifest===sha(image) && review.manifest===digest(doc) && review.pin===digest(approval) &&
    approval.runtime===doc.index && approval.productPin===digest(doc.product) &&
    approval.version===doc.product.version && approval.previous==='1.1.0' &&
    digest(approval.source)===digest(doc.source) && doc.source.changed.length===0 &&
    doc.product.basis.catalogue===review.catalogue,'APPROVAL');
  must(pin(id.rid) && pin(id.rights) && id.schema==='EW.SupplyId/1' &&
    sha(decl)===digest({schema:id.schema,rid:id.rid,rights:id.rights}) &&
    digest(doc.supply)===sha(decl) && id.rid===plan.rid && plan.rights===id.rights &&
    id.rights===sha(read(checked(kit,'distribution/supply-rights.json'))),'SUPPLY_ID');
  const files=approval.files;
  const dev=/^modules\/[^/]+\/test_module\.py$/;
  for(const [key,h] of Object.entries(files)) {
    if(dev.test(key)) must(!Object.hasOwn(doc.entries,key),'DEVELOPMENT_FILE');
    else must(pin(h) && doc.entries[key]?.[1]===h,'FILE_APPROVAL');
  }
  for(const key of ['distribution/supply.mjs','distribution/portable.mjs','distribution/supply-id.json',
    'distribution/bootstrap.ps1','distribution/install.py','distribution/budget.ps1',
    'bridge/supply.py','distribution/supply-rights.json'])
    must(files[key]===sha(read(checked(kit,key))),'BOOTSTRAP');
  const issues=[];
  function check(identity,fn){
    try {fn()} catch(e){issues.push({identity,code:e.message && /^[A-Z_]+$/.test(e.message)?e.message:'UNKNOWN'})}
  }
  const ew=p.dirname(ctl), isInstall=['samples','stage','restage','preflight'].includes(action);
  const a1='A1/', active=checked(ew,a1+'active.json');
  const previous=active?read(active):null;
  const state=previous?json(previous):null;
  const latest=state?.versions?.at(-1);
  const aliasRoot='.codex/skills/';
  check('active',()=>{
    must(review.active===digest(state) && (!previous || sha(previous)===review.active),'PREIMAGE');
    if(state) {
      const st=stat(home);
      must(latest && pin(latest.artifactDigest) &&
        digest(state.home)===digest([volume,st.ino,st.birthtimeNs].map(String)),'OLD_IDENTITY');
    }
  });
  check('pending',()=>{
    if(action!=='recover'){
      for(const key of ['A1/transaction.json','P1/transaction.json','A1/checking.json'])
        must(!checked(ew,key),'PENDING');
      must(!checked(ctl,'d1/samples-pending.json'),'PENDING');
      const dbFile=checked(ctl,'setup.db');
      for(const suffix of ['-wal','-journal'])
        must(!stat(p.join(ctl,'setup.db'+suffix))?.size,'PENDING');
      if(dbFile) {
        const uri=require('node:url').pathToFileURL(dbFile);
        uri.search='?immutable=1';
        const db=new (require('node:sqlite').DatabaseSync)(uri.href,{readOnly:true});
        try {
          const rows=db.prepare('SELECT body FROM projection WHERE domain=? AND k=?').all('control',digest('installing'));
          must(rows.every(x=>Buffer.from(x.body).equals(Buffer.from('null\n'))),'PENDING');
        } finally {db.close()}
      }
    }
    if(isInstall) {
      const trial=checked(ew,'P1');
      must(!trial || !fs.readdirSync(trial).some(n=>n.startsWith('v-') ||
        ['trial.json','trial-session.json','trial-live.json','extensions.json'].includes(n)),'TRIAL_ACTIVE');
    }
  });
  check('registration',()=>{
    const bro=checked(ctl,'d1/bro.json');
    if(bro) {
      const row=json(read(bro));
      must(['PREPARED','BOUND','RETIRING','RETIRED'].includes(row.phase),'BRO_STATE');
      if(['PREPARED','RETIRING'].includes(row.phase))must(row.operation===plan.operation,'BRO_PENDING');
      if(action==='withdraw')must(row.phase==='RETIRED','BRO_BOUND');
    }
    if(action==='withdraw') {
      for(const key of ['A1','P1']) {
        const dir=checked(ew,key);
        if(!dir)continue;
        for(const name of fs.readdirSync(dir).filter(n=>/^v-/.test(n))) {
          const sid=checked(dir,name+'/base/distribution/supply-id.json');
          must(!sid || json(read(sid)).rid!==id.rid,'REFERENCED');
        }
      }
      must(!state?.versions.some(v=>v.supply?.rid===id.rid) && !checked(ew,'P1/trial.json'),'REFERENCED');
    }
  });
  if(isInstall) {
    check('installation',()=>{
      const target=checked(ew,'A1/v-'+release.slice(0,24));
      if(!target) {
        must(action!=='restage' && !state?.versions?.some(v=>v.artifactDigest===release),'MISSING_STAGE');
        return;
      }
      const receipt=checked(ctl,'stage-'+release+'.json');
      must(stat(target).isDirectory() && receipt,'CONFLICT');
      const rawStage=read(receipt), item=json(rawStage);
      const identity=s=>[volume,String(s.ino),String(s.birthtimeNs)];
      must(sha(rawStage)===digest(item) && item.artifactDigest===release && item.manifest===review.manifest &&
        item.productPin===approval.productPin && digest(item.product)===approval.productPin &&
        item.index===doc.index && item.lock===doc.lock,'STAGE_VERSION');
      const image=item.checks?.image?.image, before=item.preimage;
      must(before && digest(before.home)===digest(identity(stat(home))) &&
        image?.before?.digest===digest(before) && image.tree===doc.tree && image.runtime===doc.runtime &&
        image.lock===doc.lock && image.scripts===doc.scripts &&
        (latest?.artifactDigest===release?digest(latest)===digest(item):before.state===review.active),'STAGE_PREIMAGE');
      const slot=checked(ew,'R/'+id.rid.slice(0,16));
      must(slot && stat(slot).isDirectory(),'STAGE_SUPPLY');
      const marker=read(checked(slot,'.complete.json'));
      const binding={schema:'EW.SupplyBinding/1',rid:id.rid,rights:id.rights,device,user,
        owner:digest(owner.account),root:digest(identity(stat(slot))),receipt:sha(marker)};
      must(digest(binding)===digest(item.supply),'STAGE_SUPPLY');
      const indexFile=checked(slot,'supply.json');
      must(indexFile && stat(indexFile).isFile() && stat(indexFile).size<=16777216n,'STAGE_SUPPLY');
      const indexBytes=fs.readFileSync(indexFile);
      must(sha(indexBytes)===id.rid,'STAGE_SUPPLY');
      const catalog=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(indexBytes));
      const deployments={};
      for(const provider of Object.keys(catalog.components)) {
        const groups=catalog.groups.filter(g=>g.id===provider);
        deployments[provider]=digest({rid:id.rid,provider,groups});
      }
      must(item.checks.deployments && digest(item.checks.deployments)===digest(deployments),'STAGE_DEPLOYMENT');

      // Match transaction.inventory and preview.image before permitting any R write.
      const rows={'/':identity(stat(target))}, contents=[], todo=[''];
      let count=1;
      while(todo.length) {
        const parent=todo.pop();
        for(const name of fs.readdirSync(p.join(target,parent))) {
          const k=parent+name, file=p.join(target,k), s=stat(file);
          must(s && ++count<=6000 && s.size<=104857600n && !s.isSymbolicLink(),'STAGE_INVENTORY');
          if(s.isDirectory()) {
            rows[k+'/']=identity(s);
            todo.push(k+'/');
          } else {
            must(s.isFile() && s.nlink===1n,'STAGE_INVENTORY');
            const h=sha(fs.readFileSync(file));
            rows[k]=[...identity(s),h];
            contents.push([k,Number(s.size),h]);
          }
        }
      }
      contents.sort((a,b)=>Buffer.compare(Buffer.from(a[0]),Buffer.from(b[0])));
      must(digest(rows)===item.tree && digest(contents)===image.preview &&
        rows['policy.json']?.[3]===item.policy && rows['deps/'] && !rows['base/deps/'] &&
        !rows['modules.sha256'] && rows['base/modules/index.json']?.[3]===doc.index,'STAGE_TREE');
      const scripts=['INSTALL.md','Install.cmd','Install.ps1'];
      const pins=scripts.map(k=>[k,doc.entries[k][1]]);
      pins.push(['flow.cmd',rows['base/flow.cmd']?.[3]]);
      must(digest(pins)===doc.scripts,'STAGE_LAUNCH');
      for(const [k,entry] of Object.entries(doc.entries))
        if(!scripts.includes(k))must(rows['base/'+k]?.[3]===entry[1],'STAGE_MEDIA');
      const index=json(read(checked(target,'base/modules/index.json')));
      const text=read(checked(target,'base/distribution/defaults.toml')).toString('utf8');
      const aliases=JSON.parse(/^aliases\s*=\s*(\[.*\])$/m.exec(text)[1]);
      for(const alias of Object.keys(index.aliases).sort())
        if(alias.startsWith('$') && !('external' in index.modules[index.aliases[alias]]))aliases.push(alias.slice(1));
      must(digest(aliases)===digest(item.aliases),'STAGE_ALIASES');
    });
    check('capacity',()=>{
      must(Number.isSafeInteger(plan.reserve) &&
        plan.reserve>=Number(stat(archive).size)+65368064+320*1024*1024,'CAPACITY');
    });
    check('aliases',()=>{
      const defaults=read(checked(kit,'distribution/defaults.toml')).toString('utf8');
      const names=latest?.aliases??JSON.parse(/^aliases\s*=\s*(\[.*\])$/m.exec(defaults)[1]);
      const preview=latest?'A1/v-'+latest.artifactDigest.slice(0,24)+'/preview/':null;
      const agents=checked(home,'.codex/AGENTS.md');
      const text=agents?new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(read(agents)):'';
      const begin='<!-- EW:C1 BEGIN -->',end='<!-- EW:C1 END -->';
      const count=label=>text.split(label).length-1;
      must(count(begin)===count(end) && count(begin)<=1 && text.indexOf(begin)<=text.indexOf(end),'SECTION');
      const section=count(begin)?text.slice(text.indexOf(begin),text.indexOf(end)+end.length):null;
      const oldSection=/^section = "([a-f0-9]{64})"$/m.exec(defaults)[1];
      const oldSkill=/^skill = "([a-f0-9]{64})"$/m.exec(defaults)[1];
      if(preview)must(section && sha(section)===sha(read(checked(ew,preview+'AGENTS.md'))),'SECTION');
      else if(section)must(sha(section)===oldSection,'SECTION');
      for(const alias of names) {
        must(/^[a-z][a-z0-9_.-]*$/.test(alias) && !checked(home,'.agents/skills/'+alias),'ALIAS');
        const folder=checked(home,aliasRoot+alias);
        if(folder)must(fs.readdirSync(folder).every(k=>k==='SKILL.md'),'OCCUPIED');
        const entry=checked(home,aliasRoot+alias+'/SKILL.md');
        const expected=preview?sha(read(checked(ew,preview+'skills/'+alias+'/SKILL.md'))):
          alias==='engineering-workflow' && section?oldSkill:null;
        must((entry?sha(read(entry)):null)===expected,'ALIAS');
      }
    });
  }
  return {device,rid:id.rid,operation:plan.operation,issues};
}
try {process.stdout.write(JSON.stringify(approved()))}
catch(e){process.stdout.write(JSON.stringify({state:'BLOCKED',code:/^[A-Z_]+$/.test(e.message)?e.message:'PROOF'}));process.exitCode=2}
'@
    $serial = Get-EwVolumeSerial "$Control\d1\owner.json"
    $arguments = @('--no-warnings','--input-type=commonjs','-',$PSScriptRoot,$HomeRoot,$Control,$Action,
                   $Digest,$sid,[Environment]::MachineName,$ownerDigest,$Archive,$serial)
    $context = Wait-EwProcess (Start-EwProcess $node $arguments $inspect)
    if ($context.code -ne 0) {throw $context.result.code}
    return $context.result
}

function Get-EwProblems($Context) {
    foreach ($issue in $Context.issues) {Write-Output $issue}
    try {$desktop = Test-EwDesktop} catch {$desktop = $false}
    if (!$desktop) {[pscustomobject]@{identity='desktop';code='APP_UNAVAILABLE'}}
    $parents = @("$Control\..\R",$Control)
    if ($Action -cin @('preflight','samples','stage','restage')) {
        $parents += @("$HomeRoot\.codex\skills","$HomeRoot\.codex\skills\bro")
    }
    foreach ($p in $parents) {
        try {$ok = Test-EwAccess ([IO.Path]::GetFullPath($p))} catch {$ok = $false}
        if (!$ok) {[pscustomobject]@{identity='permission';code='ACL'}; break}
    }
}
function Confirm-EwLaunch([string]$Slot,[string]$Rid) {
    Confirm-EwPath $Slot
    foreach ($suffix in @('.json','.work','.retired.pending')) {
        if (Test-Path -LiteralPath (Join-Path (Split-Path $Slot) ('.'+$Rid.Substring(0,16)+$suffix))) {throw 'PENDING'}
    }
    if ((Get-SetupFileDigest "$Slot\supply.json") -cne $Rid) {throw 'SLOT_INDEX'}
    $lock = Read-EwObject "$PSScriptRoot\distribution\release.lock.json"
    foreach ($part in ($lock.components | Where-Object id -eq python).artifacts) {
        if ($part.kind -eq 'file') {
            $entry = Join-Path "$Slot\python" $part.path
            Confirm-EwPath $entry
            if ((Get-SetupFileDigest $entry) -cne $part.sha256) {throw 'PYTHON_IMAGE'}
        }
    }
}
$mutex = $null
$held = $false
$exitCode = 2
try {
    if (![Environment]::Is64BitOperatingSystem -or ![Environment]::Is64BitProcess -or
        $HomeRoot -cne [Environment]::GetFolderPath('UserProfile') -or $HomeRoot -cne $env:USERPROFILE -or
        $Control -cne [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'),'EngineeringWorkflow\Setup') -or
        $Control -cne [IO.Path]::Combine($HomeRoot,'AppData\Local\EngineeringWorkflow\Setup')) {throw 'USER_DOMAIN'}
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $mutex = [Threading.Mutex]::new($false,('Global\EW.D01.Setup.'+$sid))
    try {$held = $mutex.WaitOne(0)}
    catch [Threading.AbandonedMutexException] {$held=$true;throw 'RECONCILE'}
    if (!$held) {throw 'BUSY'}
    Confirm-EwPath $HomeRoot
    Confirm-EwPath $Control
    foreach ($protected in @($Control,"$HomeRoot\.codex","$HomeRoot\.agents",(Split-Path $Control))) {
        if ($PSScriptRoot -eq $protected -or $PSScriptRoot.StartsWith($protected+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'MEDIA_LOCATION'}
    }
    Confirm-EwPath "$Control\d1\owner.json"
    Confirm-EwPath "$Control\d1\live.json"
    $ownerDigest = Get-SetupFileDigest "$Control\d1\owner.json"
    $liveDigest = Get-SetupFileDigest "$Control\d1\live.json"
    $owner = Read-EwObject "$Control\d1\owner.json" $ownerDigest
    if (!$Digest) {$Digest = $owner.artifactDigest}
    if ($owner.artifactDigest -isnot [string] -or $owner.artifactDigest -cne $Digest -or
        $owner.source -cne 'app.userMessage' -or $owner.approved -isnot [bool] -or !$owner.approved -or
        $owner.home -cne $HomeRoot -or $Digest -cnotmatch '\A[a-f0-9]{64}\z') {throw 'PACKAGE_SCOPE'}
    if (!$Archive) {
        $items = @(Get-ChildItem -LiteralPath (Split-Path $PSScriptRoot) -File -Filter '*.zip' |
            Where-Object { !$_.LinkType -and $_.Length -le 200MB -and (Get-SetupFileDigest $_.FullName) -ceq $Digest })
        if ($items.Count -ne 1) {throw 'ARCHIVE'}
        $Archive = $items[0].FullName
    }
    Confirm-EwPackage $PSScriptRoot $Archive $Digest
    $review = Confirm-EwAuthority
    $node = Join-Path $PSScriptRoot 'media\tools\bin\node.exe'
    $context = Get-EwContext
    $issues = @(Get-EwProblems $context)
    $rid = $context.rid
    $slot = Join-Path (Split-Path $Control) ('R\'+$rid.Substring(0,16))
    $request = @{home=$HomeRoot;archive=$Archive;expanded=$PSScriptRoot;release=$Digest
        rid=$rid;action=$Action;device=$context.device;user=$sid}
    $verb = 'preflight'
    if ($Action -cin @('samples','stage','restage')) {
        if (!$issues.Count) {$verb='restore'}
    } elseif ($Action -ceq 'withdraw') {
        if ($issues.Count) {throw $issues[0].code}
        $verb = 'withdraw'
    } elseif ($Action -cne 'preflight' -and ![IO.Directory]::Exists($slot)) {
        throw 'MISSING_SLOT'
    }
    $supplyScript = Join-Path $PSScriptRoot 'distribution\supply.mjs'
    $null = Confirm-EwAuthority
    $child = Start-EwProcess $node @($supplyScript,$verb) (ConvertTo-Json -Compress -InputObject $request)
    $supply = Wait-EwProcess $child
    $report = $supply.result
    if ($report.release -cne $Digest -or $report.rid -cne $rid -or !$report.items) {throw 'SUPPLY_REPORT'}
    if ($issues.Count) {
        foreach ($issue in $issues) {
            $key = 'bootstrap/'+$issue.identity
            $proof = @{identity=$key;phase='TARGET';method='OBSERVE';release=$Digest;rid=$rid;observed=@{error=$issue.code}}
            $report.items += [pscustomobject]@{identity=$key;phase='TARGET';state='DENY';reason=$issue.code
                evidence=$proof;next='RECHECK_TARGET'}
        }
        $report.state = 'BLOCKED'
        Write-EwResult (ConvertTo-Json -InputObject $report -Compress -Depth 18)
    } elseif ($supply.code -ne 0 -or $report.state -cne 'READY') {
        Write-EwResult $supply.text
    } else {
        if ($report.slot -cne $slot -or $report.operation -cne $context.operation -or
            !$report.operation -or @($report.items | Where-Object state -cne 'READY').Count) {throw 'SUPPLY_REPORT'}
        $null = Confirm-EwAuthority
        if ($Action -cin @('preflight','withdraw')) {
            Write-EwResult $supply.text
            $exitCode = 0
        } else {
            Confirm-EwLaunch $slot $rid
            $python = Join-Path $slot 'python\python.exe'
            $arguments = @('-I','-B','-S',"$PSScriptRoot\distribution\install.py",$Action,'--control',$Control,
                '--archive',$Archive,'--digest',$Digest,'--home-root',$HomeRoot,
                ('--operation='+$report.operation),('--owner-digest='+$ownerDigest))
            $null = Confirm-EwAuthority
            $child = Start-EwProcess $python $arguments ''
            # The Python entry acquires the same mutex independently and rechecks
            # the pinned owner, operation, approval and slot before any effect.
            $mutex.ReleaseMutex()
            $held = $false
            $completed = Wait-EwProcess $child
            Write-EwResult $completed.text
            $exitCode = $completed.code
        }
    }
} catch {
    $code = $_.Exception.Message
    if ($code -cnotmatch '\A[A-Z_]{2,48}\z') {$code='BOOTSTRAP'}
    Write-EwResult (ConvertTo-Json -Compress -InputObject @{state='BLOCKED';action=$Action;code=$code})
} finally {
    if ($held) {$mutex.ReleaseMutex()}
    if ($null -ne $mutex) {$mutex.Dispose()}
}
exit $exitCode
