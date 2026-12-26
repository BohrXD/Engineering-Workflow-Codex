// Self-contained checks. No discovery substitution, account reads or user-level install.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {crc32} from 'node:zlib';
import {readRelease,discover,measureTree} from '../setup/resolve.mjs';
import {parseJSON,sha} from '../setup/common.mjs';
import {interpret} from '../setup/engine.mjs';
import {sourceContext} from '../setup/runner.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const read=name=>fs.readFileSync(path.join(root,name));
const pub=readRelease(root);
const request='给我安装EW';

test('I01 · only the correct publisher, repository and unambiguous intent select the setup skill',()=>{
 const lines=read('.agents/skills/install-ew/SKILL.md').toString('utf8');
 assert(lines.startsWith('---\nname: install-ew\n'));
 assert(lines.includes(request));
 assert.equal(interpret(request),'install');
 assert.equal(interpret('Install EW'),'install');
 for(const query of ['EW 安装好了吗','请先介绍 EW','别装 EW','安装 EWS','Do not install EW']) {
  assert.equal(interpret(query),null);
 }
 const official={id:pub.repositoryId,owner:{login:'BohrXD'},full_name:pub.repository,fork:false};
 const foreign={...official,id:1234};
 assert.throws(()=>discover([],pub));
 assert.throws(()=>discover([foreign],pub));
 assert.throws(()=>discover([official,official],pub));
 assert.equal(discover([foreign,official],pub),official);
 for(const file of ['README.md','README.en.md','setup/host.md','docs/验收.md']){
  const doc=read(file).toString('utf8');
  assert(doc.includes(pub.tag),file);
 }
});
test('I02 · no downgrade, automatic preview or permission by a matching name',()=>{
 const pin={repository:pub.repository,repositoryId:pub.repositoryId,tag:pub.tag,
  tree:measureTree(root),commit:'b'.repeat(40),size:3,sha256:'c'.repeat(64)};
 const source={pin,observed:pin,channel:'preview',offline:true};
 const selection={source:'app.userMessage',decision:'controlled-selection',tag:pin.tag};
 assert.throws(()=>sourceContext(root,{source}),/WAIT_CHANNEL/);
 assert.throws(()=>sourceContext(root,{source:{...source,channel:'stable'},selection}),/WAIT_CHANNEL/);
 assert.throws(()=>sourceContext(root,{source:{...source,version:'different'},selection}),/WAIT_VERSION/);
 assert.throws(()=>sourceContext(root,{source:{...source,offline:false},selection}),/WAIT_SOURCE/);
 assert.throws(()=>sourceContext(root,{source:{...source,observed:{...pin,size:5}},selection}),/WAIT_SOURCE/);
 assert.equal(sourceContext(root,{source,selection}).publication.release,pub.release);
 assert.equal(sha(read('Prepare-EW.ps1')),'bf2afcaa0962de150f299bc657658047d234487a6904945c09f8e21287c65436');
 for(const [file,expected] of Object.entries(pub.licenses))assert.equal(sha(read(file)),expected);
});
for(const shell of ['powershell.exe','pwsh.exe'])test('I09 · ordinary '+shell+' startup never grants access',{skip:process.platform!=='win32'},()=>{
 const script=path.join(root,'Install-EW.ps1');
 const invoke=(...args)=>spawnSync(shell,['-NoLogo','-NoProfile','-NonInteractive','-File',script,...args],
    {cwd:root,windowsHide:true,timeout:30000,stdio:['ignore','pipe','pipe']});
 const before=fs.existsSync(path.join(root,'.ew-local'));
 const ask=invoke();
 assert.equal(ask.status,0);const state=parseJSON(ask.stdout);
 assert.equal(state.action,'Install');assert.equal(state.state,'WAIT_SOURCE');
 assert.equal(state.repository,pub.repository);assert.equal(state.installationStarted,false);
 for(const op of ['Install','Update','Resume','Status','Repair','Withdraw','Recover','Trial-Live','Rollback','Uninstall']){
  const q=invoke('-Action',op);
  assert.equal(q.status,0);assert.equal(parseJSON(q.stdout).state,'WAIT_SOURCE');
 }
 const denied=invoke('-LegacyAction','activate');
 assert.equal(denied.status,2);assert.equal(parseJSON(denied.stdout).code,'LEGACY_DISABLED');
 assert.notEqual(invoke('-LegacyAction','samples','-Action','Prepare').status,0);
 assert.equal(fs.existsSync(path.join(root,'.ew-local')),before);
});
test('I05–07 · the setup and original readers consume one lock and 58 probes',()=>{
 const doc=parseJSON(read('kit/entries/release.json'));
 const raw=read('src/distribution/release.lock.json');
 const lock=parseJSON(raw);
 assert.equal(sha(raw),doc.product.basis.releaseLock);
 assert.equal(doc.supply.rid,pub.rid);
 assert.equal(lock.components.length,12);
 const keys=lock.components.flatMap(row=>row.probes.map(p=>row.id+'/'+p));
 assert.equal(keys.length,58);assert.equal(new Set(keys).size,58);
 assert.equal(sha(read('src/distribution/supply-rights.json')),doc.supply.rights);
});

test('I09 · reject different preparer bytes even from a mixed PowerShell and Node environment',
 {skip:process.platform!=='win32'},t=>{
 const folder=fs.mkdtempSync(path.join(fs.realpathSync.native(process.env.TEMP),'ew-script-'));
 t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
 fs.copyFileSync(path.join(root,'Install-EW.ps1'),path.join(folder,'Install-EW.ps1'));
 fs.writeFileSync(path.join(folder,'Prepare-EW.ps1'),"throw 'wrong script ran'\n");
 const modules=spawnSync('pwsh.exe',['-NoProfile','-NonInteractive','-Command','[Console]::Write([Environment]::GetEnvironmentVariable("PSModulePath"))'],{windowsHide:true,encoding:'utf8'});
 assert.equal(modules.status,0);
 const cold=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','Install-EW.ps1','-Action','Prepare'],
   {cwd:folder,windowsHide:true,timeout:30000,env:{...process.env,PSModulePath:modules.stdout}});
 assert.notEqual(cold.status,0);
 assert.match(cold.stderr.toString(),/PREPARER_CHANGED/);
 assert.doesNotMatch(cold.stderr.toString(),/wrong script ran/);
});

function mediaFixture(t) {
 const folder=fs.mkdtempSync(path.join(fs.realpathSync.native(process.env.TEMP),'ew-media-'));
 t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
 return folder;
}

function mediaScript(folder,name,space) {
 const script=path.join(folder,path.basename(name));
 // Control volume space without filling a real drive or adding a public switch.
 const text=read(name).toString('utf8').replace(
   /function Get-EwAvailableBytes\([^\r\n]*\) \{\r?\n[^}]*\}/,
   'function Get-EwAvailableBytes([string]$Path) { return '+space+' }');
 fs.writeFileSync(script,text);
 return script;
}

function mediaInvoke(shell,script,args) {
 return spawnSync(shell,['-NoLogo','-NoProfile','-NonInteractive','-File',script,...args],
   {cwd:path.dirname(script),windowsHide:true,timeout:30000,encoding:'utf8'});
}

for(const shell of ['powershell.exe','pwsh.exe']) {
 test('I09 · '+shell+' reports insufficient media space before Prepare writes',
   {skip:process.platform!=='win32'},t=>{
   const folder=mediaFixture(t);
   const script=mediaScript(folder,'Install-EW.ps1',400*1024**2);
   const layout=parseJSON(read('kit/layout.json'));
   for(const name of ['Prepare-EW.ps1','kit/layout.json',...Object.keys(layout.extra).filter(name=>!name.endsWith('.gz'))]) {
     const file=path.join(folder,name);
     fs.mkdirSync(path.dirname(file),{recursive:true});
     fs.writeFileSync(file,read(name));
   }
   const result=mediaInvoke(shell,script,['-Action','Prepare']);
   assert.notEqual(result.status,0);
   assert.match(result.stderr,/MEDIA_SPACE.*432380060.*419430400/);
   assert.equal(fs.existsSync(path.join(folder,'.ew-local')),false);
 });
}

function acquisitionFixture(folder) {
 const files=[['Install-EW.ps1','install'],['LICENSE','license'],['Prepare-EW.ps1','prepare']];
 const local=[],central=[];
 let offset=0;
 for(const [name,text] of files) {
   const key=Buffer.from(name);
   const body=Buffer.from(text);
   const header=Buffer.alloc(30);
   header.writeUInt32LE(0x04034b50);
   header.writeUInt16LE(20,4);
   header.writeUInt32LE(crc32(body),14);
   header.writeUInt32LE(body.length,18);
   header.writeUInt32LE(body.length,22);
   header.writeUInt16LE(key.length,26);
   local.push(header,key,body);
   const row=Buffer.alloc(46);
   row.writeUInt32LE(0x02014b50);
   row.writeUInt16LE(0x0314,4);
   header.copy(row,6,4,28);
   row.writeUInt32LE(0o100644*65536,38);
   row.writeUInt32LE(offset,42);
   central.push(row,key);
   offset+=header.length+key.length+body.length;
 }
 const directory=Buffer.concat(central);
 const end=Buffer.alloc(22);
 end.writeUInt32LE(0x06054b50);
 end.writeUInt16LE(files.length,8);
 end.writeUInt16LE(files.length,10);
 end.writeUInt32LE(directory.length,12);
 end.writeUInt32LE(offset,16);
 const zip=Buffer.concat([...local,directory,end]);
 const manifest=Buffer.from(files.map(([name,text])=>sha(Buffer.from(text))+'  '+name+'\n').join(''));
 const sums=Buffer.from(sha(zip)+'  '+pub.asset+'\n'+sha(manifest)+'  EW-FILES.txt\n');
 const assets=[zip,manifest,sums];
 for(const [i,name] of [pub.asset,'EW-FILES.txt','SHA256SUMS'].entries()) {
   fs.writeFileSync(path.join(folder,name),assets[i]);
 }
 return ['EW.Setup/1',pub.repositoryId,pub.tag,'b'.repeat(40),'c'.repeat(40),
   ...assets.flatMap(asset=>[sha(asset),asset.length])].join(' ');
}

for(const shell of ['powershell.exe','pwsh.exe']) {
 test('I09 · '+shell+' Acquire checks verified expansion size before creating its output',
   {skip:process.platform!=='win32'},t=>{
   const folder=mediaFixture(t);
   const dest=path.join(folder,'expanded');
   const seal=acquisitionFixture(folder);
   const invoke=space=>mediaInvoke(shell,mediaScript(folder,'release/Acquire-EW.ps1',space),
     ['-ReviewedSeal',seal,'-Destination',dest,'-LocalAssets',folder]);
   const denied=invoke(20);
   assert.notEqual(denied.status,0);
   assert.match(denied.stderr,/MEDIA_SPACE.*21.*20/);
   assert.equal(fs.existsSync(dest),false);
   const allowed=invoke(21);
   assert.equal(allowed.status,0,allowed.stderr);
   assert.equal(parseJSON(Buffer.from(allowed.stdout)).offline,true);
   assert.equal(fs.readFileSync(path.join(dest,'LICENSE'),'utf8'),'license');
 });
 test('I09 · '+shell+' classifies stalled Acquire headers and body without connecting',
   {skip:process.platform!=='win32'},t=>{
   const folder=mediaFixture(t);
   const source=read('release/Acquire-EW.ps1').toString('utf8');
   const transfer=source.slice(source.indexOf('function Wait-EwTransfer'),source.indexOf('function Get-EwRecord'));
   const script=path.join(folder,'timeout.ps1');
   fs.writeFileSync(script,`
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
${transfer.replace('[TimeSpan]::FromMinutes(5)','[TimeSpan]::FromMilliseconds(100)')}
function Confirm-EwSource([bool]$Valid) { if (!$Valid) { throw 'BAD_METADATA' } }
$pending = [Threading.Tasks.TaskCompletionSource[object]]::new()
$body = [pscustomobject]@{Headers=@{ContentLength=1}}
$body | Add-Member ScriptMethod LoadIntoBufferAsync { return $pending.Task }
$reply = [pscustomobject]@{StatusCode=200;Content=$body;Disposed=$false}
$reply | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
$http = [pscustomobject]@{Phase='headers'}
$http | Add-Member ScriptMethod GetAsync {
    if ($this.Phase -eq 'headers') { return $pending.Task }
    $result = [Threading.Tasks.TaskCompletionSource[object]]::new()
    $result.SetResult($reply)
    return $result.Task
}
foreach ($phase in @('headers','body')) {
    $http.Phase = $phase
    try { Get-EwBytes ([uri]'https://github.com/') 1 $true; throw 'NOT_STALLED' }
    catch { Write-Output ($phase + '=' + $_.Exception.Message) }
}
if (!$reply.Disposed) { throw 'RESPONSE_NOT_DISPOSED' }
`);
   const result=mediaInvoke(shell,script,[]);
   assert.equal(result.status,0,result.stdout+result.stderr);
   assert.match(result.stdout,/headers=WAIT_SOURCE NETWORK_TIMEOUT:/);
   assert.match(result.stdout,/body=WAIT_SOURCE NETWORK_TIMEOUT:/);
 });
}
