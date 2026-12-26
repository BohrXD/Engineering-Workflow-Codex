// Self-contained checks. No discovery substitution, account reads or user-level install.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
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
