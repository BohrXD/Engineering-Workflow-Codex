import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import * as machine from '../setup/machine.mjs';
import {digest,sha} from '../setup/common.mjs';
const base=fileURLToPath(new URL('../',import.meta.url));
const read=k=>fs.readFileSync(path.join(base,k));
const view=k=>JSON.parse(read(k));
const pub=view('setup/channel.json');
const aliases=['engineering-workflow','ew-context'];
function example(t){
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'g62-'));
 const root=path.join(home,'.codex');
 fs.mkdirSync(root);
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const ctx={home,release:pub.release,rid:pub.rid,aliases};
 return {ctx,root,put:(f,raw)=>{const p=path.join(root,f);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,raw);}};
}
test('global instructions survive 32 KiB and estimated insert boundaries, independent of local project settings',t=>{
 const {ctx,root,put}=example(t);
 for(const n of [31809,32768,32769,35198,98305]){
  const data=Buffer.from('\uFEFF中文\r\n'+'z'.repeat(n-11));
  assert.equal(data.length,n);
  put('AGENTS.md',data);
  for(const limit of ['# defaults','project_doc_max_bytes = 0','project_doc_max_bytes = 98304']){
   put('config.toml',limit);
   const v=machine.observeTree(ctx);
   assert.deepEqual(v.issues,[]);
   assert.equal(v.instructions.bytes,n);
   assert.deepEqual(fs.readFileSync(path.join(root,'AGENTS.md')),data);
   assert.equal(fs.readFileSync(path.join(root,'config.toml'),'utf8'),limit);
  }
 }
});
test('an oversized legacy global file still requires an exact, unique fragment and matching skill',t=>{
 const {ctx,put}=example(t);
 const managed='<!-- EW:C1 BEGIN -->\nmanaged\n<!-- EW:C1 END -->';
 ctx.previousSection=sha(Buffer.from(managed));
 ctx.previousSkill=sha(Buffer.from('issued'));
 const full='header\n'+'甲'.repeat(12000)+'\n'+managed+'\nuser tail';
 put('AGENTS.md',full);
 assert(machine.observeTree(ctx).issues.includes('AGENTS_LEGACY_PAIR'));
 put('skills/engineering-workflow/SKILL.md','issued');
 const v=machine.observeTree(ctx);
 assert.deepEqual(v.issues,[]);
 assert.equal(v.instructions.managedBytes,Buffer.byteLength(managed));
 put('AGENTS.md',full.replace('managed','modified'));
 assert(machine.observeTree(ctx).issues.includes('AGENTS_CONFLICT'));
 put('AGENTS.md',full+managed);
 assert.throws(()=>machine.observeTree(ctx),{code:'MANAGED_SECTION'});
 put('AGENTS.md',Buffer.from([0xff,0xfe]));
 assert.throws(()=>machine.observeTree(ctx),{code:'AGENTS_ENCODING'});
});
test('global override, foreign skills, and unsupported home never silently pass',t=>{
 const {ctx,put}=example(t);
 put('AGENTS.override.md','owned by the user');
 put('skills/ew-context/SKILL.md','independent');
 const issues=machine.observeTree({...ctx,alternate:true}).issues;
 for(const id of ['CODEX_HOME','AGENTS_OVERRIDE','SKILL_CONFLICT:ew-context'])assert(issues.includes(id),id);
});
test('a trailing directory separator on the default home denotes the same physical directory',{skip:process.platform!=='win32'},()=>{
 const source=read('setup/inspect.ps1').toString('utf8');
 const w=source.match(/function Test-EwCodexHome[\s\S]*?\r?\n\}/);
 assert(w,'requires the actual home comparison');
 const caseScript=w[0]+String.raw`
$profileDir='C:\Users\Test'
foreach ($v in @('','C:\Users\Test\.codex\','c:\users\TEST\.CODEX','C:\Users\Test\.codex2','D:\Elsewhere\.codex')){ Test-EwCodexHome $profileDir $v }
`;
 const p=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',caseScript],{encoding:'utf8',windowsHide:true});
 assert.equal(p.status,0);
 assert.deepEqual(p.stdout.trim().split(/\r?\n/),['True','True','True','False','False']);
});
const host={authorized:true,stopped:false,leases:[],host:{superpowers:{enabled:true,version:'7.1.0'}},access:{target:true,bro:true,preimage:true},capabilities:{accountBinding:true,events:true,projectTrial:true,userOrigin:true,singleController:true,detach:true,freshSession:true,team:true,browser:true},reader:true,roots:{},streams:{},https:[],packages:{'git.archive':'x','git.reader':'y'}};
test('the presence of an unrelated source root cannot stand in for the Git reader',()=>{
 const ctx={issues:[],desktop:true,supplied:false};
 const issue=(roots,streams)=>machine.inspectReadiness(ctx,{...host,reader:false,roots,streams});
 assert(issue({python:'only'},{}).includes('ARCHIVE_READER'));
 assert(issue({git:'missing'},{}).includes('ARCHIVE_READER'));
 assert(issue({},{external:'missing'}).includes('ARCHIVE_READER'));
});
test('precise allocation follows the signed supply calculation; recovery and withdrawal do not inherit the install threshold',()=>{
 const raw=read('kit/EW-Dependencies/supply.json');
 const profile=machine.supplyCapacity(raw,pub.rid,4096,view('src/distribution/supply-rights.json').sources.git);
 const ctx={free:3800000000,reserve:900<<20,capacity:profile,issues:[],supplied:false,desktop:true};
 assert.equal(machine.actionContext(ctx,'samples',host).required,3737047040);
 assert(!machine.inspectReadiness(ctx,host,'samples').includes('DISK'));
 assert(machine.inspectReadiness({...ctx,free:3737047039},host,'samples').includes('DISK'));
 assert(!machine.inspectReadiness({...ctx,free:1e8,supplied:true},host,'withdraw').includes('DISK'));
 assert.equal(machine.actionContext({...ctx,supplied:true},'rollback-observe',host).reserve,0);
 assert.throws(()=>machine.supplyCapacity(raw,'0'.repeat(64),4096,{}),{code:'SUPPLY_INDEX'});
});

import * as requirements from '../setup/requirements.mjs';
test('check the whole effective alias list including the non-external ew.context module',()=>{
 const defaults=JSON.parse(/^aliases = (.+)$/m.exec(read('src/distribution/defaults.toml').toString('utf8'))[1]);
 const names=requirements.configuredNames(defaults,view('kit/entries/modules/index.json'));
 assert(names.includes('ew-context'));
 assert(!names.includes('bro'));
 assert.equal(names.length,defaults.length+1);
});
test('only fresh, permitted, account-bound facts may request a real host observation',()=>{
 const ctx={issues:[],desktop:true,now:'2026-12-30T03:00:00Z'};
 const f={...host,session:'current',turn:'now',observedAt:ctx.now,windows:{week:34},scopes:['READ'],
  expires:'2026-12-30T03:05:00Z'};
 assert.deepEqual(requirements.hostPrerequisites(ctx,f),[]);
 const problems=requirements.hostPrerequisites({...ctx,issues:['AGENTS_OVERRIDE','ACCESS']},{
   ...f,capabilities:{},leases:['owned'],windows:{week:0},expires:ctx.now});
 for(const key of ['AGENTS_OVERRIDE','ACCESS','ACCOUNT_BINDING','LEASES','BUDGET','HOST_TIME'])assert(problems.includes(key),key);
 for(const bad of [{authorized:'true'},{authorized:false},{stopped:true},{stopped:null},{consent:{revoked:true}},
   {budgetControls:{hardLimitReached:true}},{windows:{}},{budgetControls:{rule:{enabled:true,compare:'LE',percent:34},pending:false,hardLimitReached:false}}])
  assert(requirements.hostPrerequisites(ctx,{...f,...bad}).length);
});
test('readiness distinguishes missing downloader inputs from optional authorized network sources',()=>{
 const index=view('kit/EW-Dependencies/supply.json'),rights=view('src/distribution/supply-rights.json');
 const spec=requirements.sourceRequirements(index,rights.sources);
 const empty={packages:{},roots:{},streams:{},https:[]};
 const none=requirements.inventoryCoverage(spec,empty);
 assert.equal(none.keys,373);assert.equal(none.unique,370);assert.equal(none.uncovered,373);
 const subset={...empty,https:['portable','git.reader','git.archive','git.sdk']};
 assert.equal(requirements.inventoryCoverage(spec,subset).uncovered,6);
 const all={...empty,packages:Object.fromEntries(Object.keys(spec).map(k=>[k,'approved']))};
 assert.equal(requirements.inventoryCoverage(spec,all).uncovered,0);
 assert.equal(requirements.inventoryCoverage(spec,{...empty,roots:{git:'folder'}}).uncovered,null);
});

test('only exact managed delimiters count and impossible signed journal sizes fail early',t=>{
 const {ctx,put}=example(t);
 put('AGENTS.md','<!-- EW:C10 owned annotation -->\n');
 assert.equal(machine.observeTree(ctx).issues.length,0);
 put('AGENTS.md','a'.repeat(1600000));
 assert(machine.observeTree(ctx).issues.includes('AGENTS_JOURNAL_SIZE'));
});
test('the planning time and scope checks match a real samples review',()=>{
 const ctx={desktop:true,issues:[],now:'2026-12-30T03:00:00Z'};
 const f={...host,session:'caller',turn:'t',scopes:['READ'],observedAt:'2026-12-30T03:00:00+00:00',
  expires:'2026-12-30T05:00:00Z',windows:{week:80}};
 assert(requirements.hostPrerequisites(ctx,f).includes('HOST_TIME'));
 assert(machine.inspectReadiness(ctx,f).includes('SCOPE'));
});
