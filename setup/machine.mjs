import fs from 'node:fs';
import {digest} from './common.mjs';
import {runtimeLimits,validScope} from './evidence.mjs';
import {inventoryCoverage,configuredNames,installationReserve,needsReader,resourceSummary,supplyCapacity} from './requirements.mjs';
export {actionContext,supplyCapacity} from './requirements.mjs';
import {readDesktop} from './host.mjs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';

const {join,dirname}=path;
const helper=fileURLToPath(new URL('./inspect.ps1',import.meta.url));
const legacy='1f08b37a9b0b1464f20b11ba40cb1049027d4e4d5a040fa9585d4c4c182d950c';
const legacyManifest='5fb7852a68958e06cc022289e64a0bced13e37e2f27edfcbae4b645a59cb10fb';
const hex=b=>createHash('sha256').update(b).digest('hex');
const valid=s=>typeof s==='string' && /^[0-9a-f]{64}$/.test(s);
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function directoryKey(identity){
 if(!Array.isArray(identity)||identity.length!==3||!identity.every(k=>typeof k==='string'&&/^[0-9]+$/.test(k))) fail('DIRECTORY_ID');
 return hex(JSON.stringify(identity)+'\n');
}
export function paths(home){
 const root=join(home,'AppData','Local','EngineeringWorkflow');
 return {root,control:join(root,'Setup'),a1:join(root,'A1'),p1:join(root,'P1'),supply:join(root,'R')};
}
function inspectOS(args=[]){
 if(process.platform!=='win32'||process.arch!=='x64') fail('WIN64_REQUIRED');
 const exe=join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
 const r=spawnSync(exe,['-NoLogo','-NoProfile','-NonInteractive','-File',helper,...args],{
  encoding:'utf8',cwd:dirname(helper),windowsHide:true,timeout:30000,maxBuffer:1024*1024
 });
 if(r.error||r.status!==0||r.stderr){
  const known=(r.stderr??'').match(/\b(USER_DOMAIN|X64_REQUIRED|VOLUME_ID|BIRTH|FOLDER_ID|UNSUPPORTED_FILE_ID)\b/);
  fail(known?.[1]??'OS_INSPECTION_FAILED');
 }
 return JSON.parse(r.stdout);
}
export function readIdentity(folder){
 if(!path.isAbsolute(folder)||!plain(folder)?.isDirectory())fail('FOLDER');
 const id=inspectOS(['-MeasurePath',folder]);
 directoryKey(id);
 return id;
}
function plain(p) {
 if(!path.isAbsolute(p))fail('PATH');
 const folders=[];
 for(let n=p;dirname(n)!==n;n=dirname(n))folders.push(n);
 for(const n of folders.reverse()){
  const stat=fs.lstatSync(n,{throwIfNoEntry:false});
  if(!stat)return null;
  if(stat.isSymbolicLink() || (n!==p&&!stat.isDirectory())) fail('LINK_OR_PATH');
  if(n===p)return stat;
 }
 return fs.lstatSync(p);
}
function bytes(p,max=4194304) {
 const st=plain(p);
 if(!st)return null;
 if(!st.isFile()||st.size>max||st.nlink!==1)fail('INVALID_FILE');
 const data=fs.readFileSync(p);
 const seen=plain(p);
 if(!seen||seen.ino!==st.ino||seen.size!==data.length||seen.mtimeMs!==st.mtimeMs)fail('CHANGED');
 return data;
}
function json(p) {
 const b=bytes(p);if(!b)return null;
 return JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(b));
}
function instructionText(b){
 try{return b?new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b):'';}
 catch{fail('AGENTS_ENCODING');}
}
function section(b){
 const t=instructionText(b);
 const parts=t.match(/<!-- EW:C1 BEGIN -->[\s\S]*?<!-- EW:C1 END -->/g);
 const begin=t.split('<!-- EW:C1 BEGIN -->').length-1,end=t.split('<!-- EW:C1 END -->').length-1;
 if(!begin&&!end)return null;
 if(parts?.length!==1||begin!==1||end!==1)fail('MANAGED_SECTION');
 return Buffer.from(parts[0]);
}
export function observeTree(ctx) {
 const {home,release,rid,aliases}=ctx;
 const {control,a1,p1,supply}=paths(home);
 const issues=[];
 const test=(condition,reason)=>{if(!condition)issues.push(reason);};
 test(home.length<=runtimeLimits.homeUnits,'HOME_LENGTH');
 if(plain(join(control,'STOP'))||plain(join(control,'d1/STOP'))||plain(join(a1,'STOP'))||plain(join(p1,'STOP')))issues.push('STOP');
 const activeFile=join(a1,'active.json');
 const active=json(activeFile);
 if(!active&&plain(activeFile))fail('ACTIVE_RECORD');
 if(active&&(!Array.isArray(active.versions)||!active.versions.length||!valid(active.versions.at(-1).artifactDigest)))fail('ACTIVE_RECORD');
 if(active&&ctx.identity)test(JSON.stringify(active.home)===JSON.stringify(ctx.identity),'USER_CHANGED');
 const item=active?.versions.at(-1);
 const installed=!item?'empty':item.artifactDigest===release?'current':item.artifactDigest===legacy&&!item.product&&item.manifest===legacyManifest?'legacy':'other';
 const config=join(home,'.codex');
 const loader=bytes(join(config,'AGENTS.override.md'));
 test(!instructionText(loader).trim(),'AGENTS_OVERRIDE');
 test(!ctx.alternate,'CODEX_HOME');
 const registration=bytes(join(config,'AGENTS.md'));
 const block=section(registration);
 const prev=item?join(a1,'v-'+item.artifactDigest.slice(0,24),'preview'):null;
 if(item) {
  test(!!block&&block.equals(bytes(join(prev,'AGENTS.md'))||Buffer.alloc(0)),'AGENTS_DRIFT');
 }else if(block)test(hex(block)===ctx.previousSection,'AGENTS_CONFLICT');
 // project_doc_max_bytes controls project guidance, not global file admission.
 // The inner registration owns the exact merge. Keep the user's original bytes intact.
 const instructions={bytes:registration?.length??0,managedBytes:block?.length??0,
  override:!!instructionText(loader).trim(),userFile:!!registration};
 // The .7 transaction serializes both complete images in Base64 in a 4 MiB
 // record. Reject only a proven lower bound; never guess the new fragment size.
 if(!item&&registration){
  const plainBytes=registration.length-(block?.length??0);
  const lowerBound=4*(Math.ceil(registration.length/3)+Math.ceil(plainBytes/3));
  if(lowerBound>runtimeLimits.journalBytes)issues.push('AGENTS_JOURNAL_SIZE');
 }
 if(!item&&block&&!bytes(join(config,'skills/engineering-workflow/SKILL.md')))issues.push('AGENTS_LEGACY_PAIR');
 for(const name of new Set([...(aliases??[]),...(item?.aliases??[])])) {
  if(!/^[a-z][a-z0-9_.-]*$/.test(name))fail('ALIAS');
  const folder=join(config,'skills',name);
  const where='skills/'+name+'/SKILL.md';
  const f=bytes(join(config,where));
  const managed=item?.aliases?.includes(name);
  test(!plain(join(home,'.agents/skills',name))&&(!plain(folder)||fs.readdirSync(folder).every(k=>k==='SKILL.md'))&&
    (managed?!!f&&f.equals(bytes(join(prev,where))||Buffer.alloc(0)):(!f||!!block&&name==='engineering-workflow'&&hex(f)===ctx.previousSkill)),
    'SKILL_CONFLICT:'+name);
 }
 const bdir=join(config,'skills/bro'),bf=bytes(join(bdir,'SKILL.md'));
 test(!plain(join(home,'.agents/skills/bro'))&&(!plain(bdir)||(fs.readdirSync(bdir).length===1&&bf&&hex(bf)===ctx.bro)),'BRO_CONFLICT');
 const slot=join(supply,rid.slice(0,16)), complete=json(join(slot,'.complete.json'));
 const stage=json(join(control,'stage-'+release+'.json'));
 const staged=!!plain(join(a1,'v-'+release.slice(0,24)));
 if(staged)test(stage?.artifactDigest===release&&stage?.supply?.rid===rid,'STAGE_CONFLICT');
 if(complete)test(complete.rid===rid&&complete.rights===ctx.rights&&complete.device===ctx.device&&complete.user===ctx.user,'SUPPLY_CONFLICT');
 const outstanding=[];
 const bro=json(join(control,'d1/bro.json'));
 if(bro&&!['PREPARED','BOUND','RETIRING','RETIRED'].includes(bro.phase))fail('BRO_STATE');
 if(['PREPARED','RETIRING'].includes(bro?.phase))outstanding.push('bro');
 const db=join(control,'setup.db');
 let unresolved=['-journal','-wal'].some(k=>plain(db+k)?.size);
 if(!unresolved&&plain(db)) {
  try {
   const url=pathToFileURL(db);url.search='?immutable=1';
   const {DatabaseSync}=createRequire(import.meta.url)('node:sqlite');
   const ledger=new DatabaseSync(url.href,{readOnly:true});
   try{
    ledger.exec('PRAGMA trusted_schema=OFF');
    const rows=ledger.prepare('SELECT body FROM projection WHERE domain=? AND k=?').all('control',hex('"installing"\n'));
    if(rows.some(row=>!Buffer.from(row.body).equals(Buffer.from('null\n'))))outstanding.push('transaction');
   }finally{ledger.close();}
  } catch {unresolved=true;}
 }
 const retirement=['.pending','.intent'].some(s=>plain(join(supply,'.'+rid.slice(0,16)+'.retired'+s)));
 if(retirement)outstanding.push('withdrawal');
 for(const [kind,where] of [['sample',join(control,'d1/samples-pending.json')],['trial',join(p1,'trial.json')],
    ['supply',join(supply,'.'+rid.slice(0,16)+'.json')],['transaction',join(a1,'transaction.json')],
    ['transaction',join(p1,'transaction.json')],['check',join(a1,'checking.json')]]){
  if(plain(where)&&!outstanding.includes(kind)&&!(kind==='supply'&&retirement))outstanding.push(kind);
 }
 if(plain(slot)&&!complete&&!outstanding.includes('supply'))issues.push('SUPPLY_UNOWNED');
 const closed=!!item&&!!plain(join(control,'connections-'+item.artifactDigest+'.json'));
 return {active,installed,staged,instructions,supplied:!!complete,closed,hasPrior:(active?.versions.length??0)>1,pending:outstanding[0]||null,
  unknown:!!unresolved||outstanding.length>1,outstanding,issues,broState:bf?'present':'absent'};
}
// Plan and Status need the verified AppX identity, never an account lookup.
export function inspectDesktop(probe,spec){
 try{
  const app=readDesktop(probe,spec);
  return {desktop:true,desktopError:null,desktopDigest:digest(app),appVersion:app.version};
 }catch(e){
  const code=/^APP_[A-Z_]+$/.test(e.code)?e.code:'APP_INSPECTION_FAILED';
  return {desktop:false,desktopError:code,desktopDigest:null,appVersion:null};
 }
}
export function inspectMachine(root,options={}){
 const {publication,commit}=options;
 if(!valid(publication?.release)||!valid(publication?.rid)||!/^[a-f0-9]{40}$/.test(commit))fail('SOURCE');
 const baseDir=join(root,'.ew-local',publication.runtime);
 const base=join(baseDir,'app');
 const archive=join(baseDir,'Engineering-Workflow-'+publication.runtime+'-win-x64.zip');
 const doc=json(join(base,'release.json')),approval=json(join(baseDir,'approval.json'));
 if(!approval||!doc||doc.product.version!==publication.runtime||doc.supply.rid!==publication.rid||
    doc.supply.rights!==publication.rights||hex(bytes(archive,200<<20))!==publication.release)fail('ARTIFACT');
 const lock=json(join(base,'distribution/release.lock.json'));
 const spec=lock.components.find(c=>c.id==='codex');
 const opa=lock.components.find(c=>c.id==='opa');
 const rawRights=bytes(join(base,'distribution/supply-rights.json'));
 if(!rawRights||hex(rawRights)!==doc.supply.rights)fail('RIGHTS');
 const rights=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(rawRights));
 const mod=bytes(join(base,'modules/index.json'));
 if(!mod||hex(mod)!==doc.index)fail('MODULE_INDEX');
 const index=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(mod));
 const probe=inspectOS();
 const {home,identity,user}=probe;
 const profile=paths(home);
 const registration=inspectDesktop(probe,spec);
 const defaults=bytes(join(base,'distribution/defaults.toml')).toString('utf8');
 const device=hex(JSON.stringify([probe.computer,identity[0]])+'\n');
 const ctx={...profile,home,user,identity,device,...registration,
  base,archive,approval,doc,
  alternate:probe.alternate,dependencies:join(baseDir,'EW-Dependencies'),originMachine:publication.originMachine,
  release:publication.release,rid:publication.rid,rights:publication.rights,commit,publication,
  aliases:configuredNames(JSON.parse(/^aliases = (.+)$/m.exec(defaults)[1]),index),previousSection:/^section = "(\w+)"/m.exec(defaults)[1],
  previousSkill:/^skill = "(\w+)"/m.exec(defaults)[1],bro:rights.skills['skills/bro/SKILL.md'],
  reserve:installationReserve(plain(archive).size,opa.artifacts[0].size),now:new Date().toISOString()};
 Object.assign(ctx,observeTree(ctx));
 if(probe.denied?.length)ctx.issues.push('ACCESS');
 if(!ctx.desktop)ctx.issues.push('CODEX_DESKTOP',ctx.desktopError);
 const disk=fs.statfsSync(home,{bigint:true});
 ctx.free=Number(disk.bavail*disk.bsize);
 ctx.capacity=supplyCapacity(bytes(join(ctx.dependencies,'supply.json'),16<<20),ctx.rid,Number(disk.bsize),rights.sources.git,rights.sources);
 ctx.readiness={instructions:ctx.instructions,skillNames:ctx.aliases,storage:resourceSummary(ctx),
  hostObserved:false,homeUnits:home.length,maxHomeUnits:runtimeLimits.homeUnits,
  archives:inventoryCoverage(ctx.capacity.sources),accessDenied:probe.denied??[],
  appVersion:ctx.appVersion,unresolved:ctx.unknown};
 return ctx;
}
export function inspectReadiness(ctx,facts,action='samples'){
 const issues=[...ctx.issues];
 if(ctx.capacity){
  const storage=resourceSummary(ctx,action,facts);
  if(!storage.sufficient)issues.push('DISK');
 }
 if(!ctx.desktop&&!issues.includes('CODEX_DESKTOP'))issues.push('CODEX_DESKTOP');
 if(!facts)return [...issues,'NATIVE_HOST'];
 if(!facts.authorized||facts.stopped||!Array.isArray(facts.leases)||facts.leases.length)issues.push('AUTHORITY');
 if(facts.scopes&&!validScope(action,facts.scopes))issues.push('SCOPE');
 if(facts.host?.superpowers?.enabled!==true||!/^7\.[1-9]\d*\.(?:0|[1-9]\d*)$/.test(facts.host?.superpowers?.version)) issues.push('SUPERPOWERS');
 if(facts.access?.preimage!==true||facts.access?.target!==true||facts.access?.bro!==true)issues.push('ACCESS');
 if(['samples','stage','trial-open','trial-bind','trial-close','activate','restage'].includes(action)){
  for(const k of ['accountBinding','events','projectTrial','userOrigin','singleController','detach','freshSession','team','browser']){
   if(facts.capabilities?.[k]!==true)issues.push('CAPABILITY:'+k);
  }
  if(!ctx.supplied&&facts.reader!==true&&needsReader(facts,ctx))issues.push('ARCHIVE_READER');
  if(!ctx.supplied&&ctx.capacity?.sources&&inventoryCoverage(ctx.capacity.sources,facts).uncovered>0)
   issues.push('SOURCES_INCOMPLETE');
  if(!ctx.supplied&&!facts.https?.length&&!Object.keys(facts.packages||{}).length&&!Object.keys(facts.streams||{}).length&&!Object.keys(facts.roots||{}).length)issues.push('SOURCES');
 }
 return [...new Set(issues)];
}
