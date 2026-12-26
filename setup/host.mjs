// EW.Setup/1. Read the signed Store App's own stdio port. No thread or turn
// creation, token refresh, plugin installation or credential-file access.
import child from 'node:child_process';
import fs from 'node:fs';
import {win32 as path} from 'node:path';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual as same} from 'node:util';
import {setTimeout as delay} from 'node:timers/promises';
import {canonical,digest,need,parseJSON,sha} from './common.mjs';
import {read} from './store.mjs';

const self=fileURLToPath(import.meta.url);
const registration=fileURLToPath(new URL('./host.ps1',import.meta.url));
const system='C:\\Windows\\System32';
const powershell=path.join(system,'WindowsPowerShell/v1.0/powershell.exe');
const limit=4<<20;
const pin=v=>typeof v==='string' && /^[0-9a-f]{64}$/.test(v) && !/^0+$/.test(v);
const id=v=>typeof v==='string' && /^[a-zA-Z0-9._-]{1,128}$/.test(v) && !/^(?:unknown|null)$/i.test(v);
const object=v=>v!==null && typeof v==='object' && Object.getPrototypeOf(v)===Object.prototype;

function contract(ctx) {
  need(ctx.desktop===true,ctx.desktopError??'APP_NOT_RUNNING');
  need(!ctx.alternate,'CODEX_HOME');
  need(ctx.lock && digest(ctx.lock)==='943de22c3f8cedbf8727c37546fb9b62c5aaea18f267e07494b7cb6ce56f26c4','LOCK');
  const app=ctx.lock.components.find(c=>c.id==='codex');
  const plugin=ctx.lock.components.find(c=>c.id==='superpowers');
  const skills=[...new Set(Object.values(ctx.lock.routes)
    .filter(r=>r.selected===plugin.id).map(r=>r.entry))].sort();
  return {app,plugin,skills};
}

function environment() {
  const env={SystemRoot:'C:\\Windows',WINDIR:'C:\\Windows',PATH:system,
    PSModulePath:path.join(path.dirname(powershell),'Modules'),NODE_DISABLE_COMPILE_CACHE:'1'};
  for(const key of ['LOCALAPPDATA','APPDATA','TEMP','TMP','USERPROFILE']) {
    if(process.env[key]) env[key]=process.env[key];
  }
  return env;
}

function run(exe,args,timeout,input) {
  const p=child.spawnSync(exe,args,{input,env:environment(),cwd:system,windowsHide:true,timeout,maxBuffer:limit});
  need(p.error?.code!=='ETIMEDOUT','HOST_TIMEOUT');
  need(!p.error && !p.signal && !p.stderr?.length && p.stdout?.length,'HOST_PROCESS');
  let row;
  try {row=parseJSON(p.stdout);} catch {need(false,'HOST_PROTOCOL');}
  if(p.status!==0) {
    const code=typeof row?.code==='string' && /^(?:(?:APP|ACCOUNT|PLUGIN|HOST|TRIAL)_[A-Z_]+|STOPPED)$/.test(row.code)
      ?row.code:'HOST_PROCESS';
    need(false,code);
  }
  need(object(row),'HOST_PROTOCOL');
  return row;
}

// Both eligibility and action-time observations consume the same authenticated
// AppX manifest, UI and bundled-server measurements. No name-only fallback.
export function readDesktop(ctx,app) {
  const windows=process.env.SystemRoot;
  if(windows) need(path.normalize(windows).replace(/\\+$/,'').toLowerCase()===path.dirname(system).toLowerCase(),
    'APP_SYSTEM_LAYOUT');
  const r=run(powershell,['-NoLogo','-NoProfile','-NonInteractive','-File',registration],20000);
  const {name,server,architecture,signature}=app.hostContract;
  const {version,root,family,fullName,entry,files}=r;
  need(r.home===ctx.home && r.user===ctx.user && r.name===name && r.publisher===app.publisher &&
    family===app.family && r.status==='Ok' && r.signature===signature && r.architecture===architecture &&
    /^\d+(?:\.\d+){3}$/.test(version) && fullName===name+'_'+version+'_'+architecture+'__'+family.split('_').at(-1) &&
    typeof root==='string' && /^[A-Za-z]:\\/.test(root) && path.basename(root)===fullName &&
    typeof entry==='string' && /^app\/[A-Za-z0-9][A-Za-z0-9._ -]*\.exe$/i.test(entry) &&
    object(files) && Object.keys(files).length===3 && [entry,server,'AppxManifest.xml'].every(k=>pin(files[k])),
    'APP_IDENTITY');
  need(root===path.join('C:\\Program Files\\WindowsApps',fullName),'APP_INSTALL_LAYOUT');
  return {version,root,family,fullName,entry,files};
}

function registrationFacts(ctx,app) {
  const desktop=readDesktop(ctx,app);
  need(ctx.appVersion===desktop.version&&(!ctx.desktopDigest||ctx.desktopDigest===digest(desktop)),'APP_CHANGED');
  return desktop;
}

function accountKey(result) {
  need(result?.account,'ACCOUNT_LOGIN_REQUIRED');
  const {userId,account}=result;
  need(account.type==='chatgpt' && typeof userId==='string' && userId.length>0 && userId.length<=256 &&
    userId.trim()===userId && !/[\x00-\x1f@]/.test(userId) && !/^(?:unknown|null)$/i.test(userId),
    'ACCOUNT_ID_UNAVAILABLE');
  return digest(['EW.SetupAccount/1','chatgpt',userId]);
}

function checkVersion(version,spec) {
  need(typeof version==='string' && /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(version),'PLUGIN_VERSION');
  const parts=version.split('.').map(Number), required=spec.version.split('.').map(Number);
  const changed=parts.findIndex((n,i)=>n!==required[i]);
  need(parts.every(Number.isSafeInteger) && parts[0]===spec.hostContract.major &&
    (changed===-1 || parts[changed]>required[changed]),'PLUGIN_VERSION');
}

function pluginFacts(home,spec,entries,rows) {
  const parent=path.join(home,'.codex/plugins/cache/openai-curated-remote/superpowers');
  const {pluginId,remoteId}=spec.hostContract;
  let version;
  for(const name of entries) {
    const found=rows.filter(s=>s?.name==='superpowers:'+name);
    need(found.length,'PLUGIN_MISSING');
    need(found.length===1,'PLUGIN_CONFLICT');
    const s=found[0];
    need(s.enabled===true,'PLUGIN_DISABLED');
    need(s.pluginId===pluginId && s.scope==='user' && typeof s.path==='string' &&
      path.isAbsolute(s.path) && path.normalize(s.path)===s.path,'PLUGIN_IDENTITY');
    const candidate=path.relative(parent,s.path).split('\\')[0];
    need(candidate && s.path.toLowerCase()===path.join(parent,candidate,'skills',name,'SKILL.md').toLowerCase(),
      'PLUGIN_IDENTITY');
    checkVersion(candidate,spec);
    need(version===undefined || candidate===version,'PLUGIN_CONFLICT');
    version=candidate;
  }
  const root=path.join(parent,version),skills={};
  function material(file) {
    let bytes;
    try {bytes=read(file,limit);} catch {need(false,'PLUGIN_IDENTITY');}
    need(bytes?.length,'PLUGIN_MISSING');
    return bytes;
  }
  const marker=parseJSON(material(path.join(parent,'.codex-remote-plugin-install.json')));
  const raw=material(path.join(root,'.codex-plugin/plugin.json'));
  const manifest=parseJSON(raw);
  need(marker?.schema_version===1 && marker.remote_plugin_id===remoteId && manifest?.name===spec.id &&
    manifest.version===version && manifest.repository===spec.source && manifest.skills==='./skills/','PLUGIN_IDENTITY');
  for(const name of entries) {
    const bytes=material(path.join(root,'skills',name,'SKILL.md'));
    const lines=new TextDecoder('utf-8',{fatal:true}).decode(bytes).split(/\r?\n/);
    const end=lines.indexOf('---',1);
    need(lines[0]==='---' && end>1 && same(lines.slice(1,end).filter(v=>v.startsWith('name:')),['name: '+name]),
      'PLUGIN_IDENTITY');
    skills[name]=sha(bytes);
  }
  return {version,root,pluginId,skills,manifest:sha(raw),installation:digest(marker)};
}

async function* messages(stream) {
  let pending=Buffer.alloc(0),size=0;
  for await (const bytes of stream) {
    size+=bytes.length;
    need(size<=16<<20,'HOST_SIZE');
    pending=Buffer.concat([pending,bytes]);
    for(let i;(i=pending.indexOf(10))>=0;) {
      need(i<=limit,'HOST_SIZE');
      const line=pending.subarray(0,i);
      pending=pending.subarray(i+1);
      yield parseJSON(line);
    }
    need(pending.length<=limit,'HOST_SIZE');
  }
}

async function query(exe,entries) {
  const cwd=path.dirname(exe);
  const proc=child.spawn(exe,['app-server','--stdio'],{
    cwd,env:environment(),windowsHide:true,stdio:['pipe','pipe','ignore']
  });
  const closed=new Promise(resolve=>{proc.once('close',resolve);proc.once('error',resolve);});
  const responses=messages(proc.stdout);
  let timedOut=false;
  const timer=setTimeout(()=>{timedOut=true;proc.kill();},15000);
  proc.stdin.on('error',()=>proc.kill());
  const send=message=>proc.stdin.write(canonical(message));
  async function call(id,method,params) {
    send({id,method,params});
    while(true) {
      const {value,done}=await responses.next();
      need(!done && object(value),'HOST_PROTOCOL');
      if(!Object.hasOwn(value,'id') && typeof value.method==='string') continue;
      need(value.id===id && object(value.result) && !Object.hasOwn(value,'error'),'HOST_PROTOCOL');
      return value.result;
    }
  }
  try {
    await call(1,'initialize',{clientInfo:{name:'ew_setup',version:'1.0.0-preview.3'}});
    send({method:'initialized'});
    const account=accountKey(await call(2,'account/read',{refreshToken:false}));
    let rows,seq=3,partialInventory=false;
    // Give remote skill inventory a chance to load. Never select a cache by version.
    for(const wait of [0,500,1500,2500]) {
      if(wait) await delay(wait);
      const {data}=await call(seq++,'skills/list',{cwds:[cwd],forceReload:true});
      need(Array.isArray(data) && data.length===1 && data[0]?.cwd===cwd &&
        Array.isArray(data[0].skills),'HOST_PROTOCOL');
      rows=data[0].skills;
      if(entries.every(name=>rows.some(s=>s?.name==='superpowers:'+name))) break;
      // The signed .7 observer returns on the first Superpowers row. Record a
      // partial response even when our longer observation eventually succeeds.
      partialInventory ||= rows.some(s=>typeof s?.name==='string' && s.name.startsWith('superpowers:'));
    }
    need(accountKey(await call(seq,'account/read',{refreshToken:false}))===account,'ACCOUNT_CHANGED');
    return {account,rows,partialInventory};
  } finally {
    proc.stdin.end();
    let forced=false;
    const grace=setTimeout(()=>{forced=true;proc.kill();},1500);
    const exit=await closed;
    clearTimeout(grace);
    clearTimeout(timer);
    need(!timedOut,'HOST_TIMEOUT');
    need(!forced && exit===0,'HOST_EXIT');
  }
}

// The asynchronous observer runs in a private Node process. Only the anonymous
// result crosses its stdout boundary, never an account row, email or raw user ID.
export async function measureHost(ctx) {
  const {app,plugin,skills}=contract(ctx);
  const codex=registrationFacts(ctx,app);
  const {account,rows,partialInventory}=await query(path.join(codex.root,app.hostContract.server),skills);
  const superpowers=pluginFacts(ctx.home,plugin,skills,rows);
  need(same(codex,registrationFacts(ctx,app)),'APP_CHANGED');
  const {pluginId,remoteId}=plugin.hostContract;
  return {account,appVersion:codex.version,plugin:{pluginId,remoteId,enabled:true,version:superpowers.version},
    fingerprint:digest({codex,superpowers}),
    ...(partialInventory?{diagnostics:['PLUGIN_INVENTORY_DELAYED']}:{})};
}

export function observeHost(ctx) {
  contract(ctx);
  need(process.platform==='win32' && process.arch==='x64','APP_IDENTITY');
  const {desktop,home,user,appVersion,lock,desktopDigest}=ctx;
  return run(process.execPath,[self,'--observe'],65000,canonical({desktop,home,user,appVersion,lock,desktopDigest:desktopDigest??null}));
}

// The .7 rights manifest, not an arbitrary package name or URL, determines
// which fixed keys the user can authorize. Keep each grant independent.
function sources(ctx,selected) {
  if(selected===undefined || same(selected,[])) return [];
  const raw=read(path.join(ctx.base,'distribution/supply-rights.json'),limit);
  need(raw && sha(raw)===ctx.rights && ctx.rights===ctx.doc.supply.rights,'RIGHTS');
  const r=parseJSON(raw);
  need(r.schema==='EW.SupplyRights/1' && r.basis.lock===ctx.doc.product.basis.releaseLock &&
    r.portable.schema==='EW.Portable/1','RIGHTS');
  const {npm,git,opa}=r.sources;
  const keys=new Set(['portable']);
  for(const {inputs} of npm.recipes) for(const {name} of inputs) {
    need(pin(npm.packages[name]?.sha256),'RIGHTS');
    keys.add('npm.'+name);
  }
  for(const name of ['reader','archive','sdk']) {
    need(pin(git[name]?.sha256),'RIGHTS');
    keys.add('git.'+name);
  }
  need(pin(opa.sha256),'RIGHTS');
  keys.add('opa');
  if(selected==='all') {
    const ordered=['portable','npm.bmad','npm.omx','npm.bunWindows','npm.codex','npm.codexWindows',
      'git.reader','git.archive','git.sdk','opa'];
    need(same(new Set(ordered),keys),'RIGHTS');
    return ordered;
  }
  need(Array.isArray(selected) && selected.length===new Set(selected).size &&
    selected.every(k=>keys.has(k)),'SOURCE_SCOPE');
  return [...selected];
}

export function normalizeFacts(ctx,input,observation) {
  const {app,plugin}=contract(ctx);
  need(object(input) && id(input.session) && id(input.turn),'NATIVE_SESSION');
  need(input.capabilities?.accountBinding===true,'ACCOUNT_BINDING');
  need(pin(observation?.account) && pin(observation.fingerprint),'HOST_OBSERVATION');
  const {account,fingerprint}=observation;
  need(observation.appVersion===ctx.appVersion,'APP_CHANGED');
  need(!Object.hasOwn(input,'account') || input.account===account,'ACCOUNT_CHANGED');
  const active=ctx.active?.versions?.at(-1);
  if(active?.supply) need(active.supply.owner===digest(account),'ACCOUNT_CHANGED');
  need(!Object.hasOwn(input,'hostFingerprint') || input.hostFingerprint===fingerprint,'HOST_CHANGED');
  const {session,turn,observedAt,expires,windows,stopped,authorized,leases,scopes,capabilities,
    access,references,reader,packages={},streams={},roots={}}=input;
  const age=Date.parse(ctx.now)-Date.parse(observedAt);
  need(typeof observedAt==='string' && typeof expires==='string' && age>=0 && age<=600000 &&
    Date.parse(expires)>Date.parse(ctx.now),'HOST_TIME');
  need(object(windows) && Object.keys(windows).length &&
    Object.values(windows).every(n=>Number.isInteger(n) && n>=0 && n<=100),'HOST_WINDOWS');
  need(typeof stopped==='boolean' && typeof authorized==='boolean' && Array.isArray(leases) &&
    Array.isArray(scopes) && scopes.length && typeof reader==='boolean' && Array.isArray(references) &&
    object(access) && ['target','bro','preimage'].every(k=>typeof access[k]==='boolean') &&
    (access.pending===null || id(access.pending)),'HOST_PERMISSIONS');
  need(object(packages) && object(streams) && object(roots),'SOURCE_SCOPE');
  const p=observation.plugin;
  need(p?.enabled===true,'PLUGIN_DISABLED');
  checkVersion(p.version,plugin);
  const {pluginId,remoteId}=plugin.hostContract;
  need(p.pluginId===pluginId && p.remoteId===remoteId,'PLUGIN_IDENTITY');
  const {name,architecture,signature,server}=app.hostContract;
  const host={observedAt,codex:{name,architecture,signature,server,account,session},
    superpowers:{pluginId,remoteId,enabled:p.enabled,version:p.version}};
  need(!Object.hasOwn(input,'host') || same(input.host,host),'HOST_CHANGED');
  const result={account,host,hostFingerprint:fingerprint,session,turn,observedAt,expires,
    windows,stopped,authorized,leases,scopes,capabilities,access,references,reader,
    packages,streams,roots,https:sources(ctx,input.https)};
  for(const k of ['budgetControls','consent','review']) {
    if(Object.hasOwn(input,k)) result[k]=input[k];
  }
  return structuredClone(result);
}

if(import.meta.main) {
  try {
    need(process.argv.length===3 && process.argv[2]==='--observe','HOST_COMMAND');
    const data=parseJSON(fs.readFileSync(0));
    const observation=await measureHost(data);
    process.stdout.write(canonical(observation));
  } catch(e) {
    const code=typeof e.code==='string' && /^(?:APP|ACCOUNT|PLUGIN|HOST)_[A-Z_]+$/.test(e.code)
      ?e.code:'HOST_PROTOCOL';
    process.stdout.write(canonical({code}));
    process.exitCode=2;
  }
}

// Only the authenticated trial host calls this after checking the live BOUND
// route and its anchor. Pass the checked byte hashes into the .7 lock domain.
// Neither a request-supplied output path nor an arbitrary payload is accepted.
export function commitTrialLive(ctx,value) {
  const {home,user,identity,release}=ctx;
  const {project,path:target,before,next}=value;
  const absolute=p=>typeof p==='string' && /^[A-Za-z]:\\./.test(p) && p===path.normalize(p) &&
    !/(?:^|\\)\.{1,2}(?:\\|$)|[. ](?:\\|$)|[:*?"<>|\x00-\x1f]/.test(p.slice(2));
  need(process.platform==='win32' && process.arch==='x64' && absolute(home) && absolute(target) &&
    pin(project) && typeof user==='string' && /^S-1-\d+(?:-\d+)+$/.test(user) &&
    Array.isArray(identity) && identity.length===3 &&
    identity.every(v=>typeof v==='string' && /^\d{1,20}$/.test(v)) &&
    release==='3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82','TRIAL_USER');
  const ew=path.join(home,'AppData/Local/EngineeringWorkflow'),p1=path.join(ew,'P1');
  const files={trial:path.join(p1,'trial.json'),session:path.join(p1,'trial-session.json'),
    live:path.join(p1,'trial-live.json'),registry:path.join(p1,'routes.db'),
    stage:path.join(ew,'Setup','stage-'+release+'.json')};
  need(object(before) && Object.keys(before).length===5,'TRIAL_CHANGED');
  const records={};
  for(const [name,file] of Object.entries(files)) {
    const raw=read(file,name==='registry'?16<<20:limit);
    need(raw?.length && pin(before[name]) && sha(raw)===before[name],'TRIAL_CHANGED');
    if(name!=='registry') {
      records[name]=parseJSON(raw);
      need(same(canonical(records[name]),raw),'TRIAL_CHANGED');
    }
  }
  const {trial,session,live,stage}=records;
  need(same(trial?.home,identity),'TRIAL_IDENTITY');
  need(trial.schema==='EW12.Trial/1' && trial.path===target &&
    trial.project===project && trial.stageDigest===before.stage && digest(trial.stage)===before.stage &&
    stage.artifactDigest===release && session.source==='app.trial' && session.trial===before.trial &&
    session.single===true && session.trusted===true && session.project===project &&
    id(session.session) && id(session.turn) && session.epoch===trial.epoch &&
    session.accountScope===trial.accountScope,'TRIAL_BINDING');
  const keys='source session account observedAt windows authorized stopped epoch single trusted binding'.split(' ').sort();
  for(const row of [live,next]) {
    need(object(row) && same(Object.keys(row).sort(),keys) && row.source==='app.get_usage_limits' &&
      row.binding===before.session && row.session===session.session && pin(row.account) &&
      digest(row.account)===session.accountScope && row.epoch===session.epoch &&
      Number.isSafeInteger(row.epoch) && row.epoch>=0 && row.stopped===false &&
      row.authorized===true && row.single===true && row.trusted===true,'TRIAL_LIVE');
  }
  need(object(next.windows) && Object.keys(next.windows).length && Object.keys(next.windows).every(id) &&
    Object.values(next.windows).every(v=>Number.isInteger(v) && v>0 && v<=100),'TRIAL_QUOTA');
  const bytes=canonical(next);
  need(bytes.length<=limit,'TRIAL_SIZE');
  const input=canonical({home,user,identity,release,project,path:target,before,
    wire:bytes.toString('base64'),sha256:sha(bytes)});
  const receipt=run(powershell,['-NoLogo','-NoProfile','-NonInteractive','-File',registration,'-TrialLive'],30000,input);
  need(receipt.state==='LIVE' && receipt.sha256===sha(bytes) &&
    same(read(files.live,limit),bytes),'TRIAL_RECHECK');
  return receipt.sha256;
}
