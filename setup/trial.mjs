// EW.Setup/1. Only the native parent authenticates App records. This module
// checks their bindings and returns bytes, without opening or mutating a profile.
import {win32 as path} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {canonical,digest,need,sha} from './common.mjs';
import {consentTarget} from './evidence.mjs';

const object = v=>v!==null && typeof v==='object' && Object.getPrototypeOf(v)===Object.prototype;
const exact = (v,keys)=>object(v) && same(Object.keys(v).sort(),keys.split(' ').sort());
const id = v=>typeof v==='string' && /^[\w.-]{1,128}$/.test(v) && !/^(?:unknown|null)$/i.test(v);
const pin = v=>typeof v==='string' && /^[a-f0-9]{64}$/.test(v) && !/^0+$/.test(v);
const unique = list=>Array.isArray(list) && new Set(list).size===list.length;
const flags = ['modules','route','start','release'];
const tasks = ['probe','peer','stop'];
const limit = 4<<20;

function instant(value) {
  const parts=typeof value==='string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(value);
  need(parts && !value.startsWith('0000'),'TIME');
  const date=new Date(parts[1]+'Z');
  need(Number.isFinite(+date) && date.toISOString()===parts[1]+'.000Z','TIME');
  return BigInt(+date)*1000n+BigInt((parts[2]??'').padEnd(6,'0'));
}

function current(ctx,facts) {
  const grant=consentTarget(ctx,facts);
  need(ctx.doc.product.basis.lockObject===digest(ctx.lock) && pin(ctx.device),'RELEASE');
  need(id(facts.session) && pin(facts.account) && facts.session!==facts.account &&
    facts.authorized===true && facts.stopped===false && same(facts.leases,[]) &&
    facts.consent.source==='app.userMessage' && facts.consent.approved===true &&
    facts.consent.revoked===false && facts.consent.target===digest(grant) &&
    instant(ctx.now)<instant(facts.expires),'REVOKED');
  quota(ctx.now,facts,facts.budgetControls);
}

function supply(ctx,facts,s) {
  need(s?.schema==='EW.SupplyBinding/1' && s.device===ctx.device && s.user===ctx.user &&
    s.rid===ctx.rid && s.rights===ctx.rights && s.owner===digest(facts.account) &&
    pin(s.root) && pin(s.receipt),'SUPPLY');
}

function stageId(ctx,facts,stage) {
  need(stage?.artifactDigest===ctx.release && stage.lock===ctx.doc.product.basis.lockObject &&
    stage.index===ctx.doc.index && stage.manifest===digest(ctx.doc) && stage.productPin===digest(ctx.doc.product) &&
    pin(stage.checks?.fingerprint),'STAGE');
  supply(ctx,facts,stage.supply);
  return digest(stage);
}

function encode(value) {
  const data=canonical(value);
  need(data.length<=limit,'SIZE');
  return data;
}

function eventLinks(ctx,facts,{sample,events},files) {
  const r=sample?.receipt;
  need(sample?.state==='WAIT_EVENTS' && typeof sample.operation==='string' &&
    /^[a-f0-9]{32}$/.test(sample.operation) && r?.operation===sample.operation &&
    sample.samples===digest(r) && r.scope?.artifact===ctx.release && r.scope.session===facts.session &&
    r.scope.device===ctx.device && r.scope.account===digest(facts.account) &&
    (!ctx.identity || same(r.scope.home,ctx.identity)),'SAMPLES');
  supply(ctx,facts,r.scope.supply);
  const {source,probe}=r.repositories??{};
  const identity=v=>Array.isArray(v) && v.length===3 && v.every(n=>typeof n==='string' && /^\d+$/.test(n));
  need([source,probe].every(v=>identity(v?.objects) && identity(v?.directory)) &&
     !same(source.directory,probe.directory) && !same(source.objects,probe.objects),'REPOSITORIES');
  const root='d1/s-'+ctx.release.slice(0,12)+'-'+sample.operation.slice(0,12)+'/events/';
  need(sample.events===path.join(ctx.control,root.slice(0,-1)),'EVENT_PATH');
  need(Array.isArray(events) && events.length===3,'EVENTS');
  const result=events.map((row,i)=>{
    need(exact(row,'source parent task thread turn status startedAt completedAt final samples evidence'),'EVENT');
    const {samples,evidence,...body}=row;
    const stop=i===2;
    need(samples===sample.samples && pin(evidence) && row.source==='app.read_thread' &&
      row.parent===facts.session && row.task===tasks[i] && id(row.turn) && id(row.thread) &&
      row.thread!==facts.session && row.status===(stop?'interrupted':'completed') &&
      (stop || (object(row.final) && Object.keys(row.final).length>0)) &&
      instant(row.startedAt)>=instant(r.completed) && instant(row.completedAt)>=instant(row.startedAt) &&
      instant(row.completedAt)<=instant(ctx.now),'EVENT');
    files.set(root+row.task+'.json',encode(body));
    return body;
  });
  need(unique(result.map(v=>v.thread)) && unique(events.map(v=>v.evidence)) &&
    instant(result[0].completedAt)<=instant(result[1].startedAt),'EVENT_ORDER');
  return {samples:sample.samples,events:digest(result),port:{}};
}

function outside(file,dir) {
  const rel=path.relative(dir,file);
  return path.isAbsolute(rel) || rel==='..' || rel.startsWith('..\\');
}

function projectPath(ctx,file) {
  need(typeof file==='string' && /^[A-Za-z]:\\./.test(file) && path.normalize(file)===file &&
    !file.endsWith('\\') && !/[:<>"|?*/\x00-\x1f]|[. ](?:\\|$)/.test(file.slice(2)),'PROJECT');
  for(const part of file.slice(3).split('\\')) {
    need(!/^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i.test(part) &&
      !/~\d+(?:\.|$)/.test(part),'PROJECT');
  }
  for(const dir of [path.dirname(ctx.control),path.join(ctx.home,'.codex'),ctx.base]) {
    need(outside(file,dir) && outside(dir,file),'PROJECT');
  }
}

function permission(ctx,facts,t,stage) {
  return {source:'app.userMessage',scope:'TRIAL',accountScope:digest(facts.account),
    parent:facts.session,project:t.project,device:ctx.device,stage,epoch:t.epoch,expires:t.expires};
}

function target(t,permission) {
  return {source:'app.controller',path:t.path,project:t.project,permission,trusted:true,
    single:true,projectOnly:true,fresh:true};
}

function openTrial(ctx,facts,t,stage,proof) {
  need(exact(t,'path project epoch expires trusted single projectOnly fresh evidence') &&
    t.trusted===true && t.single===true && t.projectOnly===true && t.fresh===true &&
    pin(t.project) && pin(t.evidence) && Number.isSafeInteger(t.epoch) && t.epoch>=0 &&
    instant(ctx.now)<instant(t.expires) && instant(t.expires)<=instant(facts.expires),'TARGET');
  projectPath(ctx,t.path);
  const grant=proof(permission(ctx,facts,t,stage));
  return {stage,permission:grant,target:proof(target(t,grant)),epoch:t.epoch,expires:t.expires};
}

function trialId(ctx,facts,t,stage) {
  need(t?.schema==='EW12.Trial/1' && t.parent===facts.session && t.device===ctx.device &&
    t.accountScope===digest(facts.account) && t.stageDigest===stage && digest(t.stage)===stage &&
    t.fingerprint===t.stage.checks.fingerprint && pin(t.project) && Number.isSafeInteger(t.epoch) && t.epoch>=0 &&
    t.permission===digest(permission(ctx,facts,t,stage)) && t.target===digest(target(t,t.permission)),'TRIAL');
  projectPath(ctx,t.path);
  return digest(t);
}

function userGoal(origin,session,turn,account,project) {
  need(exact(origin,'source session turn account project evidence') && origin.source==='app.userMessage' &&
    origin.session===session && origin.turn===turn && origin.account===account && origin.project===project &&
    pin(origin.evidence),'USER_ORIGIN');
}

function binding(ctx,facts,t,trial,s) {
  need(exact(s,'source trial session turn accountScope project device fingerprint epoch expires trusted single actions methods') &&
    s.source==='app.trial' && s.trial===trial && id(s.session) && s.session!==facts.session &&
    s.session!==facts.account && id(s.turn) && s.trusted===true && s.single===true &&
    ['device','accountScope','project','fingerprint','epoch'].every(k=>s[k]===t[k]) &&
    instant(ctx.now)<instant(s.expires) && instant(s.expires)<=instant(t.expires) &&
    unique(s.actions) && s.actions.every(id) && flags.every(a=>s.actions.includes(a)) &&
    unique(s.methods) && s.methods.includes('auto') && s.methods.every(m=>typeof m==='string' && m.trim()),'TRIAL_SESSION');
  return {...s,evidence:digest(s)};
}

function liveFor(ctx,facts,s,live) {
  need(exact(live,'source session account observedAt windows authorized stopped epoch single trusted') &&
    live.source==='app.get_usage_limits' && live.session===s.session && live.account===facts.account &&
    live.authorized===true && live.stopped===false && live.single===true && live.trusted===true &&
    live.epoch===s.epoch,'TRIAL_LIVE');
  quota(ctx.now,live,facts.budgetControls);
  return {...live,binding:digest(s)};
}

function quota(now,live,controls) {
  const age=instant(now)-instant(live.observedAt);
  need(age>=0n && age<=600000000n,'STALE');
  const w=live.windows;
  need(object(w) && Object.keys(w).length && Object.keys(w).every(id) &&
    Object.values(w).every(n=>Number.isInteger(n) && n>0 && n<=100),'QUOTA');
  if(controls!==undefined) {
    const {rule,pending,hardLimitReached}=controls;
    const pct=Math.min(...Object.values(w));
    need(pending===false && hardLimitReached===false && (rule?.enabled===false ||
      (rule?.enabled===true && Number.isInteger(rule.percent) && rule.percent>=0 && rule.percent<=100 &&
       (rule.compare==='LE'?pct>rule.percent:rule.compare==='LT' && pct>=rule.percent))),'QUOTA');
  }
}

// Only the original P1 host may deliver this projection under its existing lock.
// Neither projectTrial nor the installer writes a trial-live.json refresh.
export function projectTrialLive(ctx,facts,{stage,trial,session,live}) {
  current(ctx,facts);
  need(facts.scopes?.includes('TRIAL') && id(facts.consent.trial) &&
    id(facts.consent.withdrawal),'TRIAL_CONSENT');
  const trialDigest=trialId(ctx,facts,trial,stageId(ctx,facts,stage));
  const {evidence,...body}=session;
  const expected=binding(ctx,facts,trial,trialDigest,body);
  need(evidence===expected.evidence,'TRIAL_PROOF');
  return liveFor(ctx,facts,expected,live);
}

function connections(ctx,facts,summary,stage,session,fingerprint,store,files) {
  need(exact(summary,'source session turn account status stageDigest artifactDigest fingerprint evidence probes') &&
    summary.source==='app.read_thread' && summary.status==='completed' && pin(summary.evidence) &&
    id(session) && summary.session===session && session!==facts.session && id(summary.turn) &&
    summary.account===facts.account && summary.stageDigest===stage && summary.artifactDigest===ctx.release &&
    pin(fingerprint) && summary.fingerprint===fingerprint && Array.isArray(summary.probes),'SUMMARY');
  const {evidence,probes,status,...origin}=summary;
  const components={}, required=new Map(), seen=new Set(), artifacts=new Set();
  for(const c of ctx.lock.components) {
    components[c.id]={};
    for(const p of c.probes) required.set(c.id+'/'+p,c.version);
  }
  need(probes.length===required.size,'PROBE_COUNT');
  for(const row of probes) {
    need(exact(row,'component version probe result observed raw evidenceDigest'),'PROBE');
    const {component,version,probe,result,observed,raw,evidenceDigest}=row;
    const key=component+'/'+probe;
    need(typeof component==='string' && typeof probe==='string' && !component.includes('/') &&
      required.has(key) && required.get(key)===version && result==='PASS','PROBE');
    required.delete(key);
    need(typeof raw==='string' && raw.isWellFormed() && raw.length<=limit && raw.trim() &&
      typeof observed==='string' && observed.trim() && !/^PASS$/i.test(observed.trim()) && raw.includes(observed) &&
      !/"simulated"\s*:\s*true\b/.test(raw),'OBSERVATION');
    const bytes=Buffer.from(raw);
    need(bytes.length<=limit && sha(bytes)===evidenceDigest && evidence!==evidenceDigest,'PROBE_BYTES');
    const sample=evidenceDigest+observed.trim();
    need(!seen.has(sample),'DUPLICATE');
    seen.add(sample);
    artifacts.add(store(bytes));
    components[component][probe]=store(encode({...origin,component,version,probe,result,observed,evidenceDigest}));
  }
  const receipts=Object.values(components).flatMap(row=>Object.values(row));
  need(!required.size && unique(receipts) && receipts.every(k=>!artifacts.has(k)),'PROBE_SET');
  const body={...origin,status,components};
  files.set('d1/connections.json',encode(body));
  return digest(body);
}

function closeTrial(ctx,facts,o,trial,stage,proof,store,files) {
  need(object(o.live) && object(o.session),'TRIAL_LIVE');
  const {binding:liveBinding,...live}=o.live;
  const refreshed=projectTrialLive(ctx,facts,{...o,live});
  need(liveBinding===refreshed.binding,'TRIAL_LIVE');
  const s=o.session, session=digest(s), r=o.release, d=o.detach;
  userGoal(o.origin,s.session,s.turn,facts.account,s.project);
  need(exact(r,'state run accountScope project opId evidence') && r.state==='RELEASED' &&
    r.run===digest([s.session,s.turn]) && r.project===s.project && r.accountScope===s.accountScope &&
    pin(r.evidence) && id(r.opId),'RELEASED');
  need(exact(d,'source trial session project release restored single evidence') &&
    d.source==='app.controller' && d.trial===trial && d.session===session && d.project===s.project &&
    d.release===r.opId && d.restored===true && d.single===true && pin(d.evidence) &&
    d.evidence!==r.evidence,'DETACH');
  const links=connections(ctx,facts,o.summary,stage,s.session,s.fingerprint,store,files);
  const {evidence,...restored}=d;
  return {trial,session,connections:links,restored:proof({...restored,connections:links})};
}

function activePort(ctx,facts,o,store,files) {
  const c=o.closed;
  need(c?.state==='CLOSED' && c.targetDigest===ctx.release && [c.stageDigest,c.trial,c.fingerprint,c.receipt].every(pin),'CLOSED');
  const port={closed:c.receipt};
  if(o.summary!==undefined || o.previous!==undefined) {
    const stage=stageId(ctx,facts,o.stage), p=o.previous;
    need(stage===c.stageDigest && digest(ctx.active?.versions?.at(-1)??null)===stage &&
      p?.source==='app.read_thread' && p.status==='completed' && p.stageDigest===stage &&
      p.artifactDigest===ctx.release && p.account===facts.account && id(p.session) && id(o.initialSession) &&
      ![o.initialSession,p.session].includes(o.summary?.session),'REFRESH');
    port.previous=digest(p);
    port.refresh=connections(ctx,facts,o.summary,stage,o.summary.session,o.summary.fingerprint,store,files);
  }
  return port;
}

export function projectTrial(ctx,action,facts,o) {
  current(ctx,facts);
  need(['stage','restage','trial-open','trial-bind','trial-close','trial-cancel','activate','check',
    'rollback','uninstall','recover'].includes(action) && object(o),'ACTION');
  const proofs=new Map(), files=new Map();
  function store(raw) {
    const key=sha(raw);
    need(!proofs.has(key) || proofs.get(key).equals(raw),'EVIDENCE');
    proofs.set(key,raw);
    return key;
  }
  const proof=value=>store(encode(value));
  const links=eventLinks(ctx,facts,o,files);
  if(action.startsWith('trial-')) {
    need(facts.scopes?.includes('TRIAL') && id(facts.consent.withdrawal) &&
      (action==='trial-cancel' || id(facts.consent.trial)),'TRIAL_CONSENT');
    const stage=stageId(ctx,facts,o.stage);
    need(same(o.stage.supply,o.sample.receipt.scope.supply),'SUPPLY');
    if(action==='trial-open') {
      links.port=openTrial(ctx,facts,o.target,stage,proof);
    } else {
      const trial=trialId(ctx,facts,o.trial,stage);
      if(action==='trial-bind') {
        const s=binding(ctx,facts,o.trial,trial,o.session);
        userGoal(o.origin,s.session,s.turn,facts.account,s.project);
        need(proof(o.session)===s.evidence,'TRIAL_PROOF');
        links.port={trial,session:s,live:liveFor(ctx,facts,s,o.live)};
      } else if(action==='trial-close') {
        links.port=closeTrial(ctx,facts,o,trial,stage,proof,store,files);
      } else {
        links.port={trial};
      }
    }
  } else if(action==='activate' || action==='check') {
    links.port=activePort(ctx,facts,o,store,files);
  }
  return {links,proofs,files};
}

export function verifyFirstUse(ctx,facts,o) {
  current(ctx,facts);
  need(exact(o,'check trialSession origin session turn account project base stageDigest artifactDigest fingerprint '+
    'source status ordinary single goalOnly evidence cards steps pending inspection') &&
    (!ctx.identity || same(ctx.active?.home,ctx.identity)),'FIRST_USE');
  const stage=stageId(ctx,facts,ctx.active?.versions?.at(-1)), c=o.check;
  const base=path.join(path.dirname(ctx.control),'A1','v-'+ctx.release.slice(0,24),'base');
  need(c?.action==='check' && c.exit===0 && c.state==='ACTIVE' && c.targetDigest===ctx.release &&
    c.stageDigest===stage && c.base===base && pin(c.fingerprint) && o.fingerprint===c.fingerprint &&
    o.base===base && o.stageDigest===stage && o.artifactDigest===ctx.release,'COLD_CHECK');
  need(o.source==='app.read_thread' && o.status==='completed' && o.account===facts.account &&
    pin(o.project) && id(o.turn) && pin(o.evidence) && [facts.session,o.trialSession,o.session].every(id) &&
    unique([facts.session,o.trialSession,o.session]) && o.ordinary===true && o.single===true &&
    o.goalOnly===true && same(o.pending,[]),'FIRST_USE');
  userGoal(o.origin,o.session,o.turn,o.account,o.project);
  const run=digest([o.session,o.turn]), cards=o.cards, steps=o.steps, a=o.inspection;
  need(Array.isArray(cards) && cards.length>=2 && cards.every(row=>
    exact(row,'id thread turn dispatch output') && id(row.id) && id(row.thread) && id(row.turn) &&
    ![facts.session,o.trialSession,o.session].includes(row.thread) && pin(row.dispatch) && pin(row.output)) &&
    ['id','thread','dispatch'].every(k=>unique(cards.map(row=>row[k]))),'CARDS');
  const order=['load','collect','test','integrate','reopen','release'];
  need(Array.isArray(steps) && steps.length===order.length && steps.every((s,i)=>
    exact(s,'action run evidence') && s.action===order[i] && s.run===run && pin(s.evidence)),'STEPS');
  need(exact(a,'source session run outputs result evidence') && a.source==='app.controller' &&
    a.session===facts.session && a.run===run && a.result==='PASS' && pin(a.evidence) &&
    same(a.outputs,cards.map(row=>row.output)) &&
    unique([o.origin.evidence,o.evidence,a.evidence,...steps.map(s=>s.evidence),...cards.map(c=>c.dispatch)]) &&
    !a.outputs.includes(a.evidence),'INSPECTION');
  return {schema:'EW.FirstUse/1',release:ctx.release,stage,device:ctx.device,accountScope:digest(facts.account),
    project:o.project,run,session:o.session,turn:o.turn,check:digest(c),evidence:digest(o)};
}
