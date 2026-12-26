import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {canonical,parseJSON,digest,sha,need} from './common.mjs';
import {resolveSource} from './resolve.mjs';
import {consentTarget,reviewTarget,projectAction} from './evidence.mjs';
import {projectTrial,verifyFirstUse,projectTrialLive} from './trial.mjs';
import {inspectReadiness} from './machine.mjs';
import {accept,intent,begin,nextStep,closedLoop,interpret} from './engine.mjs';
import {load,save,locked,stop,materialize,inputs,read,record,fingerprint} from './store.mjs';

const {join}=path;
const id=k=>typeof k==='string'&&/^[a-zA-Z0-9._-]{1,128}$/.test(k);
const same=(a,b)=>digest(a)===digest(b);
const want=(state,next,extra={})=>({state,next,...extra});
export function sourceContext(root,envelope){
 const {source,selection}=envelope;
 need(source?.pin&&source.observed,'WAIT_SOURCE');
 need(selection?.source==='app.userMessage'&&id(selection.decision)&&
      selection.tag===source.pin.tag&&source.channel==='preview','WAIT_CHANNEL');
 const publication=resolveSource(root,source);
 const doc=record(join(root,'kit/entries/release.json'));
 need(doc.supply.rid===publication.rid&&doc.supply.rights===sha(read(join(root,'src/distribution/supply-rights.json'))),'SUPPLY');
 return {publication:{...publication,rights:doc.supply.rights},commit:source.pin.commit};
}
function persisted(ctx,domain,key,file=join(ctx.p1,'routes.db')){
 need(read(file,64<<20)&&!read(file+'-wal')&&!read(file+'-journal'),'REGISTRY');
 const uri=pathToFileURL(file);uri.search='?immutable=1';
 const {DatabaseSync}=createRequire(import.meta.url)('node:sqlite');
 const db=new DatabaseSync(uri.href,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF');
  const rows=db.prepare('SELECT body FROM projection WHERE domain=? AND k=?').all(domain,digest(key));
  need(rows.length===1,'REGISTRY');
  return parseJSON(rows[0].body);
 }finally{db.close();}
}
const staged=c=>record(join(c.control,'stage-'+c.release+'.json'));
function priorClose(ctx){
 const header=persisted(ctx,'control',['EW12','trial-owner']);
 need(header.state==='CLOSED'&&header.device===ctx.device,'MISSING_CLOSED_TRIAL');
 const c=record(join(ctx.control,'connections-'+ctx.release+'.json'));
 need(c.artifactDigest===ctx.release&&c.stageDigest===header.stage,'CONNECTIONS');
 return {closed:{state:'CLOSED',trial:header.trial,receipt:digest(header),targetDigest:ctx.release,
  stageDigest:header.stage,fingerprint:header.fingerprint},trialSession:header.session,connections:digest(c)};
}
function checkSample(ctx,sample){
 need(sample&&/^[0-9a-f]{32}$/.test(sample.operation)&&sample.samples===digest(sample.receipt),'SAMPLE');
 const folder=join(ctx.control,'d1','s-'+ctx.release.slice(0,12)+'-'+sample.operation.slice(0,12));
 const pointer=record(join(ctx.control,'d1/samples.json'));
 need(pointer.operation===sample.operation&&pointer.samples===sample.samples&&sample.events===join(folder,'events')
   &&digest(record(join(folder,'samples.json')))===sample.samples,'SAMPLE_CHANGED');
}
function trialData(ctx,s,action,facts,obs,io,published=false) {
 const {sample,events}=s;
 const o={sample,events:events??obs.events};
 if(!['samples','withdraw','preflight','rollback-observe'].includes(action)&&
    !(action==='recover'&&obs.port&&Object.keys(obs.port).length)){
  checkSample(ctx,sample);
  if(action.startsWith('trial-')){
   o.stage=staged(ctx);
   need(digest(o.stage)===s.engine.stage,'STAGE_CHANGED');
   if(action==='trial-open'){
    o.target=obs.target;
    need(io.directoryKey(o.target.path)===o.target.project,'TARGET_CHANGED');
   }else{
    o.trial=record(join(ctx.p1,'trial.json'));
    need(digest(o.trial)===s.engine.trial&&io.directoryKey(o.trial.path)===o.trial.project,'TRIAL_CHANGED');
    if(action==='trial-bind'){
     Object.assign(o,{session:obs.session,origin:obs.origin,live:obs.live});
    }else if(action==='trial-close'){
     const session=record(join(ctx.p1,'trial-session.json'));
     need(session.session===s.trialSession&&session.trial===s.engine.trial,'SESSION_CHANGED');
     Object.assign(o,{session,origin:s.origin,live:record(join(ctx.p1,'trial-live.json')),
      detach:obs.detach,release:obs.release,summary:obs.summary});
    }else need(obs.detached===true,'WAIT_DETACH');
   }
  }else if(['activate','check'].includes(action)){
   o.closed=s.closed;
   need(o.closed&&o.closed.receipt===s.engine.closed&&o.closed.stageDigest===digest(staged(ctx)),'CLOSED');
   if(!published||!obs.summary)need(inputs(ctx).connections===s.connections,'CONNECTIONS');
   if(action==='check'&&obs.summary){
    Object.assign(o,{summary:obs.summary,previous:record(join(ctx.control,'connections-'+ctx.release+'.json')),
     initialSession:s.trialSession,stage:staged(ctx)});
   }
  }
  const projected=projectTrial(ctx,action,facts,o);
  if(action==='restage'){
   const previous=digest(staged(ctx));
   need(obs.preimage?.state===digest(ctx.active),'PREIMAGE');
   projected.links.port={previous,before:digest(obs.preimage)};
  }
  if(['stage','restage','activate'].includes(action)&&ctx.installed==='legacy'){
   if(action==='activate')projected.links.history=obs.history;
   if(obs.baseArchive)projected.links.baseArchive=obs.baseArchive;
  }
  return projected;
 }
 return {links:{port:obs.port??{}},proofs:new Map(),files:new Map()};
}
function status(ctx,s){
 return {state:'STATUS',installed:ctx.installed,staged:ctx.staged??false,supplied:ctx.supplied??false,
  release:ctx.release,issues:ctx.issues,pending:ctx.outstanding??[],flow:s?.flow??null,
  next:s?nextStep(s.engine).state:null,operation:s?.engine.pending?.operationKey??null,
  last:s?.engine.last??null,verified:!!(s?.engine.verified&&ctx.installed==='current'&&
    digest(ctx.active)===s.active&&!ctx.issues.length&&!ctx.pending&&!ctx.unknown)};
}
const scope=(ctx,f)=>({release:ctx.release,commit:ctx.commit,device:ctx.device,user:ctx.user,
 identity:digest(ctx.identity),session:f.session,account:f.account});
function create(ctx,action,facts,prior){
 const engine=begin(action,ctx),subject=scope(ctx,facts);
 const flow=digest([subject,action,facts.turn,prior?.flow??null]);
 const s={...subject,flow,engine,active:digest(ctx.active),performed:[]};
 if(engine.hold)return s;
 if(engine.sequence.includes('check')&&ctx.installed==='current'){
  Object.assign(s,priorClose(ctx));engine.closed=s.closed.receipt;
 }
 return s;
}
const checkOwner=(ctx,f,s)=>need(Object.entries(scope(ctx,f)).every(([k,v])=>s[k]===v),'OWNER_CHANGED');
function outstanding(ctx,s){
 if(s.engine.pending||s.engine.hold||s.engine.skillRetry)return true;
 if(s.engine.position<s.engine.sequence.length)return true;
 return s.engine.last==='ACTIVE'&&!s.engine.verified;
}
// The inner installer owns slot creation, withdrawal and physical reconciliation.
// Recover the number from physical records, never from a guessed retry number.
function originalSupply(ctx,f){
 const tag=ctx.rid.slice(0,16),dir=join(ctx.supply,tag);
 const stem=join(ctx.supply,'.'+tag);
 const owned=m=>m.rid===ctx.rid&&m.release===ctx.release&&m.device===ctx.device&&
    m.user===ctx.user&&m.owner===digest(f.account)&&id(m.operation);
 if(ctx.pending==='supply'||ctx.pending==='withdrawal'){
  let m;
  if(ctx.pending==='supply')m=record(stem+'.json');
  else{
   const key=read(stem+'.retired.pending')?'.retired.pending':'.retired.intent';
   const proof=record(stem+key);
   need(['EW.Retire/1','EW.Retire/2'].includes(proof.schema),'RETIRED');
   m=proof.request;
  }
  need(m?.schema==='EW.AcquireIntent/1'&&owned(m)&&m.slot===dir&&f.access.pending===m.operation,'SUPPLY_INTENT');
  return m.operation;
 }
 const m=record(join(dir,'.complete.json'));
 need(m.schema==='EW.Slot/1'&&owned(m)&&m.rights===ctx.rights,'SUPPLY_OWNER');
 return m.operation;
}
function isColdCheck(ctx){
 return ctx.unknown&&same(ctx.outstanding,['transaction','check'])&&ctx.pending==='transaction';
}
function checkRetirement(ctx,prev,tx,log){
 const before=prev.activeImage;
 need(['uninstall','rollback'].includes(tx.mode)&&before?.versions?.length&&
  digest(before)===prev.active&&before.versions.at(-1).artifactDigest===ctx.release,'RETIREMENT');
 let retired=before.versions;
 if(tx.mode==='uninstall')need(ctx.active===null,'ACTIVE_CHANGED');
 else{
  const versions=before.versions.slice(0,-1);
  const selected=versions.at(-1);
  need(selected&&!selected.product&&Array.isArray(selected.aliases),'RETIREMENT');
  const names=['AGENTS.md',...selected.aliases.map(k=>'skills/'+k+'/SKILL.md')];
  const origin=Object.fromEntries(names.map(k=>[k,before.origin[k]??null]));
  const expected={...before,origin,versions};
  delete expected.registryId;
  need(same(ctx.active,expected),'ACTIVE_CHANGED');
  retired=retired.slice(-1);
 }
 // The original transaction removes the first remaining slot on each pass.
 const remaining=log.versions;
 need(Array.isArray(remaining)&&remaining.length<=retired.length&&
  same(remaining,retired.slice(retired.length-remaining.length)),'RETIREMENT');
 if(log.rows!==undefined)need(remaining.length&&digest(log.rows)===remaining[0].tree,'RETIREMENT');
}
function switchEvidence(ctx,prev,f){
 const tx=persisted(ctx,'control','installing',join(ctx.control,'setup.db'));
 const op=tx?.binding?.targetOpId;
 need(/^[0-9a-f]{32}$/.test(op)&&tx.account===f.account&&tx.actor===f.session&&
  tx.mode===prev.engine.pending.action&&tx.artifact===ctx.release&&
  same(tx.before.home,ctx.identity)&&tx.before.state===prev.active,'TRANSACTION');
 const current=digest(ctx.active);
 const ordinary=read(join(ctx.a1,'transaction.json'));
 const checking=read(join(ctx.a1,'checking.json'));
 need(!checking||(!ordinary&&tx.mode==='activate'&&isColdCheck(ctx)),'WRONG_TRANSACTION');
 if(isColdCheck(ctx))need(checking,'WRONG_TRANSACTION');
 const raw=ordinary??checking;
 const stamp=read(join(ctx.control,'physical-'+op+'.json'));
 if(stamp){
  const note=parseJSON(stamp);
  need(note.intent?.binding?.targetOpId===op&&note.after.state===current&&
   (raw===null||note.journal===sha(raw)),'UNKNOWN_OUTCOME');
 }else if(raw){
  const log=parseJSON(raw);
  need(log.opId===op&&same(log.owner,ctx.identity),'WRONG_TRANSACTION');
  if(log.phase==='retiring')checkRetirement(ctx,prev,tx,log);
  else{
  need(log.phase==='switch','WRONG_TRANSACTION');
  const changes=log.changes?.filter(x=>x.key==='active');
  need(changes?.length===1,'WRONG_TRANSACTION');
  const pin=x=>x===null?digest(null):sha(Buffer.from(x,'base64'));
  need(pin(changes[0].before)===prev.active&&[prev.active,pin(changes[0].after)].includes(current),'ACTIVE_CHANGED');
  }
 }else need(current===prev.active,'ACTIVE_CHANGED');
 return {op,checking:!!checking,ledger:digest(tx),log:raw?sha(raw):null,outcome:stamp?sha(stamp):null};
}
function choose(ctx,request,f,prev,input){
 if(prev?.engine.pending&&['supply','withdrawal'].includes(ctx.pending)&&
    ['resume','withdraw'].includes(request)){
  need(!ctx.unknown&&prev.flow===input.flow,'RECONCILE');
  checkOwner(ctx,f,prev);
  const p=prev.engine.pending,k=request==='withdraw'?'withdraw':p.action;
  need(['samples','stage','restage','withdraw'].includes(k)&&
   (k==='withdraw'||ctx.pending==='supply')&&originalSupply(ctx,f)===p.operationKey,'RECONCILE');
  const engine=k===p.action?{...prev.engine,pending:null,hold:null}:begin(k,ctx);
  return {...prev,engine,continuation:p};
 }
 if(request==='resume'||request==='trial-live'){
  need(prev&&prev.flow===input.flow,'FLOW');
  checkOwner(ctx,f,prev);
  return prev;
 }
 if(!prev)return create(ctx,request,f,null);
 if(request==='trial-cancel'&&ctx.pending==='trial'&&prev.engine.trial&&!prev.engine.pending){
  checkOwner(ctx,f,prev);
  need(prev.flow===input.flow,'FLOW');
  const engine=begin(request,ctx);
  return {...prev,engine:{...engine,trial:prev.engine.trial,stage:prev.engine.stage}};
 }
 if(request==='recover'&&prev.engine.pending&&input.flow===prev.flow){
  checkOwner(ctx,f,prev);
  need((!ctx.unknown||isColdCheck(ctx))&&['transaction','check','sample','bro'].includes(ctx.pending),'RECONCILE');
  const switchProof=ctx.pending==='transaction'&&['activate','rollback','uninstall'].includes(prev.engine.pending.action)?
    switchEvidence(ctx,prev,f):null;
  const engine=begin(request,switchProof?.checking?{...ctx,unknown:false}:ctx.pending==='bro'?{...ctx,pending:'transaction'}:ctx);
  if(prev.active!==digest(ctx.active))need(ctx.pending==='transaction'&&
    ['activate','rollback','uninstall'].includes(prev.engine.pending.action),'ACTIVE_CHANGED');
  return {...prev,active:digest(ctx.active),engine,switchProof,interrupted:prev.engine.pending};
 }
 if(!prev.engine.pending&&prev.check&&['uninstall','rollback'].includes(request)){
  checkOwner(ctx,f,prev);return create(ctx,request,f,prev);
 }
 if(outstanding(ctx,prev)){
  need(prev.engine.request===request&&input.flow===prev.flow,'RESUME_REQUIRED');
  checkOwner(ctx,f,prev);return prev;
 }
 return create(ctx,request,f,prev);
}

function recheck(ctx,s,f,io,action){
 stop(ctx);
 const c=io.inspect();
 checkOwner(c,f,s);
 need(s.active===digest(c.active)&&(!c.unknown||(s.switchProof?.checking&&isColdCheck(c)))&&c.pending===ctx.pending&&
   same(c.issues,ctx.issues)&&!inspectReadiness(c,f,action).length,'DEVICE_CHANGED');
 need(Date.parse(c.now)<Date.parse(f.expires)&&Date.parse(c.now)-Date.parse(f.observedAt)<=600000,'STALE');
 return c;
}
function liveUpdate(ctx,s,f,obs,io){
 need(s.engine.last==='BOUND'&&!s.engine.pending&&!s.engine.hold&&s.trialSession===obs.controller&&
  ctx.pending==='trial'&&!ctx.unknown,'WRONG_TRIAL');
 const liveFile=join(ctx.p1,'trial-live.json');
 const session=record(join(ctx.p1,'trial-session.json'));
 const trial=record(join(ctx.p1,'trial.json')),previous=record(liveFile);
 need(session.session===s.trialSession&&digest(trial)===s.engine.trial&&
   previous.binding===digest(session)&&previous.epoch===session.epoch&&previous.authorized===true&&
   previous.stopped===false&&Date.parse(previous.observedAt)<=Date.parse(obs.live?.observedAt),'TRIAL_CHANGED');
 const live=projectTrialLive(ctx,f,{stage:staged(ctx),trial,session,live:obs.live});
 return locked(ctx,()=>{
  need(same(load(ctx),s)&&same(inputs(ctx),s.inputs),'CHANGED_STATE');
  recheck(ctx,s,f,io,'trial-bind');
  need(same(record(join(ctx.p1,'trial-session.json')),session)&&
    same(record(join(ctx.p1,'trial.json')),trial),'TRIAL_CHANGED');
  need(typeof io.commitTrialLive==='function'&&io.directoryKey(trial.path)===trial.project,'TRIAL_HOST');
  const registry=fingerprint(join(ctx.p1,'routes.db'));
  const head=persisted(ctx,'control',['EW12','trial-owner']);
  const anchor=persisted(ctx,'control',['EW12','trial']);
  need(head.state==='BOUND'&&head.trial===digest(trial)&&head.binding===digest(session)&&
    head.stage===digest(trial.stage)&&anchor?.trial===head.trial&&anchor.session===head.binding&&
    same(head,persisted(ctx,'evidence',['EW12','trial-owner',head.operation])),'TRIAL_REGISTRY');
  need(registry&&registry===fingerprint(join(ctx.p1,'routes.db'))&&
    !read(join(ctx.p1,'active.json'))&&digest(staged(ctx))===head.stage,'CHANGED_STATE');
  io.commitTrialLive(ctx,{project:trial.project,path:trial.path,next:live,before:{
   registry,trial:head.trial,session:head.binding,live:digest(previous),stage:head.stage}});
  need(same(record(liveFile),live),'LIVE_NOT_OBSERVED');
  return {state:'LIVE',binding:live.binding,flow:s.flow};
 });
}
function permittedPending(ctx,s,k,obs){
 if(ctx.unknown)return k==='recover'&&s.switchProof?.checking===true&&isColdCheck(ctx);
 if(!ctx.pending)return true;
 if(ctx.pending==='trial')return ['trial-bind','trial-close','trial-cancel'].includes(k);
 if(k==='recover'){
  if(ctx.pending==='bro')return !!s.interrupted&&obs.port?.broOperation===s.interrupted.operationKey;
  if(ctx.pending==='sample')return !!obs.port?.sampleOperation;
  return ['transaction','check'].includes(ctx.pending)&&!obs.port?.sampleOperation&&!obs.port?.broOperation;
 }
 if(k==='withdraw'||s.continuation?.action===k)return ['withdrawal','supply'].includes(ctx.pending);
 return false;
}
function currentStep(ctx,s,f,obs,refreshed){
 const action=s.engine.sequence[s.engine.position];
 const controls=nextStep(s.engine,{authorized:f.authorized,stopped:f.stopped,checks:inspectReadiness(ctx,f,action),
  events:s.events??obs.events,refreshed,trialProject:obs.target,trialSession:obs.session,
  connections:obs.summary&&obs.release&&obs.detach,activation:f.consent?.activation});
 if(controls.state==='RUN'&&!permittedPending(ctx,s,action,obs))return want('RECONCILE','inspect-original');
 return controls;
}
function settle(ctx,s,action,operation,out,obs,projected,io){
 const {result,exit}=out;
 need(Number.isInteger(exit)&&result&&typeof result==='object','NO_REPLY');
 const reply={...result,exit,action,operationKey:operation};
 const engine=accept(s.engine,reply);
 const c=io.inspect();
 checkOwner(c,{session:s.session,account:s.account},s);
 const next={...s,engine,active:digest(c.active),reply,inputs:inputs(c)};
 need(same(s.expectedInputs,next.inputs),'FOREIGN_INPUTS');
 delete next.continuation;
 if(engine.pending)return next;
 need(!c.unknown&&!c.issues.length,'POSTCHECK');
 if(result.state==='WAIT_EVENTS'){
  checkSample(c,result);next.sample=result;
 }
 if(projected.links.events&&!s.events)next.events=obs.events;
 if(result.state==='READY'){
  need(result.operation===operation&&result.release===ctx.release&&result.rid===ctx.rid&&
   result.items?.length&&result.items.every(r=>r.state==='READY'),'SUPPLY_REPORT');
 }
 if(['STAGED','OPEN','BOUND','CLOSED','ACTIVE'].includes(result.state)){
  need(digest(staged(c))===engine.stage,'STAGE_CHANGED');
 }
 if(['OPEN','BOUND'].includes(result.state)){
  need(c.pending==='trial'&&digest(record(join(c.p1,'trial.json')))===engine.trial,'WRONG_TRIAL');
 }
 if(action==='trial-bind'){
  need(same(record(join(c.p1,'trial-session.json')),projected.links.port.session),'SESSION_CHANGED');
  next.trialSession=obs.session.session;next.origin=obs.origin;
 }
 if(action==='trial-close'){
  need(!c.pending&&next.inputs.connections===projected.links.port.connections,'NOT_CLOSED');
  next.closed=result;next.connections=next.inputs.connections;
 }
 if(result.state==='ACTIVE'){
  need(c.installed==='current'&&!c.pending&&digest(c.active.versions.at(-1))===engine.stage&&
    next.inputs.connections===digest(record(join(c.control,'connections-'+ctx.release+'.json'))),'NOT_ACTIVE');
  next.connections=next.inputs.connections;
  if(action==='check')next.check=reply;
 }
 if(action==='uninstall')need(c.installed==='empty','NOT_UNINSTALLED');
 if(action==='rollback')need(c.active?.versions.at(-1)?.artifactDigest===result.targetDigest,'WRONG_ROLLBACK');
 if(action==='trial-cancel')need(!c.pending,'NOT_CANCELLED');
 return next;
}

function checkInputs(prev,actual){
 if(!prev){
  need(Object.values(actual).every(x=>x===null),'FOREIGN_INPUTS');
  return;
 }
 const expected=prev.engine.pending?prev.expectedInputs:prev.inputs;
 need(expected&&same(expected,actual),'FOREIGN_INPUTS');
}
function execute(ctx,s,prev,action,f,obs,projection,request,io) {
 const original=inputs(ctx);
 checkInputs(prev,original);
 const {operation}=ctx;
 const expectedInputs={owner:digest(projection.owner),live:digest(projection.live),
  connections:projection.files.has('d1/connections.json')?sha(projection.files.get('d1/connections.json')):original.connections};
 const pending={...s,activeImage:ctx.active,expectedInputs,engine:intent(s.engine,action,operation),inputs:original,
  performed:[...s.performed,operation],order:{at:ctx.now,request:digest(request),
   proofKeys:[...projection.proofs.keys()],review:f.review,consent:f.consent.target,
   windows:f.windows,budget:f.budgetControls??null,host:f.hostFingerprint}};
 return locked(ctx,()=>{
  need(same(load(ctx),prev)&&same(original,inputs(ctx)),'CHANGED_STATE');
  recheck(ctx,s,f,io,action);
  if(s.switchProof&&action==='recover')need(same(s.switchProof,switchEvidence(ctx,prev,f)),'CHANGED_STATE');
  if(action==='withdraw'||s.continuation)need(originalSupply(ctx,f)===operation,'SUPPLY_INTENT');
  save(ctx,pending,prev);
  try{
   materialize(ctx,projection,original);
   const current=recheck(ctx,s,f,io,action);
   const second=trialData(current,s,action,f,obs,io,true);
   need(same(second.links,projection.links),'CHANGED_LINKS');
   const submitted=inputs(ctx);
   need(submitted.owner===digest(projection.owner)&&submitted.live===digest(projection.live),'CHANGED_INPUT');
   stop(ctx);
   const out=io.invoke(ctx,action);
   const next=settle(ctx,pending,action,operation,out,obs,projection,io);
   save(ctx,next,pending);
   const result=nextStep(next.engine,{authorized:true,checks:[],events:next.events,activation:false});
   return {state:result.state==='RUN'?'CONTINUE':result.state,flow:s.flow,
     next:result.action??result.next,operation,receipt:next.reply};
  }catch(e){
   const code=/^[A-Z0-9_]{1,60}$/.test(e.code)?e.code:'ACTION_UNKNOWN';
   save(ctx,{...pending,firstError:code},pending);
   return want('RECONCILE','inspect-original',{code,flow:s.flow,operation});
  }
 });
}

export function drive(ctx,request,input,io={}) {
 const {facts:f,observations:obs={}}=input;
 if(ctx.issues.includes('STOP')||f?.stopped===true)return want('STOPPED','respect-stop');
 if(input.goal!==undefined&&!['plan','resume'].includes(request))need(interpret(input.goal)===request,'GOAL');
 const prev=load(ctx);
 if(request==='status')return status(ctx,prev);
 if(request==='plan'){
  const plan=begin('install',ctx);
  return {...status(ctx,prev),state:'PLAN',sequence:plan.sequence,hold:plan.hold,
    issues:inspectReadiness(ctx,f),licenses:ctx.publication?.licenses};
 }
 if(!f)return want('WAIT_HOST','observe-account-permissions-and-tools',{issues:ctx.issues});
 if(!f.authorized||f.consent?.revoked)return want('BLOCKED','authorization');
 const s=choose(ctx,request,f,prev,input);
 const flow=s.flow;
 if(s.engine.hold||s.engine.pending)return {...nextStep(s.engine),flow};
 need(s.active===digest(ctx.active),'ACTIVE_CHANGED');
 const action=s.engine.sequence[s.engine.position];
 if(!action&&s.engine.last!=='ACTIVE')return {...nextStep(s.engine),flow};
 const issues=inspectReadiness(ctx,f,action??'check');
 if(issues.length)return want('BLOCKED','resolve-prerequisites',{issues,flow});
 if(!f.consent)return want('WAIT_CONSENT','present-terms-and-batch',{flow,licenses:ctx.publication.licenses,actions:s.engine.sequence});
 const terms=consentTarget(ctx,f);
 if(!f.consent.target)return want('WAIT_CONSENT','verify-user-decision',{flow,target:digest(terms),consentTarget:terms});
 need(f.consent.target===digest(terms)&&f.consent.approved===true&&f.consent.revoked===false,'CONSENT');
 if(request==='trial-live')return liveUpdate(ctx,s,f,obs,io);
 const step=currentStep(ctx,s,f,obs,input.refreshed);
 if(step.state==='WAIT_FIRST_USE'&&obs.firstUse){
  need(!ctx.pending&&!ctx.unknown&&ctx.installed==='current'&&s.check&&s.trialSession&&
   same(s.inputs,inputs(ctx))&&f.consent.actions.includes('check')&&f.scopes.includes('INSTALL')&&
   s.order.consent===f.consent.target,'FIRST_USE');
  const proof=verifyFirstUse(ctx,f,{...obs.firstUse,check:s.check,trialSession:s.trialSession});
  return locked(ctx,()=>{
   recheck(ctx,s,f,io,'check');
   const done={...s,firstUse:proof,engine:closedLoop(s.engine,digest(proof))};
   save(ctx,done,s);
   return {state:'VERIFIED',flow,proof:digest(proof)};
  });
 }
 if(step.state!=='RUN')return {...step,flow};
 checkInputs(prev,inputs(ctx));
 const retry=s.engine.skillRetry??(action==='withdraw'?originalSupply(ctx,f):
   action==='recover'?obs.port?.broOperation:s.continuation?.operationKey);
 if(s.continuation)need(retry===originalSupply(ctx,f),'SUPPLY_INTENT');
 const operation=retry??'ew-'+digest([flow,s.engine.attempt,action,s.active,s.switchProof??null]).slice(0,32);
 if(!retry)need(!s.performed.includes(operation),'REPLAY');
 if(input.operation!==undefined)need(operation===input.operation,'OPERATION');
 const c={...ctx,operation};
 const p=trialData(c,s,action,f,obs,io);
 const target=reviewTarget(c,action,f,p.links);
 const key=digest(target);
 need(/^[a-f0-9]{64}$/.test(f.hostFingerprint),'HOST_FINGERPRINT');
 if(!f.review)return want('WAIT_REVIEW','obtain-independent-review',{action,flow,operation,
  input:key,reviewTarget:target,hostFingerprint:f.hostFingerprint});
 const r=f.review;
 need(input.operation===operation&&input.reviewRecord&&
  same(input.reviewRecord,{session:r.session,turn:r.turn,status:r.status,result:r.result,
    input:key,hostFingerprint:f.hostFingerprint})&&digest(input.reviewRecord)===r.evidence,'REVIEW_RECORD');
 const projected=projectAction(c,action,f,p.links);
 for(const [k,v] of [[key,canonical(target)],[r.evidence,canonical(input.reviewRecord)],...p.proofs]){
  need(!projected.proofs.has(k)||projected.proofs.get(k).equals(v),'PROOF_CONFLICT');
  projected.proofs.set(k,v);
 }
 return execute(c,s,prev,action,f,obs,{...p,...projected},target,io);
}
