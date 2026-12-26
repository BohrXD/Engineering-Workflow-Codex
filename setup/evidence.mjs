// EW.Setup/1 -> the fixed D01.7 control records. No I/O or authorization source.
// The native parent authenticates the publication, decisions and independent review.
// The runner owns locking, the operation ledger, STOP and rechecking file identities.
import {win32 as path} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {canonical,digest,need,sha} from './common.mjs';

const actions={
  preflight:['READ'],withdraw:['RESTORE'],samples:['INSTALL','SAMPLES'],stage:['INSTALL'],
  'trial-open':['INSTALL','TRIAL'],'trial-bind':['INSTALL','TRIAL'],'trial-close':['INSTALL','TRIAL'],
  'trial-cancel':['RESTORE','TRIAL'],restage:['INSTALL','RESTAGE'],activate:['INSTALL'],
  check:['INSTALL'],recover:['RESTORE'],rollback:['RESTORE'],'rollback-observe':['READ','QUERY'],
  uninstall:['RESTORE']
};
const scopes=['INSTALL','RESTORE','PYTHON_HTTPS','OPA_HTTPS','SAMPLES','TRIAL','RESTAGE','READ','QUERY'];
const network=['portable','npm.bmad','npm.omx','npm.bunWindows','npm.codex','npm.codexWindows',
  'git.reader','git.archive','git.sdk','opa'];
const legacy='1f08b37a9b0b1464f20b11ba40cb1049027d4e4d5a040fa9585d4c4c182d950c';
const restore=['samples','stage','restage'];
const object=x=>x!==null && typeof x==='object' && Object.getPrototypeOf(x)===Object.prototype;
const exact=(x,names)=>object(x) && Object.keys(x).length===names.length && names.every(k=>Object.hasOwn(x,k));
const id=x=>typeof x==='string' && /^[a-zA-Z0-9._-]{1,128}$/.test(x) && !/^(unknown|null)$/i.test(x);
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const natural=x=>Number.isSafeInteger(x) && x>=0;
const unique=(list,accept)=>Array.isArray(list) && new Set(list).size===list.length && list.every(accept);

// UTC comparisons retain all six fractional digits accepted by the Python reader.
function instant(value) {
  const match=typeof value==='string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z$/.exec(value);
  need(match && !value.startsWith('0000'),'TIME');
  const date=new Date(match[1]+'Z');
  need(Number.isFinite(+date) && date.toISOString()===match[1]+'.000Z','TIME');
  return BigInt(+date)*1000n+BigInt((match[2]??'').padEnd(6,'0'));
}
function recent(now,observed) {
  const age=instant(now)-instant(observed);
  need(age>=0n && age<=600000000n,'STALE');
}

function absolute(value) {
  need(typeof value==='string' && /^[A-Za-z]:\\./.test(value) && value===path.normalize(value) &&
    value.normalize('NFC')===value && !value.includes('/'),'PATH');
  for (const part of value.slice(3).split('\\')) {
    need(part && !/[. ]$|[:*?"<>|\0-\x1f]|~\d+(?:\.|$)/.test(part) &&
      !/^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i.test(part),'PATH');
  }
}
function outside(file,root) {
  const rel=path.relative(root,file);
  need(path.isAbsolute(rel) || rel==='..' || rel.startsWith('..\\'),'TARGET_SOURCE');
}

function checkRelease(ctx) {
  const {publication:p,commit,approval,doc,originMachine,release,rid,rights}=ctx;
  need(object(p) && p.repository==='BohrXD/Engineering-Workflow-Codex' && p.repositoryId===1512546798 &&
    p.runtime==='1.2.0-d01.7' && p.setup==='1.0.0-preview.3' && p.tag==='v'+p.runtime+'.setup.3' &&
    p.channel==='preview' && p.asset==='EW-'+p.runtime+'-Setup-'+p.setup+'-win-x64.zip' &&
    typeof commit==='string' && /^[a-f0-9]{40}$/.test(commit) && !/^0+$/.test(commit),'PUBLICATION');
  // Freeze the .7 material independently of the variable outer Setup tree.
  need(release==='3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82' &&
    p.release===release && object(doc) &&
    digest(doc)==='66da94a479477e5c0ae84e8203623cc52b261661894fa3306cbbfd5ee676c8ce' &&
    p.source===doc.source.commit && p.rid===rid && doc.supply.rid===rid && doc.supply.rights===rights,'MEDIA');
  need(object(approval) && p.approval==='1ba9010c8ee985ddfaf3b037b86c3d99ddf6c8576ef1c22bb27cc1a435732e9a' &&
    digest(approval)===p.approval && approval.productPin===digest(doc.product) && approval.runtime===doc.index,'APPROVAL');
  need(pin(originMachine) && originMachine===p.originMachine && originMachine!==ctx.device,'ORIGIN');
  const names=['LICENSE','NOTICE.md','kit/notices/F2-rights-notices.txt','kit/notices/F2-rights-pdf-notices.txt',
    'src/docs/许可.md','kit/entries/licenses.json'];
  need(exact(p.licenses,names) && Object.values(p.licenses).every(pin) &&
    p.licenses[names[2]]==='e404c290750f80d4d1c84969f7c7ab6b48b381da1bc0747e4c94dc056bb3e09e' &&
    p.licenses[names[3]]==='75b6e6f5af18823a707880aae60db85e95a37a7d11fa923397bcbecd43444742' &&
    p.licenses[names[4]]===doc.entries['docs/许可.md'][1] && p.licenses[names[5]]===doc.entries['licenses.json'][1],
    'LICENSE');
}

// These are protocol constraints of the verified D01.7 ZIP and its bootstrap,
// not settings for Codex itself. Re-evaluate when approving another runtime.
export const runtimeLimits=Object.freeze({homeUnits:66,journalBytes:4<<20,bootstrapAllowance:320<<20,archiveBytes:174139728,opaBytes:65368064});
export function checkBudget(windows,controls) {
  need(object(windows) && Object.keys(windows).length>0 &&
    Object.keys(windows).every(id) && Object.values(windows).every(n=>natural(n) && n>0 && n<=100) &&
    new Set(Object.keys(windows).map(k=>k.toLowerCase())).size===Object.keys(windows).length,'BUDGET');
  if (controls===undefined) return;
  need(exact(controls,['rule','pending','hardLimitReached']) &&
    controls.pending===false && controls.hardLimitReached===false,'BUDGET');
  const r=controls.rule;
  if (same(r,{enabled:false})) return;
  need(exact(r,['enabled','compare','percent']) && r.enabled===true && natural(r.percent) && r.percent<=100 &&
    ['LE','LT'].includes(r.compare) && Object.values(windows).every(n=>r.compare==='LE'?n>r.percent:n>=r.percent),
    'BUDGET');
}

// A batch grant survives a new operation number and refreshed host observations.
// The decision reference and the separate activation decision remain external.
export function consentTarget(ctx,facts) {
  need(object(ctx) && object(facts) && object(facts.consent),'CONSENT');
  checkRelease(ctx);
  const {home,user,device,publication,commit,rights}=ctx;
  const {session,account,expires,reader,https,consent}=facts;
  const {actions:batch,allow}=consent;
  return {schema:'EW.SetupConsent/1',publication:digest(publication),commit,release:ctx.release,
    setup:publication.setup,runtime:publication.runtime,licenses:publication.licenses,rights,
    home,user,device,account,session,expires,actions:batch,allow,scopes:facts.scopes,
    reader,https,budgetControls:facts.budgetControls??null};
}

export function validScope(action,scope){
  return Object.hasOwn(actions,action)&&unique(scope,k=>scopes.includes(k))&&
    actions[action].every(k=>scope.includes(k))&&(action!=='rollback-observe'||scope.length===2);
}
export function validateTimes(now,observedAt,expires){
  need(instant(now)<instant(expires)&&Date.parse(now)<Date.parse(expires),'REVOKED');
  recent(now,observedAt);
}
function checkGrant(action,facts,target) {
  const c=facts.consent;
  need(exact(c,['source','decision','actions','allow','target','trial','withdrawal','activation','approved','revoked']) &&
    c.source==='app.userMessage' && id(c.decision) && c.approved===true && c.revoked===false &&
    c.target===digest(target) && unique(c.actions,a=>typeof a==='string' && Object.hasOwn(actions,a)) &&
    c.actions.includes(action) && same(c.allow,['bundle','public','external','opa','host']) &&
    [c.trial,c.withdrawal,c.activation].every(v=>v===null || id(v)),'CONSENT');
  if (action==='activate' || action.startsWith('trial-') && action!=='trial-cancel') {
    need(c.trial && c.withdrawal,'TRIAL_CONSENT');
  }
  if (action==='trial-cancel' || action==='withdraw') need(c.withdrawal,'WITHDRAWAL_CONSENT');
  if (action==='activate') need(c.activation && ![c.decision,c.trial,c.withdrawal].includes(c.activation),'ACTIVATION_CONSENT');
  need(validScope(action,facts.scopes),'SCOPE');
}

function checkHost(ctx,facts,action) {
  const {session,turn,account,expires,host,access,references,observedAt}=facts;
  need(id(session) && id(turn) && pin(account) && session!==account && pin(ctx.device) &&
    typeof ctx.user==='string' && /^S-1-\d+(?:-\d+)+$/.test(ctx.user) && id(ctx.operation),'IDENTITY');
  need(facts.stopped===false,'STOPPED');
  // Node truncates sub-millisecond times. Both readers must still see an unexpired grant.
  need(facts.authorized===true,'REVOKED');
  validateTimes(ctx.now,observedAt,expires);
  need(same(facts.leases,[]),'LEASES');
  checkBudget(facts.windows,facts.budgetControls);
  need(exact(host,['observedAt','codex','superpowers']),'HOST');
  recent(ctx.now,host.observedAt);
  need(same(host.codex,{name:'OpenAI.Codex',architecture:'x64',signature:'Store',
    server:'app/resources/codex.exe',session,account}),'APP_UNAVAILABLE');
  const plugin=host.superpowers;
  need(exact(plugin,['pluginId','remoteId','enabled','version']) &&
    plugin.pluginId==='superpowers@openai-curated-remote' &&
    plugin.remoteId==='plugins~Plugin_60aea7460bd4819199fd97a9553a5e12' && plugin.enabled===true &&
    typeof plugin.version==='string' && /^7\.[1-9]\d*\.(?:0|[1-9]\d*)$/.test(plugin.version),'PLUGIN');
  need(exact(access,['target','preimage','bro','pending']) && access.target===true && access.preimage===true &&
    access.bro===true,'PREIMAGE');
  need(access.pending===null || access.pending===ctx.operation,'PENDING');
  need(unique(references,id) && (action!=='withdraw' || references.length===0),'REFERENCED');
  need(ctx.active===null || object(ctx.active) && Array.isArray(ctx.active.versions) && ctx.active.versions.length>0,
    'ACTIVE');
}

function checkSources(ctx,facts,action) {
  const {home,base,control,archive,dependencies,reserve}=ctx;
  const {reader,https,packages,streams,roots}=facts;
  for (const p of [home,control,base,archive,dependencies]) absolute(p);
  const ew=path.join(home,'AppData/Local/EngineeringWorkflow');
  need(home.length<=runtimeLimits.homeUnits && control===path.join(ew,'Setup'),'TARGET');
  for (const dir of [ew,path.join(home,'.codex'),path.join(home,'.agents')]) outside(base,dir);
  // .7 ZIP32 size, OPA artifact and original bootstrap allowance.
  const minimum=action==='preflight' || restore.includes(action) ? runtimeLimits.archiveBytes+runtimeLimits.opaBytes+runtimeLimits.bootstrapAllowance : 0;
  need(natural(reserve) && reserve>=minimum,'CAPACITY');
  need(typeof reader==='boolean' && unique(https,k=>network.includes(k)) &&
    object(packages) && Object.keys(packages).every(k=>
      (k!=='portable' && network.includes(k)) || /^p(?:0|[1-9]\d{0,2})$/.test(k) && Number(k.slice(1))<364) &&
    object(streams) && Object.keys(streams).every(k=>['external','opa'].includes(k)) &&
    object(roots) && Object.keys(roots).every(k=>['tools','skills','skilling','python','bmad','spec','git'].includes(k)),
    'SOURCE_SCOPE');
  for (const file of [archive,dependencies,...Object.values(packages),...Object.values(streams),...Object.values(roots)]) {
    absolute(file);
    outside(file,control);
    outside(file,path.join(ew,'R'));
  }
}

function checkTrialBinding(ctx,facts,port) {
  const {trial,session:s,live}=port;
  need(exact(port,['trial','session','live']) && pin(trial) &&
    exact(s,['source','trial','session','turn','accountScope','project','device','fingerprint','epoch',
      'expires','trusted','single','evidence','actions','methods']),'TRIAL_BINDING');
  const {evidence,...body}=s;
  need(digest(body)===evidence && s.trial===trial && s.source==='app.trial' &&
    id(s.session) && s.session!==facts.session && id(s.turn) && s.accountScope===digest(facts.account) &&
    s.device===ctx.device && pin(s.project) && pin(s.fingerprint) && natural(s.epoch) &&
    s.single===true && s.trusted===true && instant(ctx.now)<instant(s.expires) &&
    unique(s.actions,id) && ['modules','route','start','release'].every(a=>s.actions.includes(a)) &&
    unique(s.methods,k=>typeof k==='string' && k.length>0) && s.methods.includes('auto'),'TRIAL_BINDING');
  need(exact(live,['source','session','account','observedAt','windows','authorized','stopped',
    'binding','epoch','single','trusted']) && live.binding===digest(s) &&
    live.session===s.session && live.account===facts.account && live.epoch===s.epoch && live.single===true &&
    live.trusted===true && live.source==='app.get_usage_limits' && live.stopped===false && live.authorized===true,
    'TRIAL_LIVE');
  recent(ctx.now,live.observedAt);
  checkBudget(live.windows);
}

function checkPort(ctx,action,facts,port) {
  const pins=names=>exact(port,names) && names.every(k=>pin(port[k]));
  switch (action) {
    case 'trial-open':
      need(exact(port,['stage','permission','target','epoch','expires']) &&
        [port.stage,port.permission,port.target].every(pin) && natural(port.epoch) &&
        instant(ctx.now)<instant(port.expires) && instant(port.expires)<=instant(facts.expires),'TRIAL_OPEN');
      break;
    case 'trial-bind':
      checkTrialBinding(ctx,facts,port);
      break;
    case 'trial-close':
      need(pins(['trial','session','connections','restored']),'TRIAL_CLOSE');
      break;
    case 'trial-cancel':
      need(pins(['trial']),'TRIAL_CANCEL');
      break;
    case 'restage':
      need(pins(['previous','before']),'RESTAGE');
      break;
    case 'activate':
    case 'check':
      need(pins(['closed']) || (pins(['closed','previous','refresh']) && port.previous!==port.refresh &&
        ctx.active?.versions.at(-1)?.artifactDigest===ctx.release),'CLOSED');
      break;
    case 'recover':
      need(exact(port,[]) || (exact(port,['sampleOperation','pending']) &&
        typeof port.sampleOperation==='string' && /^[a-f0-9]{32}$/.test(port.sampleOperation) &&
        (port.pending===null || pin(port.pending)) && facts.scopes.includes('SAMPLES')) ||
        same(port,{broOperation:ctx.operation}),'RECOVERY');
      break;
    case 'rollback-observe': {
      const topics='goal constraints decisions rejected baseline pending interfaces failures attempts approval checkpoint tasks';
      need(exact(port,['root','run','record','access','topics','generation']) &&
        port.run===digest([facts.session,facts.turn]) && id(port.record) && pin(port.access) && pin(port.generation) &&
        unique(port.topics,k=>topics.split(' ').includes(k)),'HISTORY_READ');
      absolute(port.root);
      break;
    }
    default:
      need(exact(port,[]),'PORT');
  }
}

function checkedLinks(ctx,action,facts,links) {
  need(object(links) && Object.keys(links).every(k=>['samples','events','port','history','baseArchive'].includes(k)),
    'LINKS');
  const {samples=null,events=null,port={},history=[],baseArchive}=links;
  checkPort(ctx,action,facts,port);
  const before=['preflight','withdraw','samples','rollback-observe'].includes(action) ||
    action==='recover' && Object.keys(port).length>0;
  need(before ? samples===null && events===null : pin(samples) && pin(events) && samples!==events,'EVENTS');
  const upgrading=ctx.active?.versions.at(-1)?.artifactDigest===legacy;
  const migrating=upgrading && action==='activate';
  need(Array.isArray(history) && (migrating ? Object.hasOwn(links,'history') : !history.length),'HISTORY');
  for (const row of history) {
    need(exact(row,['path','project','run','sha256','root','accountScope']) &&
      pin(row.project) && id(row.run) && pin(row.sha256) && row.accountScope===digest(facts.account),'HISTORY');
    absolute(row.root);
    absolute(row.path);
  }
  const approved={samples,events,port,history};
  if (Object.hasOwn(links,'baseArchive')) {
    need(upgrading && ['stage','restage','activate'].includes(action),'BASE_ARCHIVE');
    absolute(baseArchive);
    outside(baseArchive,path.join(path.dirname(ctx.control),'A1'));
    approved.baseArchive=baseArchive;
  }
  return approved;
}

// An independent controller reviews this input, including all dynamic bindings.
// Its authenticated result is supplied separately. Neither helper issues a grant.
export function reviewTarget(ctx,action,facts,links={}) {
  need(typeof action==='string' && Object.hasOwn(actions,action),'ACTION');
  const target=consentTarget(ctx,facts);
  checkGrant(action,facts,target);
  checkHost(ctx,facts,action);
  checkSources(ctx,facts,action);
  const {control,base,archive,dependencies,operation,reserve,active}=ctx;
  const {consent,turn,host,access,references,roots,streams,packages,observedAt,windows}=facts;
  return {schema:'EW.SetupReview/1',action,control,base,archive,dependencies,operation,reserve,
    active:digest(active),manifest:digest(ctx.doc),links:checkedLinks(ctx,action,facts,links),
    target,consent,turn,host,access,references,roots,streams,packages,observedAt,windows,
    ...(ctx.readerCopy?{readerCopy:ctx.readerCopy}:{}),...(ctx.retry?{retry:ctx.retry}:{})};
}

export function projectAction(ctx,action,facts,links={}) {
  const request=reviewTarget(ctx,action,facts,links);
  const {review,consent,account,session,turn,expires,host,access,references,windows,observedAt,
    stopped,authorized,leases,budgetControls}=facts;
  need(exact(review,['source','session','turn','status','result','input','evidence']) &&
    review.source==='app.read_thread' && id(review.session) && review.session!==session &&
    review.session!==account && id(review.turn) && review.status==='completed' && review.result==='PASS' &&
    review.input===digest(request) && pin(review.evidence),'INDEPENDENT_REVIEW');

  const proofs=new Map();
  function proof(value) {
    const bytes=canonical(value);
    need(bytes.length<=4<<20,'PROOF_SIZE');
    const key=sha(bytes);
    proofs.set(key,bytes);
    return key;
  }
  const {operation,release,rid,device,user,home,rights,dependencies,reserve,originMachine,doc,approval}=ctx;
  const binding={operation,release,rid,device,user,account};
  const source='app.controller';
  const license=proof({source,...binding,rights,expires,allow:consent.allow});
  const observed=proof({source,...binding,home,session,...host,access,references});
  const scope=action==='withdraw'?['READ','WITHDRAW']:restore.includes(action)?['READ','RESTORE']:['READ'];
  const {roots,streams,packages,https,reader}=facts;
  const supply=proof({schema:'EW.Acquire/1',...binding,home,action,session,turn,expires,rights,
    dependencies,roots,streams,packages,https,reader,license,host:{...host,evidence:observed},
    access,references,reserve,scope});
  const actor={home,account,turn,session,artifactDigest:release};
  const body={...actor,scope:action==='rollback-observe'?'HISTORY_READ':'RELEASE_CANDIDATE',
    action,pin:ctx.publication.approval,manifest:request.manifest,active:request.active,
    catalogue:doc.product.basis.catalogue,originMachine,targetMachine:device,supply,...request.links};
  const owner={source:consent.source,...actor,expires,scope:facts.scopes,
    review:proof({...body,evidence:proof(body),approval}),approved:consent.approved};
  if (budgetControls!==undefined) owner.budgetControls=budgetControls;
  const live={source:'app.get_usage_limits',session,account,observedAt,windows,stopped,authorized,leases};
  // Preserve the outer consent and independent review without extending any .7 key set.
  proof({schema:'EW.SetupDecision/1',consent,review,target:request.target,owner:digest(owner),live:digest(live)});
  return {owner:structuredClone(owner),live:structuredClone(live),proofs};
}
