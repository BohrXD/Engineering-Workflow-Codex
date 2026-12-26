import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {win32 as path} from 'node:path';
import {canonical,digest,parseJSON,sha} from '../setup/common.mjs';
import {consentTarget,reviewTarget,projectAction} from '../setup/evidence.mjs';
import {projectTrial,projectTrialLive,verifyFirstUse} from '../setup/trial.mjs';

const read = name=>readFileSync(new URL('../'+name,import.meta.url));
const hash = label=>digest(['fixture',label]);
const time = seconds=>new Date(Date.UTC(2026,0,1)+seconds*1000).toISOString();
const tasks = ['probe','peer','stop'];

// Anonymous, controlled App observations only. No App tools, host files or installation.
export function trialFixture() {
  const doc=parseJSON(read('kit/entries/release.json')), approval=parseJSON(read('kit/approval.json'));
  const lock=parseJSON(read('src/distribution/release.lock.json'));
  const meta=parseJSON(read('kit/Engineering-Workflow-1.2.0-d01.7-win-x64.release.json'));
  const {artifactDigest:release,supply:{rid,rights}}=meta;
  const home='D:\\Fixture', control=path.join(home,'AppData/Local/EngineeringWorkflow/Setup');
  const device=hash('device'),user='S-1-5-21-100-200-300-400',originMachine=hash('builder');
  const licenses={'LICENSE':hash('license'),'NOTICE.md':hash('notice')};
  for(const name of ['kit/notices/F2-rights-notices.txt','kit/notices/F2-rights-pdf-notices.txt',
    'src/docs/许可.md','kit/entries/licenses.json']) licenses[name]=sha(read(name));
  const publication={repository:'BohrXD/Engineering-Workflow-Codex',repositoryId:1512546798,
    runtime:meta.version,setup:'1.0.0-preview.2',tag:'v'+meta.version+'.setup.2',channel:'preview',
    release,rid,approval:meta.approval,source:meta.source.commit,originMachine,licenses,
    asset:'EW-1.2.0-d01.7-Setup-1.0.0-preview.2-win-x64.zip'};
  const ctx={doc,approval,lock,release,rid,rights,home,control,device,user,originMachine,
    publication,commit:hash('tag').slice(0,40),identity:['1','2','3'],now:time(0),operation:'supply1',
    reserve:900<<20,base:'D:\\Media\\app',archive:'D:\\Media\\app.zip',dependencies:'D:\\Media\\deps',active:null};
  const account=hash('user'),parent='fixture-parent',accountScope=digest(account);
  const scopes=['READ','INSTALL','TRIAL','RESTORE','RESTAGE','SAMPLES'];
  const actions=['samples','stage','trial-open','trial-bind','trial-close','activate','check','trial-cancel'];
  const facts={session:parent,turn:'start',account,scopes,authorized:true,stopped:false,expires:time(3600),
    observedAt:time(-3),windows:{week:34},leases:[],references:[],reader:false,https:[],packages:{},roots:{},streams:{},
    host:{observedAt:time(-3),codex:{name:'OpenAI.Codex',architecture:'x64',signature:'Store',
      server:'app/resources/codex.exe',session:parent,account},superpowers:{pluginId:'superpowers@openai-curated-remote',
      remoteId:'plugins~Plugin_60aea7460bd4819199fd97a9553a5e12',version:'7.1.0',enabled:true}},
    access:{target:true,preimage:true,bro:true,pending:null},
    consent:{source:'app.userMessage',decision:'approve',actions,allow:['bundle','public','external','opa','host'],
      trial:'try',withdrawal:'detach',activation:'switch',approved:true,revoked:false}};
  facts.consent.target=digest(consentTarget(ctx,facts));
  const supply={schema:'EW.SupplyBinding/1',rid,rights,device,user,owner:accountScope,root:hash('slot'),receipt:hash('slot-receipt')};
  const operation=hash('sample').slice(0,32);
  const receipt={operation,scope:{artifact:release,account:accountScope,device,session:parent,supply,home:ctx.identity},
    completed:time(-90).replace('Z','+00:00'),repositories:{source:{directory:['1','11','4'],objects:['1','12','5']},
      probe:{directory:['1','13','6'],objects:['1','14','7']}}};
  const samples=digest(receipt),sample={state:'WAIT_EVENTS',samples,receipt,operation,
    events:path.join(control,'d1','s-'+release.slice(0,12)+'-'+operation.slice(0,12),'events')};
  const events=tasks.map((task,i)=>({source:'app.read_thread',parent,task,thread:'agent-'+i,turn:'turn-'+i,
    status:i===2?'interrupted':'completed',startedAt:time(-80+i*10),completedAt:time(-75+i*10),
    final:i===2?null:{result:task},samples,evidence:hash(task)}));
  const fingerprint=hash('observed-host');
  const stage={artifactDigest:release,manifest:digest(doc),lock:digest(lock),checks:{fingerprint},supply,
    preimage:{state:digest(null)},index:doc.index,productPin:approval.productPin};
  const stageDigest=digest(stage),project=hash('test-project'),epoch=1,expires=time(1200);
  const target={path:'D:\\Trial',project,epoch,expires,trusted:true,single:true,projectOnly:true,fresh:true,evidence:hash('target')};
  const permission=digest({source:'app.userMessage',scope:'TRIAL',accountScope,parent,project,device,stage:stageDigest,epoch,expires});
  const trial={schema:'EW12.Trial/1',accountScope,parent,project,device,stage,stageDigest,path:target.path,epoch,expires,
    fingerprint,permission,target:digest({source:'app.controller',permission,project,path:target.path,
      trusted:true,single:true,projectOnly:true,fresh:true})};
  const session={source:'app.trial',trial:digest(trial),session:'preview',turn:'initial',accountScope,project,
    device,fingerprint,epoch,expires:time(900),trusted:true,single:true,
    actions:['modules','route','start','status','recover','release'],methods:['auto']};
  const bound={...session,evidence:digest(session)};
  const origin={source:'app.userMessage',session:session.session,turn:session.turn,account,project,evidence:hash('user-goal')};
  const live={source:'app.get_usage_limits',session:session.session,account,observedAt:time(-2),windows:{week:32},
    authorized:true,stopped:false,epoch,single:true,trusted:true};
  const summary={source:'app.read_thread',session:session.session,turn:'summary',account,status:'completed',
    stageDigest,artifactDigest:release,fingerprint,evidence:hash('summary'),probes:lock.components.flatMap(({id:component,version,probes})=>
      probes.map(probe=>{
        const observed='Measured '+component+'/'+probe, raw=observed+'\nexit=0\n';
        return {component,version,probe,result:'PASS',observed,raw,evidenceDigest:sha(Buffer.from(raw))};
      }))};
  const releaseRow={state:'RELEASED',run:digest([session.session,session.turn]),accountScope,project,
    opId:hash('release'),evidence:hash('release-row')};
  const detach={source:'app.controller',trial:digest(trial),session:digest(bound),project,release:releaseRow.opId,
    restored:true,single:true,evidence:hash('restored')};
  const closed={state:'CLOSED',receipt:hash('closed'),trial:digest(trial),stageDigest,targetDigest:release,fingerprint};
  const issued={sample,events};
  const o={stage:issued,'trial-open':{...issued,stage,target},'trial-bind':{...issued,stage,trial,origin,session,live},
    'trial-close':{...issued,stage,trial,origin,session:bound,live:{...live,binding:digest(bound)},summary,release:releaseRow,detach},
    'trial-cancel':{...issued,stage,trial},activate:{...issued,closed},check:{...issued,closed}};
  const base=path.join(path.dirname(control),'A1','v-'+release.slice(0,24),'base');
  const check={state:'ACTIVE',exit:0,action:'check',targetDigest:release,base,stageDigest,fingerprint};
  const fresh={source:'app.userMessage',session:'new-chat',turn:'goal',project:hash('ordinary-project'),account,evidence:hash('goal')};
  const run=digest([fresh.session,fresh.turn]);
  const cards=['one','two'].map(id=>({id,thread:'worker-'+id,turn:'work-'+id,dispatch:hash('send-'+id),output:hash('file-'+id)}));
  const observation={check,trialSession:session.session,origin:fresh,session:fresh.session,turn:fresh.turn,
    account,project:fresh.project,base,stageDigest,artifactDigest:release,fingerprint,source:'app.read_thread',
    status:'completed',ordinary:true,single:true,goalOnly:true,evidence:hash('result'),cards,pending:[],
    steps:['load','collect','test','integrate','reopen','release'].map(action=>({action,run,evidence:hash('step-'+action)})),
    inspection:{source:'app.controller',session:parent,run,outputs:cards.map(c=>c.output),result:'PASS',evidence:hash('independent')}};
  const activeCtx={...ctx,active:{home:ctx.identity,versions:[stage]}};
  return {ctx,facts,o,first:{observation,activeCtx}};
}

// Importing the fixture for a downstream isolated test must not register this suite.
if(import.meta.main) {
test('D produces the exact .7 ports consumed and bound by B',()=>{
  const {ctx,facts,o}=trialFixture();
  for(const [action,input] of Object.entries(o)) {
    const {links,files,proofs}=projectTrial(ctx,action,facts,input);
    const review={source:'app.read_thread',session:'separate-reviewer',turn:'audit',status:'completed',
      result:'PASS',input:digest(reviewTarget(ctx,action,facts,links)),evidence:hash('audit')};
    const b=projectAction(ctx,action,{...facts,review},links);
    const accepted=parseJSON(b.proofs.get(b.owner.review));
    assert.deepEqual(accepted.port,links.port);
    const expected=input.events.map(({samples,evidence,...body})=>body);
    assert.equal(accepted.samples,input.sample.samples);
    assert.equal(accepted.events,digest(expected));
    const rel='d1/s-'+ctx.release.slice(0,12)+'-'+input.sample.operation.slice(0,12)+'/events/';
    tasks.forEach((task,i)=>assert.deepEqual(parseJSON(files.get(rel+task+'.json')),expected[i]));
    for(const [k,raw] of proofs) assert.equal(k,sha(raw));
    if(action==='trial-open'){
      assert.equal(links.port.permission,o['trial-bind'].trial.permission);
      assert.equal(links.port.target,o['trial-bind'].trial.target);
    }else if(action==='trial-bind'){
      assert.deepEqual(links.port.live,o['trial-close'].live);
      assert.deepEqual(links.port.session,o['trial-close'].session);
    }else if(action==='trial-close'){
      const result=parseJSON(files.get('d1/connections.json'));
      assert.equal(digest(result),links.port.connections);
      assert.equal(Object.values(result.components).flatMap(Object.keys).length,58);
      assert.equal(parseJSON(proofs.get(links.port.restored)).release,input.release.opId);
    }
  }
});

test('current-generation events reject replay, reuse, failed interruption and timing inversion',()=>{
  for(const change of [
    o=>o.sample.operation='bad',o=>o.sample.events+='x',o=>o.events[0].samples=hash('old'),
    o=>o.events[0].parent='other',o=>o.events[2].status='completed',o=>o.events[0].final={},
    o=>o.events[1].startedAt=time(-78),o=>o.events[1].thread=o.events[0].thread,
    o=>o.events[2].startedAt=time(-91),o=>o.events[1].status='failed',o=>o.events[0].mock=true
  ]){
    const {ctx,facts,o:{stage}}=trialFixture();change(stage);
    assert.throws(()=>projectTrial(ctx,'stage',facts,stage),change.toString());
  }
});

test('trial identity, expiry, load, authorization, withdrawal and real release are mandatory',()=>{
  for(const [action,change] of [
    ['trial-open',o=>o.target.path='D:\\Fixture\\.codex\\test'],['trial-open',o=>o.target.fresh=false],
    ['trial-bind',o=>o.session.epoch++],['trial-bind',o=>o.origin.source='app.controller'],
    ['trial-bind',o=>o.origin.session='fixture-parent'],['trial-bind',o=>o.trial.fingerprint=hash('other')],
    ['trial-bind',o=>o.stage.supply.owner=hash('other')],['trial-bind',o=>o.session.single=false],
    ['trial-bind',o=>o.session.expires=time(1210)],['trial-bind',o=>o.session.actions.pop()],
    ['trial-close',o=>o.live.binding=hash('bad')],['trial-close',o=>o.live.observedAt=time(-601)],
    ['trial-close',o=>o.release.run=hash('other')],['trial-close',o=>o.release.state='ACTIVE'],
    ['trial-close',o=>o.detach.release='other'],['trial-close',o=>o.detach.restored=false],
    ['trial-close',o=>o.summary.session='other'],['trial-close',o=>o.summary.fingerprint=hash('new')],
    ['activate',o=>o.closed.state='CANCELLED'],['check',o=>o.closed.targetDigest=hash('foreign')]
  ]){
    const {ctx,facts,o}=trialFixture(); change(o[action]);
    assert.throws(()=>projectTrial(ctx,action,facts,o[action]),change.toString());
  }
  const {ctx,facts,o}=trialFixture();
  facts.consent.revoked=true;
  assert.throws(()=>projectTrial(ctx,'trial-open',facts,o['trial-open']));
});

test('only an unexpired P1 session can refresh its own ten-minute live projection',()=>{
  const {ctx,facts,o}=trialFixture();
  const row=o['trial-close'], next={...row,live:{...o['trial-bind'].live,observedAt:time(0)}};
  const record=projectTrialLive(ctx,facts,next);
  assert.deepEqual(record,{...row.live,observedAt:time(0)});
  for(const change of [
    it=>it.live.epoch++,it=>it.live.single=false,it=>it.live.stopped=true,it=>it.live.authorized=false,
    it=>it.live.observedAt=time(-601),it=>it.live.observedAt=time(1),it=>it.live.windows.week=0,
    it=>it.live.account=hash('other'),it=>it.session.evidence=hash('stale')
  ]){
    const bad=structuredClone(next);change(bad);
    assert.throws(()=>projectTrialLive(ctx,facts,bad),change.toString());
  }
  assert.throws(()=>projectTrialLive({...ctx,now:time(900)},facts,next));
});

test('the pinned catalogue cannot be shortened; each distinct observation must exist',()=>{
  for(const change of [
    p=>p.pop(),p=>p[1]=p[0],p=>p[0].version='stale',p=>p[0].result='FAIL',p=>p[0].observed='missing',
    p=>p[0].raw+='changed',p=>p[0].evidenceDigest=hash('other'),
    p=>Object.assign(p[1],{observed:p[0].observed,raw:p[0].raw,evidenceDigest:p[0].evidenceDigest}),
    p=>Object.assign(p[0],{raw:'PASS',observed:'PASS',evidenceDigest:sha(Buffer.from('PASS'))}),
    p=>{const raw='{"simulated":true,"name":"item"}';Object.assign(p[0],{raw,observed:'item',evidenceDigest:sha(Buffer.from(raw))});}
  ]){
    const {ctx,facts,o}=trialFixture();change(o['trial-close'].summary.probes);
    assert.throws(()=>projectTrial(ctx,'trial-close',facts,o['trial-close']),change.toString());
  }
});

test('ordinary first use requires a different real user turn, actual A1 version, two outputs and independent verification',()=>{
  const {facts,first:{activeCtx,observation:o}}=trialFixture();
  assert.ok(verifyFirstUse(activeCtx,facts,o));
  for(const change of [
    it=>it.check.action='activate',it=>it.check.exit=2,it=>it.session=it.trialSession,
    it=>it.origin.source='app.controller',it=>it.origin.turn='other',it=>it.single=false,it=>it.goalOnly=false,
    it=>it.pending.push('unresolved'),it=>it.cards.pop(),it=>it.cards[1].thread=it.cards[0].thread,
    it=>it.steps.splice(4,1),it=>it.steps[5].run=hash('other'),it=>it.steps[0].evidence=it.steps[1].evidence,
    it=>it.inspection.outputs.reverse(),it=>it.inspection.session=it.session,it=>delete it.inspection,
    it=>it.inspection.result='FAIL',it=>it.base=it.check.base='D:\\Other',it=>it.fingerprint=hash('other')
  ]){
    const bad=structuredClone(o);change(bad);
    assert.throws(()=>verifyFirstUse(activeCtx,facts,bad),change.toString());
  }
});

test('rechecking another compatible host is limited to an active stage and a fresh session',()=>{
  const {ctx,facts,o,first:{activeCtx}}=trialFixture();
  const close=o['trial-close'];
  const original=projectTrial(ctx,'trial-close',facts,close);
  const previous=parseJSON(original.files.get('d1/connections.json'));
  const summary={...close.summary,session:'new-host',turn:'new-summary',fingerprint:hash('changed-host'),
    evidence:hash('new-observation')};
  const input={...o.check,stage:close.stage,previous,summary,initialSession:previous.session};
  assert.throws(()=>projectTrial(ctx,'check',facts,input));
  const {links,files}=projectTrial(activeCtx,'check',facts,input);
  assert.equal(links.port.previous,digest(previous));
  assert.equal(links.port.refresh,sha(files.get('d1/connections.json')));
  assert.equal(parseJSON(files.get('d1/connections.json')).fingerprint,summary.fingerprint);
  assert.doesNotThrow(()=>reviewTarget(activeCtx,'check',facts,links));
  summary.session=previous.session;
  assert.throws(()=>projectTrial(activeCtx,'check',facts,input));
});

test('the original .7 Setup.connections reader accepts all receipts and refuses damaged evidence',()=>{
  const {ctx,facts,o}=trialFixture(), close=o['trial-close'];
  const {files,proofs}=projectTrial(ctx,'trial-close',facts,close);
  const payload={stage:close.stage,actor:facts.session,account:facts.account,
    connections:parseJSON(files.get('d1/connections.json')),
    proofs:Object.fromEntries([...proofs].map(([k,v])=>[k,v.toString('utf8')]))};
  // The byte store is in memory. The .7 code, lock, receipt validation, and
  // digest checks are unmodified. The Python process cannot touch a real home.
  const program=[
    'import sys, pathlib, unittest.mock as mock',
    'sys.path.insert(0,sys.argv[1])',
    'from distribution import install',
    'from core.decode import strict_loads',
    'p=strict_loads(sys.stdin.buffer.read())',
    's=object.__new__(install.Setup)',
    's.control=s.inputs=pathlib.Path("synthetic")',
    's.actor=p["actor"]; s.account=p["account"]; s.original={"review":"a"*64}',
    'def read(path):',
    '    return p["proofs"][path.name].encode() if path.parent.name=="proofs" else install.canonical(p["connections"])',
    'with mock.patch.object(install,"plain_read",side_effect=read):',
    '    data=s.connections(p["stage"])',
    '    assert sum(map(len,data["components"].values()))==58',
    '    key=data["components"]["codex"]["native-final"]',
    '    raw=strict_loads(p["proofs"][key].encode())["evidenceDigest"]',
    '    p["proofs"][raw]+="x"',
    '    try: s.connections(p["stage"])',
    '    except ValueError as e: assert str(e)=="STALE"',
    '    else: raise AssertionError("accepted damaged evidence")',
    'print("receipt bytes verified")'
  ].join('\n');
  const dir=fileURLToPath(new URL('../',import.meta.url));
  const run=spawnSync('python',['-I','-B','-S','-X','utf8','-c',program,fileURLToPath(new URL('../src',import.meta.url))],
    {input:canonical(payload),encoding:'utf8',timeout:30000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,PATH:process.env.PATH,USERPROFILE:dir,HOME:dir,TMP:dir,TEMP:dir}});
  assert.equal(run.status,0,run.error?.message??run.stderr);
  assert.equal(run.stdout.trim(),'receipt bytes verified');
});

test('stale parent observations, corporate budget stops and route drift cannot authorize first use',()=>{
  const {first:{activeCtx,observation},facts}=trialFixture();
  for(const stale of [{observedAt:time(-601)},{windows:{}},{windows:{w:0}},
    {budgetControls:{pending:true,hardLimitReached:false,rule:{enabled:false}}},
    {budgetControls:{pending:false,hardLimitReached:false,rule:{enabled:true,percent:34,compare:'LE'}}}]){
    assert.throws(()=>verifyFirstUse(activeCtx,{...facts,...stale},observation));
  }
  const switched=structuredClone(activeCtx); switched.active.home=['8','88','8'];
  assert.throws(()=>verifyFirstUse(switched,facts,observation));
  const injected={...observation,simulated:true};
  assert.throws(()=>verifyFirstUse(activeCtx,facts,injected));
});

test('an approval for a different trial or an occupied alias cannot issue a new grant',()=>{
  const {ctx,facts,o}=trialFixture();
  const changed=structuredClone(o['trial-open']);
  changed.target.path='D:\\CON\\target';
  assert.throws(()=>projectTrial(ctx,'trial-open',facts,changed));
  const withheld=structuredClone(facts);
  withheld.consent.trial=null;
  assert.throws(()=>projectTrial(ctx,'trial-open',withheld,o['trial-open']));
  const invalid=structuredClone(o.stage);
  delete invalid.sample.receipt.repositories.source.objects;
  invalid.sample.samples=digest(invalid.sample.receipt);
  for(const e of invalid.events) e.samples=invalid.sample.samples;
  assert.throws(()=>projectTrial(ctx,'stage',facts,invalid));
});
}
