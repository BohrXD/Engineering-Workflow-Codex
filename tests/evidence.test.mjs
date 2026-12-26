import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, lstatSync, realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {canonical, digest, need, parseJSON, sha} from '../setup/common.mjs';
import {consentTarget, reviewTarget, projectAction} from '../setup/evidence.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = name => readFileSync(path.join(root, name));
const doc = parseJSON(read('kit/entries/release.json'));
const approval = parseJSON(read('kit/approval.json'));
const meta = parseJSON(read('kit/Engineering-Workflow-1.2.0-d01.7-win-x64.release.json'));
const hash = label => digest(['synthetic-test', label]);
const actions = ['preflight','withdraw','samples','stage','trial-open','trial-bind','trial-close',
  'trial-cancel','restage','activate','check','recover','rollback','rollback-observe','uninstall'];
const syntheticLicenses = {'LICENSE':hash('terms'), 'NOTICE.md':hash('notice')};
for (const name of ['kit/notices/F2-rights-notices.txt', 'kit/notices/F2-rights-pdf-notices.txt',
                    'src/docs/许可.md','kit/entries/licenses.json']) syntheticLicenses[name] = sha(read(name));

function sample(action='samples', home='D:\\User', instant=Date.parse('2026-12-29T01:00:00Z')) {
  const time = delta => new Date(instant+delta*1000).toISOString();
  const release = meta.artifactDigest, {rid, rights} = meta.supply, originMachine = hash('origin');
  const publication = {repository:'BohrXD/Engineering-Workflow-Codex', repositoryId:1512546798,
    runtime:meta.version, setup:'1.0.0-preview.2', tag:'v'+meta.version+'.setup.2', channel:'preview',
    release, rid, approval:meta.approval, source:meta.source.commit, originMachine,
    licenses:{...syntheticLicenses}, asset:'EW-1.2.0-d01.7-Setup-1.0.0-preview.2-win-x64.zip'};
  const ctx = {publication, commit:hash('tag').slice(0,40), home,
    control:path.win32.join(home,'AppData/Local/EngineeringWorkflow/Setup'),
    base:'D:\\Media\\app', archive:'D:\\Media\\EW.zip', dependencies:'D:\\Media\\EW-Dependencies',
    approval:structuredClone(approval), doc:structuredClone(doc), release,rid,rights,
    user:'S-1-5-21-100-200-300-400', device:hash('device'), originMachine,
    active:null, reserve:900<<20, now:time(0), operation:'op-001'};
  const account=hash('account'), session='parent', turn='instruction';
  const scopes = action==='rollback-observe'?['READ','QUERY']:
    ['READ','INSTALL','SAMPLES','RESTORE','TRIAL','RESTAGE'];
  const facts = {account,session,turn,scopes,expires:time(3600), observedAt:time(-1),
    windows:{short:1,week:34},stopped:false,authorized:true,leases:[],
    host:{observedAt:time(-5),codex:{name:'OpenAI.Codex',architecture:'x64',signature:'Store',
      server:'app/resources/codex.exe',account,session},
      superpowers:{enabled:true,version:'7.1.0',pluginId:'superpowers@openai-curated-remote',
        remoteId:'plugins~Plugin_60aea7460bd4819199fd97a9553a5e12'}},
    access:{target:true,bro:true,preimage:true,pending:null},references:[],reader:false,
    https:[],roots:{},streams:{},packages:{},
    consent:{source:'app.userMessage',decision:'install',actions:[action],trial:'preview',
      withdrawal:'remove-preview',activation:'activate',approved:true,revoked:false,
      allow:['bundle','public','external','opa','host']}};
  const trial=hash('trial'), stage=hash('stage'), projectId=hash('project'), epoch=1;
  const body={source:'app.trial',trial,session:'new',turn:'first',accountScope:digest(account),
    project:projectId,device:ctx.device,fingerprint:hash('fingerprint'),epoch,expires:time(600),
    trusted:true,single:true,actions:['modules','route','start','release'],methods:['auto']};
  const binding = {...body,evidence:digest(body)};
  const ports = {
    'trial-open':{stage,permission:hash('permission'),target:hash('target'),epoch,expires:time(900)},
    'trial-bind':{trial,session:binding,live:{source:'app.get_usage_limits',session:body.session,
      account,observedAt:time(-2),windows:{week:2},authorized:true,stopped:false,
      binding:digest(binding),epoch,single:true,trusted:true}},
    'trial-close':{trial,session:digest(binding),connections:hash('links'),restored:hash('restored')},
    'trial-cancel':{trial},restage:{previous:stage,before:hash('before')},
    activate:{closed:hash('closed')},check:{closed:hash('closed')},
    'rollback-observe':{root:'D:\\Project',run:digest([session,turn]),record:'read',
      access:hash('access'),topics:['goal'],generation:hash('generation')}};
  const links = {port:ports[action]??{}};
  if (!['samples','preflight','withdraw','rollback-observe'].includes(action)) {
    Object.assign(links,{samples:hash('samples'),events:hash('events')});
  }
  const authorize = () => { facts.consent.target=digest(consentTarget(ctx,facts)); };
  const audit = () => { facts.review = {source:'app.read_thread',session:'reviewer',turn:'review',
    status:'completed',result:'PASS',input:digest(reviewTarget(ctx,action,facts,links)),evidence:hash('actual-review')}; };
  const project=()=>projectAction(ctx,action,facts,links);
  authorize(); audit();
  return {ctx,action,facts,links,project,authorize,audit};
}

test('canonical JSON agrees with the .7 UTF-8 byte contract',()=>{
  const value={'2':'药','10':true,'\uE000':[null,{}],'𐀀':-17};
  assert.equal(canonical(value).toString(),'{"10":true,"2":"药","\uE000":[null,{}],"𐀀":-17}\n');
  assert.equal(digest(doc),meta.manifest);
  assert.equal(digest(approval),meta.approval);
  for(const value of [1.5,NaN,2**53,'\uD800',undefined,()=>0,new Date(),[,],new Map()]) {
    assert.throws(()=>canonical(value));
  }
  for(const raw of ['{"a":1,"\\u0061":2}','{"v":[{"b":1,"b":2}]}','1e1','1.0','"\\udfff"',
      '\uFEFF{}','[9007199254740992]',Buffer.from([0xff])]) {
    assert.throws(()=>parseJSON(Buffer.from(raw)));
  }
  assert.deepEqual(parseJSON(Buffer.from('{"a":"a\\\":b", "v":[true,null]}')), {a:'a":b',v:[true,null]});
  assert.throws(()=>parseJSON(Buffer.from('{}'),1));
  assert.throws(()=>need(false,'FAIL'),{code:'FAIL'});
});

function checkProjection({ctx,action,facts,links,project}) {
  const before=digest([ctx,action,facts,links]);
  const result=project(), {owner,live,proofs}=result;
  assert.equal(digest([ctx,action,facts,links]),before);
  assert.deepEqual(project(),result);
  assert.ok(proofs instanceof Map);
  for (const [key,raw] of proofs) {
    assert.equal(key,sha(raw));
    assert.deepEqual(canonical(parseJSON(raw)),raw);
  }
  const proof = k=>parseJSON(proofs.get(k));
  const review=proof(owner.review), {approval:build,evidence,...body}=review;
  const plan=proof(review.supply);
  assert.deepEqual(build,approval);
  assert.equal(review.catalogue,doc.product.basis.catalogue);
  assert.equal(review.manifest,meta.manifest);
  assert.equal(review.pin,meta.approval);
  assert.equal(review.active,digest(ctx.active));
  assert.deepEqual(proof(evidence),body);
  assert.equal(review.action,action);
  assert.deepEqual(review.port,links.port);
  assert.equal(review.scope,action==='rollback-observe'?'HISTORY_READ':'RELEASE_CANDIDATE');
  assert.deepEqual(owner.scope,facts.scopes);
  assert.equal(live.windows.short,1);
  assert.equal(plan.schema,'EW.Acquire/1');
  assert.equal(plan.operation,ctx.operation);
  assert.deepEqual(plan.scope,action==='withdraw'?['READ','WITHDRAW']:
    ['samples','stage','restage'].includes(action)?['READ','RESTORE']:['READ']);
  assert.deepEqual(proof(plan.license).allow,facts.consent.allow);
  assert.deepEqual(proof(plan.host.evidence).codex,facts.host.codex);
  const decision=[...proofs.keys()].map(proof).find(p=>p.schema==='EW.SetupDecision/1');
  assert.deepEqual(decision.consent,facts.consent);
  assert.deepEqual(decision.review,facts.review);
  assert.equal(decision.owner,digest(owner));
  assert.equal(decision.live,digest(live));
  return result;
}
test('all 15 controlled actions, no Prepare authority, no implicit budget floor',()=>{
  for(const action of actions) checkProjection(sample(action));
  const {ctx,facts}=sample();
  assert.throws(()=>projectAction(ctx,'Prepare',facts));
  const item=sample('stage');
  item.facts.consent.actions=['samples','stage'];
  item.authorize(); item.audit();
  const original=item.facts.consent.target;
  item.ctx.operation='op-002';
  assert.equal(digest(consentTarget(item.ctx,item.facts)),original);
  assert.throws(item.project);
  item.audit();
  checkProjection(item);
});

test('stale grants, mixed identities and altered inputs never become new approvals',()=>{
  for (const change of [
    x=>x.ctx.device=hash('changed'), x=>x.ctx.user='S-1-5-21-9-9', x=>x.ctx.commit=hash('other').slice(0,40),
    x=>x.ctx.approval.version='1.1.0', x=>x.ctx.doc.source.changed.push('added'), x=>x.ctx.release=hash('other'),
    x=>x.ctx.publication.licenses.LICENSE=hash('new terms'),x=>delete x.ctx.publication.licenses['src/docs/许可.md'],
    x=>x.ctx.originMachine=x.ctx.device, x=>x.ctx.active={versions:[]}, x=>x.ctx.operation='another',
    x=>x.facts.consent.decision='other', x=>x.facts.consent.revoked=true, x=>x.facts.consent.approved=false,
    x=>x.facts.consent.actions=[],x=>x.facts.consent.allow.pop(),x=>x.facts.consent.source='repo',
    x=>x.facts.consent.target=hash('another'), x=>x.facts.review.input=hash('another'),
    x=>x.facts.review.session=x.facts.session,x=>delete x.facts.review.evidence,x=>delete x.facts.review,
    x=>x.facts.review.result='pending',x=>x.facts.host.codex.session='other',
    x=>x.facts.session='other',x=>x.facts.account=hash('other'),x=>x.facts.turn='other',
    x=>x.facts.https.push('portable'),x=>x.facts.reader=true,x=>x.facts.scopes.push('QUERY'),
    x=>x.facts.packages.opa='D:\\unaudited\\opa.exe', x=>x.links.events=hash('other events')
  ]) {
    const item=sample('stage');
    change(item);
    assert.throws(item.project, e=>typeof e.code==='string',String(change));
  }
});
test('even newly computed input digests cannot replace required facts or grants',()=>{
  for (const [action,change] of [
    ['preflight',x=>x.facts.scopes=['INSTALL']],
    ['samples',x=>x.facts.scopes=['INSTALL']],
    ['rollback-observe',x=>x.facts.scopes.push('RESTORE')],
    ['activate',x=>x.facts.consent.activation=x.facts.consent.decision],
    ['activate',x=>x.facts.consent.trial=null],
    ['activate',x=>x.facts.consent.withdrawal=null],
    ['trial-open',x=>x.facts.consent.trial=null],
    ['trial-open',x=>x.facts.consent.withdrawal=null],
    ['trial-open',x=>x.links.port.expires=x.ctx.now],
    ['trial-bind',x=>x.links.port.live.epoch++],
    ['trial-bind',x=>x.links.port.session.session=x.facts.session],
    ['trial-close',x=>delete x.links.port.restored],
    ['trial-cancel',x=>x.facts.consent.withdrawal=null],
    ['activate',x=>delete x.links.port.closed],
    ['withdraw',x=>x.facts.references.push('current-consumer')],
    ['stage',x=>delete x.links.events], ['check',x=>delete x.links.samples],
    ['samples',x=>x.links.samples=hash('old')],
    ['samples',x=>x.facts.access.pending='other-op'],
    ['stage',x=>x.facts.https.push('p55')], ['stage',x=>x.facts.packages.p364='D:\\cache\\bad'],
    ['stage',x=>x.facts.packages.opa=x.ctx.control+'\\cache\\opa.exe'],
    ['stage',x=>x.facts.packages.opa='D:\\cache\\..\\private'],
    ['stage',x=>x.ctx.home='D:\\Bad\\CON'],['stage',x=>x.ctx.control='D:\\other'],
    ['stage',x=>x.ctx.publication.repositoryId=1],['stage',x=>x.ctx.publication.setup='older'],
    ['stage',x=>x.ctx.publication.tag='v'+meta.version],
    ['stage',x=>x.ctx.publication.asset='EW-'+meta.version+'-Setup-1.0.0-preview.1-win-x64.zip'],
    ['stage',x=>x.ctx.publication.originMachine=x.ctx.originMachine='0'.repeat(64)],
    ['stage',x=>x.ctx.release=x.ctx.publication.release=hash('substitute')],
    ['stage',x=>x.ctx.publication.licenses['kit/notices/F2-rights-notices.txt']=hash('substitute')],
    ['stage',x=>x.facts.host.codex.account='unknown'], ['stage',x=>x.facts.host.superpowers.version='7.0.9'],
    ['stage',x=>x.facts.access.preimage=false],['stage',x=>x.facts.authorized=false],
    ['stage',x=>x.facts.stopped=true],['stage',x=>x.facts.leases=['in-use']],
    ['stage',x=>x.facts.windows.short=0],['stage',x=>x.facts.windows.week=1.5],
    ['stage',x=>x.facts.windows.Week=12],
    ['stage',x=>x.facts.expires='2026-12-29T01:00:00.000001Z'],
    ['stage',x=>x.facts.windows={}],['stage',x=>x.facts.observedAt=x.facts.expires],
    ['stage',x=>x.facts.expires=x.ctx.now],['stage',x=>x.facts.expires='2030-02-30T00:00:00Z'],
    ['stage',x=>x.facts.host.observedAt='2026-12-29T00:49:59.999999Z'],
    ['stage',x=>x.facts.budgetControls={pending:false,hardLimitReached:false,rule:{enabled:true,percent:1,compare:'LE'}}],
    ['stage',x=>x.facts.budgetControls={pending:true,hardLimitReached:false,rule:{enabled:false}}],
    ['stage',x=>x.facts.budgetControls={pending:false,hardLimitReached:true,rule:{enabled:false}}]
  ]) {
    const item=sample(action); change(item);
    assert.throws(()=>{item.authorize(); item.audit(); item.project();},e=>typeof e.code==='string',
      action+' '+String(change));
  }
});
test('upgrade and active-host refresh use the audited prior generation',()=>{
  const x=sample('activate');
  x.ctx.active={versions:[{artifactDigest:'1f08b37a9b0b1464f20b11ba40cb1049027d4e4d5a040fa9585d4c4c182d950c'}]};
  x.links.baseArchive='D:\\Media\\Previous.zip';
  x.links.history=[{path:'D:\\Old\\h',project:hash('project'),run:'old-run',root:'D:\\Project',
    accountScope:digest(x.facts.account),sha256:hash('history')}];
  x.audit(); checkProjection(x);
  x.links.history[0].accountScope=hash('other account');
  assert.throws(x.project);
  delete x.links.history;
  assert.throws(()=>{x.audit(); x.project();});
  const y=sample('check');
  y.ctx.active={versions:[{artifactDigest:y.ctx.release}]};
  Object.assign(y.links.port,{previous:hash('old links'), refresh:hash('new links')});
  y.audit(); checkProjection(y);
  y.links.port.refresh=y.links.port.previous;
  assert.throws(()=>{y.audit(); y.project();});
});
test('authorized cache, exact pending supply, explicit LT boundary and sample recovery',()=>{
  const x=sample();
  x.facts.access.pending=x.ctx.operation;
  x.facts.packages={p0:'D:\\cache\\entry',p363:'D:\\cache\\wheel'};
  x.facts.reader=true;
  x.facts.https=['portable','npm.bmad','npm.omx','npm.bunWindows','npm.codex',
    'npm.codexWindows','git.reader','git.archive','git.sdk','opa'];
  x.facts.budgetControls={pending:false,hardLimitReached:false,rule:{enabled:true,percent:1,compare:'LT'}};
  x.authorize(); x.audit();
  assert.deepEqual(checkProjection(x).owner.budgetControls,x.facts.budgetControls);
  const r=sample('recover');
  delete r.links.samples; delete r.links.events;
  const valid='e4ce1ddaf09d401291cfc416ebe2aa28';
  for (const pending of [null,hash('journal')]) {
    r.links.port={sampleOperation:valid,pending};
    r.audit(); checkProjection(r);
    for (const invalid of ['pending','supply-101',valid.slice(0,-1)+'Z',valid.toUpperCase(),[valid]]) {
      r.links.port={sampleOperation:invalid,pending};
      assert.throws(()=>{r.audit(); r.project();},{code:'RECOVERY'});
    }
  }
  r.links.port={broOperation:r.ctx.operation};
  r.audit(); checkProjection(r);
});

test('the original .7 Node and Python readers consume the isolated records', {
  skip:process.platform!=='win32'?'Windows consumers only':false
},async()=>{
  const {run}=await import('../src/distribution/supply.mjs');
  const ps=read('kit/entries/Install.ps1').toString('utf8');
  const accepted=ps.match(/\[ValidateSet\(([^)]+)\)\]/)[1].replaceAll("'",'').split(',');
  assert.deepEqual(actions,accepted);
  const temp=realpathSync.native(tmpdir());
  const dir=mkdtempSync(path.join(temp,'B-'));
  const original=lstatSync(dir,{bigint:true});
  try {
    const requests=[];
    for (const [i,action] of actions.entries()) {
      const row=sample(action,path.join(dir,String(i)),Date.now());
      const {ctx}=row;
      // Deliberately absent, private media. No download, restoration or installation.
      Object.assign(ctx,{base:path.join(dir,'app'),archive:path.join(dir,'ew.zip'),dependencies:path.join(dir,'deps')});
      row.audit();
      const {owner,live,proofs}=checkProjection(row);
      const d1=path.join(ctx.control,'d1'), proofRoot=path.join(ctx.control,'proofs');
      mkdirSync(d1,{recursive:true}); mkdirSync(proofRoot);
      writeFileSync(path.join(d1,'owner.json'),canonical(owner),{flag:'wx'});
      writeFileSync(path.join(d1,'live.json'),canonical(live),{flag:'wx'});
      for (const [key,data] of proofs) writeFileSync(path.join(proofRoot,key),data,{flag:'wx'});
      const {home,archive,release,device,user,rid}=ctx;
      const q={action,home,archive,expanded:ctx.base,release,device,user,rid};
      const response=await run('preflight',q);
      assert.equal(response.state,'BLOCKED');
      for (const id of ['authority','license','observation','host/codex','host/superpowers','target','permission']) {
        assert.equal(response.items.find(t=>t.identity===id)?.state,'READY',JSON.stringify(response.items.slice(0,10)));
      }
      assert.equal(response.items.find(t=>t.identity==='release').state,'MISSING');
      if (action==='withdraw') {
        // Withdraw never enters Python. Confirm altered proofs cannot be replayed.
        writeFileSync(path.join(proofRoot,owner.review),Buffer.from('{}\n'));
        const changed=await run('preflight',q);
        assert.equal(changed.items[0].reason,'EVIDENCE');
      } else {
        requests.push({...q,supply:parseJSON(proofs.get(owner.review)).supply});
      }
    }
    const program=[
      'import sys, pathlib, unittest.mock as mock',
      'sys.path.insert(0,sys.argv[1])',
      'from distribution import install',
      'from core.decode import strict_loads',
      'for q in strict_loads(sys.stdin.buffer.read()):',
      '    home=pathlib.Path(q["home"])',
      '    ctl=home/"AppData/Local/EngineeringWorkflow/Setup"',
      '    with mock.patch.object(install.bridge_entry,"device_id",return_value=q["device"]), mock.patch.object(install.supply,"user_sid",return_value=q["user"]):',
      '        setup=install.Setup(ctl,home,q["action"],q["release"])',
      '        review=setup.review()',
      '        assert review["supply"]==q["supply"]',
      '        print(review["action"])'
    ].join('\n');
    const check=spawnSync('python',['-I','-B','-S','-X','utf8','-c',program,path.join(root,'src')],
      {cwd:dir,input:canonical(requests),encoding:'utf8',windowsHide:true,timeout:30000,
       env:{SystemRoot:process.env.SystemRoot,PATH:process.env.PATH,TEMP:dir,TMP:dir,USERPROFILE:dir,HOME:dir}});
    assert.equal(check.status,0,check.error?.message??check.stderr);
    assert.deepEqual(check.stdout.trim().split(/\r?\n/),requests.map(r=>r.action));
  } finally {
    const now=lstatSync(dir,{bigint:true});
    assert.ok(path.dirname(realpathSync.native(dir))===temp && now.isDirectory() && !now.isSymbolicLink() &&
      original.dev===now.dev && original.ino===now.ino && original.birthtimeNs===now.birthtimeNs);
    rmSync(dir,{recursive:true});
  }
});
