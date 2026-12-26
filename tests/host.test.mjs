import test from 'node:test';
import assert from 'node:assert/strict';
import child from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {PassThrough, Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
import {fileURLToPath} from 'node:url';
import {canonical,digest,parseJSON,sha} from '../setup/common.mjs';
import {measureHost,normalizeFacts,observeHost} from '../setup/host.mjs';
import {consentTarget,projectAction,reviewTarget} from '../setup/evidence.mjs';
import {inspectReadiness,inspectDesktop} from '../setup/machine.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
const read=name=>fs.readFileSync(path.join(root,name));
const doc=parseJSON(read('kit/entries/release.json'));
const lock=parseJSON(read('src/distribution/release.lock.json'));
const meta=parseJSON(read('kit/Engineering-Workflow-1.2.0-d01.7-win-x64.release.json'));
const codex=lock.components.find(c=>c.id==='codex');
const sp=lock.components.find(c=>c.id==='superpowers');
const entries=[...new Set(Object.values(lock.routes).filter(r=>r.selected==='superpowers').map(r=>r.entry))];
const plugin={enabled:true,version:'7.1.0',pluginId:sp.hostContract.pluginId,remoteId:sp.hostContract.remoteId};
const user='S-1-5-21-90-80-70-60';
const account=digest(['EW.SetupAccount/1','chatgpt','controlled-user']);
const appVersion='1.2.3.4';
const observation={account,plugin,appVersion,fingerprint:digest('host')};
const fullName='OpenAI.Codex_'+appVersion+'_x64__2p2nqsd0c76g0';
const appRoot='C:\\Program Files\\WindowsApps\\'+fullName;
const server=path.win32.join(appRoot,codex.hostContract.server);
const all=['portable','npm.bmad','npm.omx','npm.bunWindows','npm.codex','npm.codexWindows',
  'git.reader','git.archive','git.sdk','opa'];

function setup(home='D:\\Controlled') {
  const licenses={LICENSE:digest('terms'),'NOTICE.md':digest('notice')};
  for (const k of ['kit/notices/F2-rights-notices.txt','kit/notices/F2-rights-pdf-notices.txt',
    'src/docs/许可.md','kit/entries/licenses.json']) licenses[k]=sha(read(k));
  const {rid,rights}=doc.supply;
  const release=meta.artifactDigest,originMachine=digest('origin');
  const publication={repository:'BohrXD/Engineering-Workflow-Codex',repositoryId:1512546798,
    runtime:meta.version,setup:'1.0.0-preview.3',tag:'v'+meta.version+'.setup.3',channel:'preview',
    release,rid,rights,source:meta.source.commit,approval:meta.approval,originMachine,licenses,
    asset:'EW-1.2.0-d01.7-Setup-1.0.0-preview.3-win-x64.zip'};
  const ctx={lock:structuredClone(lock),doc,user,home,desktop:true,appVersion,issues:[],active:null,
    now:'2026-12-26T08:01:00Z',base:path.join(root,'src'),control:path.win32.join(home,'AppData/Local/EngineeringWorkflow/Setup'),
    approval:parseJSON(read('kit/approval.json')),release,rid,rights,originMachine,publication,
    operation:'ew-'+digest('op').slice(0,32),archive:'D:\\Media\\EW.zip',dependencies:'D:\\Media\\EW-Dependencies',
    device:digest('device'),commit:digest('commit').slice(0,40),reserve:900<<20};
  const input={session:'parent',turn:'instruction',observedAt:'2026-12-26T08:00:00Z',
    expires:'2026-12-26T09:00:00Z',windows:{week:1},authorized:true,stopped:false,leases:[],
    scopes:['INSTALL','SAMPLES'],access:{target:true,bro:true,preimage:true,pending:null},references:[],
    capabilities:{accountBinding:true,events:true,projectTrial:true,userOrigin:true,singleController:true,
      detach:true,freshSession:true,team:true,browser:true},reader:true};
  return {ctx,input};
}

test('keeps the approved observation instant across review and .7 projection',()=>{
  const {ctx,input}=setup();
  input.https='all';
  const f=normalizeFacts(ctx,input,observation);
  assert.equal(f.account,account);
  assert.equal(f.hostFingerprint,observation.fingerprint);
  assert.equal(f.host.observedAt,input.observedAt);
  assert.deepEqual(f.https,all);
  assert.deepEqual(f.capabilities,input.capabilities);
  assert.equal(f.consent,undefined);
  assert.equal(f.review,undefined);
  assert.deepEqual(inspectReadiness(ctx,f),[]);
  input.consent={source:'app.userMessage',decision:'m1',actions:['samples'],allow:['bundle','public','external','opa','host'],
    trial:null,withdrawal:null,activation:null,approved:true,revoked:false};
  input.consent.target=digest(consentTarget(ctx,{...f,consent:input.consent}));
  const first=normalizeFacts(ctx,input,observation);
  const request=reviewTarget(ctx,'samples',first);
  input.review={session:'reviewer',turn:'review',status:'completed',result:'PASS',source:'app.read_thread',
    input:digest(request),evidence:digest('independent-review')};
  const fresh={...ctx,now:'2026-12-26T08:02:00Z'};
  const again=normalizeFacts(fresh,input,observation);
  assert.deepEqual(reviewTarget(fresh,'samples',again),request);
  assert.equal(projectAction(fresh,'samples',again).owner.approved,true);
  assert.equal(input.host,undefined);
});

test('offline, subset and full network grants stay distinct; missing facts never become approvals',()=>{
  const {ctx,input}=setup();
  const f=normalizeFacts(ctx,input,observation);
  assert.deepEqual(f.https,[]);
  assert.deepEqual([f.roots,f.packages,f.streams],[{},{},{}]);
  assert.deepEqual(normalizeFacts(ctx,{...input,https:['opa']},observation).https,['opa']);
  for(const https of [true,'yes',['p55'],['portable','portable'],['npm.playwright'],null])
    assert.throws(()=>normalizeFacts(ctx,{...input,https},observation),{code:'SOURCE_SCOPE'});
  for(const key of ['session','turn','observedAt','reader','access','references','leases','windows','authorized','stopped','expires','scopes']){
    const copy={...input};
    delete copy[key];
    assert.throws(()=>normalizeFacts(ctx,copy,observation),e=>Boolean(e.code),key);
  }
  assert.throws(()=>normalizeFacts(ctx,{...input,capabilities:{}},observation),{code:'ACCOUNT_BINDING'});
  assert.throws(()=>normalizeFacts(ctx,{...input,account:digest('old')},observation),{code:'ACCOUNT_CHANGED'});
  assert.throws(()=>normalizeFacts(ctx,{...input,hostFingerprint:digest('other')},observation),{code:'HOST_CHANGED'});
  assert.throws(()=>normalizeFacts(ctx,{...input,host:{...f.host,observedAt:ctx.now}},observation),{code:'HOST_CHANGED'});
  assert.throws(()=>normalizeFacts(ctx,{...input,https:'all'},{...observation,appVersion:'2.0.0.0'}),{code:'APP_CHANGED'});
  assert.throws(()=>normalizeFacts(ctx,{...input,https:'all'},{...observation,plugin:{...plugin,enabled:false}}),{code:'PLUGIN_DISABLED'});
  assert.throws(()=>normalizeFacts({...ctx,rights:digest('changed')},{...input,https:'all'},observation),{code:'RIGHTS'});
  ctx.lock.routes.auto.selected='substitute';
  assert.throws(()=>normalizeFacts(ctx,input,observation),{code:'LOCK'});
});

// Only process boundaries are replaced. No real App, account, CLI, credential or service is opened.
function harness(t) {
  const temp=fs.realpathSync.native(tmpdir());
  const home=fs.mkdtempSync(path.join(temp,'E-host-'));
  const saved=fs.lstatSync(home,{bigint:true});
  t.after(()=>{
    const now=fs.lstatSync(home,{bigint:true});
    assert.ok(path.dirname(fs.realpathSync.native(home))===temp && now.isDirectory() &&
      !now.isSymbolicLink() && now.dev===saved.dev && now.ino===saved.ino && now.birthtimeNs===saved.birthtimeNs);
    fs.rmSync(home,{recursive:true});
  });
  const {ctx}=setup(home);
  const cache=path.join(home,'.codex/plugins/cache/openai-curated-remote/superpowers');
  const root=path.join(cache,plugin.version);
  const put=(file,data)=>{
    fs.mkdirSync(path.dirname(file),{recursive:true});
    fs.writeFileSync(file,data,{flag:'wx'});
  };
  put(path.join(cache,'.codex-remote-plugin-install.json'),canonical({schema_version:1,remote_plugin_id:plugin.remoteId}));
  put(path.join(root,'.codex-plugin/plugin.json'),canonical({name:sp.id,version:plugin.version,repository:sp.source,skills:'./skills/'}));
  const rows=entries.map(name=>{
    const file=path.join(root,'skills',name,'SKILL.md');
    put(file,'---\nname: '+name+'\n---\n');
    return {name:'superpowers:'+name,scope:'user',enabled:true,path:file,pluginId:plugin.pluginId};
  });
  const snapshot={name:'OpenAI.Codex',family:codex.family,fullName,root:appRoot,
    entry:'app/Codex.exe',architecture:'x64',signature:'Store',status:'Ok',version:appVersion,
    home,user,publisher:codex.publisher,files:{'app/Codex.exe':digest('desktop'),
      'app/resources/codex.exe':digest('server'),'AppxManifest.xml':digest('manifest')}};
  const logged={userId:'controlled-user',account:{type:'chatgpt',email:'never-return@example.invalid'}};
  const state={snapshot,rows,account:logged,requests:[],starts:0,reads:0,closed:0};
  t.mock.method(child,'spawnSync',(exe,args,options)=>{
    assert.ok(exe.toLowerCase().endsWith('\\windowspowershell\\v1.0\\powershell.exe'));
    assert.ok(args.includes('-NoProfile') && args.at(-1).endsWith('host.ps1'));
    assert.ok(options.windowsHide);
    return {status:state.probeCode?2:0,stdout:canonical(state.probeCode?{code:state.probeCode}:state.snapshot),stderr:Buffer.alloc(0)};
  });
  t.mock.method(child,'spawn',(exe,args,options)=>{
    assert.equal(exe,server);
    assert.deepEqual(args,['app-server','--stdio']);
    assert.equal(options.cwd,path.win32.dirname(exe));
    assert.ok(!('OPENAI_API_KEY' in options.env) && !('CODEX_HOME' in options.env));
    state.starts++;
    let reads=0,skillReads=0;
    const proc=new EventEmitter();
    proc.stdout=new PassThrough();
    proc.exitCode=null;
    function finish(){
      if(proc.exitCode===null){
        state.closed++;proc.exitCode=state.exitCode??0;proc.stdout.end();
        queueMicrotask(()=>{proc.emit('exit',proc.exitCode);proc.emit('close',proc.exitCode);});
      }
    }
    proc.kill=finish;
    proc.stdin=new Writable({
      write(chunk,_,done){
        const request=parseJSON(chunk);
        const {method,id,params}=request;
        state.requests.push(request);
        let result;
        if(method==='initialized') {done();return;}
        if(method==='initialize') result={};
        else if(method==='account/read'){
          assert.deepEqual(params,{refreshToken:false});
          state.reads++;
          if(++reads===2 && state.changed) state.snapshot.files['app/Codex.exe']=digest('changed');
          result=reads===2 && state.switched ? {...state.account,userId:'another'} : state.account;
        } else {
          assert.equal(method,'skills/list');
          assert.deepEqual(params,{cwds:[options.cwd],forceReload:true});
          const skills=state.inventory?.[skillReads++]??state.rows;
          result={data:[{cwd:options.cwd,skills}]};
        }
        proc.stdout.write(canonical({id,result}));
        done();
      },final(done){finish();done();}
    });
    return proc;
  });
  return {ctx,state};
}

test('measures all locked skills and only the anonymized account, rechecks after query',async t=>{
  const {ctx,state}=harness(t);
  const out=await measureHost(ctx);
  assert.equal(out.account,account);
  assert.equal(out.appVersion,appVersion);
  assert.deepEqual(out.plugin,plugin);
  assert.match(out.fingerprint,/^[a-f0-9]{64}$/);
  assert.doesNotMatch(JSON.stringify(out),/controlled-user|never-return/);
  assert.equal(state.rows.length,15);
  assert.deepEqual(state.requests.map(r=>r.method),['initialize','initialized','account/read','skills/list','account/read']);
  assert.equal(state.closed,1);
  assert.equal(child.spawnSync.mock.callCount(),2);
  assert.throws(()=>observeHost({...ctx,desktop:false}),{code:'APP_NOT_RUNNING'});
});

test('fails closed on sign-out, identity change, wrong package or unsupported account',async t=>{
  const {ctx,state}=harness(t);
  state.account={account:null};
  await assert.rejects(measureHost(ctx),{code:'ACCOUNT_LOGIN_REQUIRED'});
  state.account={account:{type:'chatgpt',email:'never-return@example.invalid'}};
  await assert.rejects(measureHost(ctx),{code:'ACCOUNT_ID_UNAVAILABLE'});
  state.account={userId:'controlled-user',account:{type:'apiKey'}};
  await assert.rejects(measureHost(ctx),{code:'ACCOUNT_ID_UNAVAILABLE'});
  state.account.account.type='chatgpt';
  state.switched=true;
  await assert.rejects(measureHost(ctx),{code:'ACCOUNT_CHANGED'});
  assert.equal(state.closed,state.starts);
  state.snapshot.fullName='another';
  await assert.rejects(measureHost(ctx),{code:'APP_IDENTITY'});
  assert.equal(state.starts,4);
});

test('rejects a disabled, ambiguous, missing, relocated or altered plugin entry',async t=>{
  const {ctx,state}=harness(t);
  state.rows[0].enabled=false;
  await assert.rejects(measureHost(ctx),{code:'PLUGIN_DISABLED'});
  state.rows[0].enabled=true;
  state.rows.push(state.rows[0]);
  await assert.rejects(measureHost(ctx),{code:'PLUGIN_CONFLICT'});
  state.rows.pop();
  const removed=state.rows.pop();
  await assert.rejects(measureHost(ctx),{code:'PLUGIN_MISSING'});
  state.rows.push({...removed,path:state.rows[0].path});
  await assert.rejects(measureHost(ctx),{code:'PLUGIN_IDENTITY'});
  state.rows.pop();state.rows.push(removed);
  fs.writeFileSync(removed.path,'---\nname: wrong\n---\n');
  await assert.rejects(measureHost(ctx),{code:'PLUGIN_IDENTITY'});
  assert.equal(state.closed,state.starts);
});

test('detects changed Store bytes and rejects abnormal process exit even after complete replies',async t=>{
  const {ctx,state}=harness(t);
  state.changed=true;
  await assert.rejects(measureHost(ctx),{code:'APP_CHANGED'});
  state.changed=false;
  state.exitCode=1;
  await assert.rejects(measureHost(ctx),{code:'HOST_EXIT'});
  assert.equal(state.closed,state.starts);
});

// Execute a copy with only OS user discovery substituted. Actual directory IDs,
// the existing-object mutex, first byte lock, preimages and replace stay native.
test('P1 trial refresh respects both .7 locks, paths and all five source files', {
  skip:process.platform!=='win32'?'Windows lock contract':false
},async t=>{
  const {commitTrialLive}=await import('../setup/host.mjs');
  assert.equal(typeof commitTrialLive,'function');
  const {readIdentity}=await import('../setup/machine.mjs');
  const {spawn}=child;
  const temp=fs.realpathSync.native(tmpdir());
  const lab=fs.mkdtempSync(path.join(temp,'E-host2-'));
  const saved=fs.lstatSync(lab,{bigint:true});
  t.after(()=>{
    const now=fs.lstatSync(lab,{bigint:true});
    assert.ok(path.dirname(fs.realpathSync.native(lab))===temp && now.isDirectory() && !now.isSymbolicLink() &&
      now.ino===saved.ino && now.dev===saved.dev && now.birthtimeNs===saved.birthtimeNs);
    fs.rmSync(lab,{recursive:true});
  });
  const home=path.join(lab,'h'), projectPath=path.join(home,'project');
  const ew=path.join(home,'AppData/Local/EngineeringWorkflow');
  const p1=path.join(ew,'P1'), ctl=path.join(ew,'Setup');
  for(const d of [p1,path.join(ctl,'d1'),projectPath])fs.mkdirSync(d,{recursive:true});
  const identity=readIdentity(home),project=digest(readIdentity(projectPath));
  const ctx={home,user,identity,release:meta.artifactDigest};
  const stage={artifactDigest:ctx.release};
  const expires=new Date(Date.now()+3600000).toISOString();
  const trial={schema:'EW12.Trial/1',home:identity,project,path:projectPath,stageDigest:digest(stage),
    epoch:2,accountScope:digest(account),expires,stage};
  const session={source:'app.trial',session:'trial',turn:'first',trusted:true,single:true,
    project,accountScope:trial.accountScope,epoch:trial.epoch,trial:digest(trial),expires};
  const live={source:'app.get_usage_limits',session:session.session,account,authorized:true,stopped:false,
    single:true,trusted:true,windows:{week:9},epoch:trial.epoch,binding:digest(session),
    observedAt:new Date(Date.now()-30000).toISOString()};
  const next={...live,windows:{week:8},observedAt:new Date().toISOString()};
  const paths={trial:path.join(p1,'trial.json'),session:path.join(p1,'trial-session.json'),
    live:path.join(p1,'trial-live.json'),registry:path.join(p1,'routes.db'),
    stage:path.join(ctl,'stage-'+ctx.release+'.json')};
  const before={};
  for(const [k,raw] of Object.entries({trial,session,live,registry:{test:true},stage})){
    fs.writeFileSync(paths[k],canonical(raw),{flag:'wx'}); before[k]=digest(raw);
  }
  const value={project,path:projectPath,before,next};
  const script=read('setup/host.ps1').toString('utf8');
  const simulated=script.replace(/function Get-EwTrialProfile \{[^]*?\n\}/,
    "function Get-EwTrialProfile {\n return @{home=$env:USERPROFILE;user='"+user+"';local=$env:LOCALAPPDATA}\n}");
  assert.notEqual(script,simulated);
  const copy=path.join(lab,'host.ps1');
  fs.writeFileSync(copy,simulated,{flag:'wx'});
  const native=child.spawnSync;
  t.mock.method(child,'spawnSync',(exe,args,opts)=>{
    assert.equal(args.at(-1),'-TrialLive');
    assert.equal(args.at(-2),path.join(root,'setup/host.ps1'));
    const env={...opts.env,USERPROFILE:home,LOCALAPPDATA:path.join(home,'AppData/Local'),
      APPDATA:path.join(home,'AppData/Roaming'),TEMP:lab,TMP:lab};
    return native(exe,[...args.slice(0,-2),copy,'-TrialLive'],{...opts,env,cwd:lab});
  });
  const attempt=()=>commitTrialLive(ctx,value);
  const unchanged=()=>assert.deepEqual(fs.readFileSync(paths.live),canonical(live));
  const controls=path.join(p1,'controls',project.slice(0,16));
  const lock=path.join(controls,'controller.lock');

  async function held(which,check) {
    const code=[
      'import ctypes,msvcrt,pathlib,sys',
      'home=pathlib.Path(sys.argv[1])',
      'if sys.argv[2]=="host":',
      '    st=home.stat(); api=ctypes.WinDLL("kernel32",use_last_error=True)',
      '    api.CreateMutexW.restype=ctypes.c_void_p',
      '    h=api.CreateMutexW(None,False,"Global\\\\EngineeringWorkflow-%x-%x"%(st.st_dev,st.st_ino))',
      '    assert h and ctypes.get_last_error()!=183',
      'else:',
      '    file=open(sys.argv[3],"a+b"); file.seek(0); msvcrt.locking(file.fileno(),msvcrt.LK_NBLCK,1)',
      'print("held",flush=True);sys.stdin.buffer.read(1)'
    ].join('\n');
    const proc=spawn('python',['-I','-B','-S','-c',code,home,which,lock],{cwd:lab,windowsHide:true});
    const closed=new Promise((resolve,reject)=>{proc.once('error',reject);proc.once('close',resolve);});
    try {
      const state=await Promise.race([closed,new Promise(r=>proc.stdout.once('data',d=>r(d.toString().trim())))]);
      assert.equal(state,'held');check();unchanged();
    } finally {proc.stdin.end();await closed;}
  }
  await held('host',()=>assert.throws(attempt,{code:'TRIAL_BUSY'}));
  assert.ok(!fs.existsSync(controls));
  const stop=path.join(ctl,'STOP');
  fs.writeFileSync(stop,'',{flag:'wx'});
  assert.throws(attempt,{code:'STOPPED'});unchanged();fs.unlinkSync(stop);
  const pending=path.join(p1,'transaction.json');
  fs.writeFileSync(pending,'{}',{flag:'wx'});
  assert.throws(attempt,{code:'TRIAL_PENDING'});unchanged();fs.unlinkSync(pending);
  assert.throws(()=>commitTrialLive({...ctx,user:'S-1-5-21-777'},value),{code:'TRIAL_USER'});
  assert.throws(()=>commitTrialLive({...ctx,identity:[identity[0],identity[1],'1']},value),{code:'TRIAL_IDENTITY'});
  const moved=projectPath+'-moved';
  fs.renameSync(projectPath,moved);fs.mkdirSync(projectPath);
  assert.throws(attempt,{code:'TRIAL_PROJECT'});unchanged();
  fs.rmdirSync(projectPath);fs.renameSync(moved,projectPath);
  for(const k of Object.keys(before)){
    assert.throws(()=>commitTrialLive(ctx,{...value,before:{...before,[k]:digest('stale')}}));
    unchanged();
  }
  for(const change of [{stopped:true},{authorized:false},{binding:digest('other')},{epoch:99},
    {account:digest('other')},{session:'other'},{windows:{week:0}}]){
    assert.throws(()=>commitTrialLive(ctx,{...value,next:{...next,...change}}));unchanged();
  }
  assert.equal(attempt(),digest(next));
  assert.ok(!fs.existsSync(controls));
  assert.deepEqual(fs.readFileSync(paths.live),canonical(next));
  assert.throws(attempt);
  fs.writeFileSync(paths.live,canonical(live));
  fs.mkdirSync(controls,{recursive:true});fs.writeFileSync(lock,'',{flag:'wx'});
  await held('project',()=>assert.throws(attempt,{code:'TRIAL_BUSY'}));
  const runStop=path.join(controls,'runs',digest([session.session,session.turn]).slice(0,16),'STOP');
  fs.mkdirSync(path.dirname(runStop),{recursive:true});fs.writeFileSync(runStop,'',{flag:'wx'});
  assert.throws(attempt,{code:'STOPPED'});unchanged();fs.unlinkSync(runStop);
  assert.equal(attempt(),digest(next));
  assert.deepEqual(fs.readFileSync(paths.live),canonical(next));
  assert.equal(fs.statSync(lock).size,0);
  for(const [k,file] of Object.entries(paths)) if(k!=='live')assert.equal(sha(fs.readFileSync(file)),before[k]);
  assert.deepEqual(fs.readdirSync(p1).sort(),['controls','routes.db','trial-live.json','trial-session.json','trial.json']);
});

test('the registered desktop entry, not the App Server basename, identifies the live UI',async t=>{
  const {ctx,state}=harness(t);
  const s=state.snapshot;
  const desktop=s.files[s.entry];
  const original=await measureHost(ctx);
  function setEntry(entry){
    delete s.files[s.entry];
    s.entry=entry;
    s.files[entry]=desktop;
  }
  setEntry('app/ChatGPT.exe');
  const detected=inspectDesktop(ctx,codex);
  assert.equal(detected.desktop,true);
  assert.equal(detected.appVersion,appVersion);
  const current=await measureHost({...ctx,...detected});
  assert.notEqual(current.fingerprint,original.fingerprint);
  assert.equal(current.account,original.account);
  setEntry('app/Alternate Desktop.exe');
  const starts=state.starts;
  await assert.rejects(measureHost({...ctx,...detected}),{code:'APP_CHANGED'});
  assert.equal(state.starts,starts);
  assert.equal((await measureHost(ctx)).appVersion,ctx.appVersion);
  for(const path of ['app/resources/codex.exe','app/sub/ChatGPT.exe','app/../ChatGPT.exe',
                    'C:/app/ChatGPT.exe','app/other.dll','app/ChatGPT.exe:other','app/ChatGPT.exe\n']){
    const files={...s.files},entry=s.entry;
    setEntry(path);
    const calls=state.starts;
    await assert.rejects(measureHost(ctx),{code:'APP_IDENTITY'});
    assert.equal(state.starts,calls);
    Object.assign(s,{files,entry});
  }
  setEntry('app/ChatGPT.exe');
  for(const field of ['publisher','signature','family','root','user','home','status']){
    const originalValue=s[field];s[field]='not-the-registered-package';
    await assert.rejects(measureHost(ctx),{code:'APP_IDENTITY'});
    s[field]=originalValue;
  }
  delete s.files[s.entry];
  await assert.rejects(measureHost(ctx),{code:'APP_IDENTITY'});
});

test('reports the locked runtime system directory and AppX install layout without querying the account',async t=>{
  const {ctx,state}=harness(t);
  const old=process.env.SystemRoot;
  t.after(()=>{if(old===undefined)delete process.env.SystemRoot;else process.env.SystemRoot=old;});
  process.env.SystemRoot='D:\\Windows';
  assert.equal(inspectDesktop(ctx,codex).desktopError,'APP_SYSTEM_LAYOUT');
  process.env.SystemRoot='c:\\WINDOWS';
  const original=state.snapshot.root;
  state.snapshot.root='D:\\WindowsApps\\'+fullName;
  assert.equal(inspectDesktop(ctx,codex).desktopError,'APP_INSTALL_LAYOUT');
  state.snapshot.root=original;
  state.probeCode='APP_GENERATION_CONFLICT';
  assert.equal(inspectDesktop(ctx,codex).desktopError,'APP_GENERATION_CONFLICT');
  assert.equal(state.starts,0);
});

test('a partial plugin inventory is advisory once the complete locked inventory passes',async t=>{
  const {ctx,state}=harness(t);
  const baseline=await measureHost(ctx);
  state.inventory=[state.rows.slice(0,1),state.rows];
  const delayed=await measureHost(ctx);
  assert.deepEqual(delayed.diagnostics,['PLUGIN_INVENTORY_DELAYED']);
  assert.deepEqual({...delayed,diagnostics:undefined},{...baseline,diagnostics:undefined});
  state.inventory=[[],state.rows];
  assert.deepEqual(await measureHost(ctx),baseline);
});


test('Store generation conflict requires a different verified package in this session',{
  skip:process.platform!=='win32'
},()=>{
  // Load one function AST from the production probe. Never execute its AppX or SID queries.
  const script=String.raw`
    $ErrorActionPreference='Stop'
    $tokens=$null
    $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($env:EW_TEST_HOST_SCRIPT,[ref]$tokens,[ref]$errors)
    if ($errors) {throw ($errors -join '; ')}
    $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Test-EwGenerationConflict'},$false)
    if (!$fn) {throw 'Missing generation probe'}
    . ([ScriptBlock]::Create($fn.Extent.Text))
    Add-Type -TypeDefinition 'public static class EwAppProcess { public static bool Matches(int id, string package, string image) { return id == 7; } }'
    function Get-Process {return $script:processes}
    function New-Fixture($Image,$Id,$Session) {
      $row=[pscustomobject]@{Path=$Image;Id=$Id;SessionId=$Session}
      $row | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
      return $row
    }
    $current='OpenAI.Codex_1.2.3.4_x64__2p2nqsd0c76g0'
    $old='OpenAI.Codex_1.2.3.3_x64__2p2nqsd0c76g0'
    $root='C:\Program Files\WindowsApps'
    $script:processes=@(
      (New-Fixture "$root\$current\app\ChatGPT.exe" 7 3)
      (New-Fixture "$root\$old\app\ChatGPT.exe" 7 2)
      (New-Fixture "$root\$old\app\ChatGPT.exe" 8 3)
      (New-Fixture "$root\OtherApp_1.2.3.3_x64__2p2nqsd0c76g0\app\ChatGPT.exe" 7 3)
      (New-Fixture 'C:\Temp\ChatGPT.exe' 7 3)
    )
    if (Test-EwGenerationConflict $current 3) {throw 'Unrelated process was treated as a conflict'}
    $script:processes += (New-Fixture "D:\WindowsApps\$old\app\resources\codex.exe" 7 3)
    if (!(Test-EwGenerationConflict $current 3)) {throw 'Verified second generation was missed'}
    [Console]::WriteLine('PASS')
  `;
  const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
  const run=child.spawnSync(ps,['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')],{
    cwd:root,env:{...process.env,EW_TEST_HOST_SCRIPT:path.join(root,'setup/host.ps1')},
    windowsHide:true,timeout:10000,encoding:'utf8'
  });
  assert.equal(run.status,0,run.stderr);
  assert.equal(run.stdout.trim(),'PASS');
});

if(process.env.EW_TEST_STORE==='1')test('real signed Windows App entry and its separate packaged server are both live',()=>{
  const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
  const capture=child.spawnSync(ps,['-NoLogo','-NoProfile','-NonInteractive','-File',path.join(root,'setup/host.ps1')],
    {cwd:path.dirname(ps),windowsHide:true,timeout:30000,encoding:'utf8'});
  assert.equal(capture.status,0,'A running, signed Store desktop and a packaged server are required');
  const actual=JSON.parse(capture.stdout);
  assert.equal(actual.name,'OpenAI.Codex');
  assert.equal(actual.signature,'Store');
  assert.equal(actual.family,codex.family);
  assert.notEqual(actual.entry,codex.hostContract.server);
  assert.ok(Object.hasOwn(actual.files,actual.entry));
  assert.ok(Object.hasOwn(actual.files,codex.hostContract.server));
  assert.ok(Object.hasOwn(actual.files,'AppxManifest.xml'));
  const measured=inspectDesktop({user:actual.user,home:actual.home},codex);
  const {version,root:packageRoot,family,fullName,entry,files}=actual;
  assert.equal(measured.desktop,true);
  assert.equal(measured.appVersion,version);
  assert.equal(measured.desktopDigest,digest({version,root:packageRoot,family,fullName,entry,files}));
});
