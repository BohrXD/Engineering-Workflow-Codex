import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {digest,canonical} from '../setup/common.mjs';
import {paths} from '../setup/machine.mjs';
import {inputs,save,put,readJournal} from '../setup/store.mjs';
import {retryInfo,verifyNoSupplyWrites,verifyRetry} from '../setup/retry.mjs';

const old='34ae3a2dab2bdaefa89644d18109dabebdacc78b';
const root=fileURLToPath(new URL('../',import.meta.url));
const pub=JSON.parse(fs.readFileSync(path.join(root,'setup/channel.json')));
const dependencies=path.join(root,'kit/EW-Dependencies');
const spec=JSON.parse(fs.readFileSync(path.join(dependencies,'supply.json')));
const groups=spec.groups.filter(g=>g.id==='git');

function make(t){
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'ew-before-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const ctx={home,...paths(home),release:pub.release,rid:pub.rid,rights:spec.rights,dependencies,
  commit:old,user:'S-1-5-21-123',device:digest('device'),identity:['1','2','3'],approval:{fixture:true},
  installed:'empty',active:null,supplied:false,staged:false,pending:null,unknown:false,outstanding:[],broState:'absent'};
 const {device,user,rid,release,rights,control}=ctx;
 const f={session:'original',account:digest('user'),authorized:true,stopped:false,reader:true,
  packages:{'git.reader':'new.exe'},https:[],streams:{},roots:{},access:{pending:null},consent:{decision:'renewed'}};
 const op='ew-'+digest([digest('original-flow'),0,'samples',digest(null),null]).slice(0,32);
 const files=new Map();
 function pin(obj){const k=digest(obj);files.set(k,canonical(obj));return k;}
 const supply={operation:op,user,session:f.session,account:f.account,device,rid,release,home,rights,
  action:'samples',access:{pending:null},scope:['READ','RESTORE'],host:{evidence:digest('host')},
  reader:true,packages:{'git.reader':'original'},license:digest('license')};
 const body={turn:'original-turn',action:'samples',session:f.session,account:f.account,artifactDigest:release,
   active:digest(null),targetMachine:device,supply:pin(supply)};
 const owner={turn:body.turn,review:pin({...body,evidence:pin(body),approval:ctx.approval})};
 const verified={owner,reviewed:{active:digest(null),consent:{decision:'before'},packages:supply.packages},
  proof:k=>files.get(k)};
 put(path.join(control,'d1/owner.json'),canonical(owner));
 put(path.join(control,'d1/live.json'),canonical({fixture:true}));
 const items=[];
 function add(identity,phase,method,observed={},denied=false){
  items.push({identity,phase,state:denied?'DENY':'READY',reason:denied?'READER':'MATCH',
   evidence:{identity,phase,method,observed,release,rid}});
 }
 const permission={operation:op,scope:supply.scope};
 add('authority','AUTHORITY','REVIEW',{...permission,sha256:owner.review});
 add('permission','AUTHORITY','SCOPE',{...permission,action:'samples'});
 add('license','AUTHORITY','PROOF',{sha256:supply.license});
 for(const [name,how] of [['observation','PROOF'],['host/codex','APPX'],['host/superpowers','SKILLS_LIST']])
  add(name,'HOST',how,{sha256:supply.host.evidence});
 add('target','TARGET','ACL',{home,device,sha256:supply.host.evidence});
 add('binding/bro','TARGET','PREIMAGE',{prior:'ABSENT',path:path.join(home,'.codex/skills/bro')});
 const slot=path.join(ctx.supply,rid.slice(0,16));
 add('transaction','TARGET','INTENT',{existing:false,pending:false,staging:false,slot,retirement:null});
 add('release','MEDIA','SHA256',{sha256:release});
 add('index','MEDIA','SHA256',{sha256:rid});
 for(const name of Object.keys(spec.modules))add('module/'+name,'MEDIA','SHA256');
 add('stream/public','MEDIA','SHA256');
 add('capacity','TARGET','STATFS');
 for(const g of spec.groups)add(g.root+'/'+g.path,'SOURCE','SHA256',g.id==='git'?
  {provider:g.id,sourceKey:g.sourceKey,error:'READER'}:{},g.id==='git');
 const s={...{release,device,user,commit:old,identity:digest(ctx.identity),session:f.session,account:f.account},
  activeImage:null,active:digest(null),flow:digest('original-flow'),order:{request:digest('original-proposal')},
  inputs:inputs(ctx),expectedInputs:inputs(ctx),performed:[op],
  engine:{request:'install',position:0,last:null,attempt:1,hold:{state:'RECONCILE'},release,
   pending:{action:'samples',operationKey:op}},
  reply:{exit:2,slot,action:'samples',operationKey:op,operation:op,release,rid,state:'BLOCKED',items}};
 return {ctx,s,f,verified};
}
function prepare(t,mutate=()=>{}){
 const {ctx,s,f,verified}=make(t);
 mutate(s);
 save(ctx,s,null);
 ctx.commit='d'.repeat(40);
 const confirm={...retryInfo(ctx,s),source:'app.userMessage',decision:'allow-retry'};
 return {ctx,s,f,confirm,call:(a=ctx,b=f,c=confirm)=>verifyRetry(a,s,b,c,verified)};
}
test('only the complete Git source refusal can request a reviewed same-number retry',t=>{
 const {ctx,s,f,confirm,call}=prepare(t);
 assert.equal(call().sources.length,groups.length);
 assert.equal(call().operation,s.engine.pending.operationKey);
 for(const value of [{receipt:digest('changed')},{flow:digest('other-flow')},{operation:'different'}])
  assert.throws(()=>call(ctx,f,{...confirm,...value}),/RETRY_CONFIRMATION/);
 for(const value of [{account:digest('other')},{session:'other'},{reader:false},{stopped:true}])
  assert.throws(()=>call(ctx,{...f,...value}),/RETRY_OWNER/);
 assert.deepEqual(readJournal(ctx),s);
 assert(!fs.existsSync(ctx.supply));
});
test('lost, mixed, successful and physical-write reports cannot be retried',t=>{
 for(const mutate of [
  s=>{s.flow=digest('wrong-flow');},s=>{delete s.reply;},s=>{s.reply.exit=0;},s=>{s.engine.attempt=2;},
  s=>{s.reply.items.pop();},s=>{s.reply.items.push(s.reply.items[0]);},
  s=>{s.reply.items.find(row=>row.state==='DENY').reason='CHANGED';},
  s=>{s.reply.items.find(row=>row.identity==='transaction').evidence.observed.pending=true;},
  s=>{s.reply.items[0].evidence.release=digest('other');},
  s=>{s.reply.items.push({phase:'RESULT',identity:'restore',state:'READY'});}
 ])assert.throws(()=>prepare(t,mutate).call());
});
test('current evidence, physical state and original journal are rechecked, even on an apparently empty install',t=>{
 const {ctx,s,call}=prepare(t);
 for(const key of ['supplied','staged','unknown','pending'])assert.throws(()=>call({...ctx,[key]:true}));
 for(const name of ['a1','p1','supply']){
  const {ctx:c}=prepare(t);
  put(path.join(c[name],'unsettled'),canonical({}));
  assert.throws(()=>verifyNoSupplyWrites(c),/RETRY_SIDE_EFFECT/);
 }
 put(path.join(ctx.control,'setup.db'),Buffer.from('ledger'));
 assert.throws(()=>call(),/RETRY_SIDE_EFFECT/);
 assert.deepEqual(readJournal(ctx),s);
});
