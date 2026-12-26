import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {sha,digest,parseJSON} from '../setup/common.mjs';
import {begin} from '../setup/engine.mjs';
import {readRelease,measureTree} from '../setup/resolve.mjs';
import {load,locked,read,put} from '../setup/store.mjs';
import {drive,sourceContext} from '../setup/runner.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
test('no source inference or automatic prerelease opt-in',()=>{
 const c=readRelease(root);
 const pin={repository:c.repository,repositoryId:c.repositoryId,tag:c.tag,
  commit:'b'.repeat(40),tree:measureTree(root),sha256:'a'.repeat(64),size:10};
 const source={pin,observed:pin,channel:'preview',offline:true};
 assert.throws(()=>sourceContext(root,{}),/WAIT_SOURCE/);
 assert.throws(()=>sourceContext(root,{source}),/WAIT_CHANNEL/);
 const selection={source:'app.userMessage',decision:'pick-preview',tag:pin.tag};
 const out=sourceContext(root,{source,selection});
 assert.equal(out.publication.rights,parseJSON(fs.readFileSync(path.join(root,'kit/entries/release.json'))).supply.rights);
 assert.throws(()=>sourceContext(root,{source:{...source,channel:'stable'},selection}),/WAIT_CHANNEL/);
});
function local(t) {
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'ew-flow-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const control=path.join(home,'AppData/Local/EngineeringWorkflow/Setup');
 const ctx={home,control,installed:'empty',desktop:true,issues:[],active:null,release:'b'.repeat(64),
   identity:['1','2','3'],user:'S-1-5-21-101',device:'d'.repeat(64),commit:'1'.repeat(40)};
 return ctx;
}
test('absent host, plan, stop and status cause no user writes',t=>{
 const c=local(t);
 assert.equal(drive(c,'install',{}).state,'WAIT_HOST');
 assert.equal(drive(c,'status',{}).installed,'empty');
 assert.equal(drive(c,'plan',{}).state,'PLAN');
 assert.equal(drive(c,'install',{facts:{stopped:true}}).state,'STOPPED');
 assert.equal(fs.existsSync(c.control),false);
});
test('single writer, no foreign files or unexpected replacement',t=>{
 const c=local(t);
 assert.equal(load(c),null);
 locked(c,()=>{
  assert.throws(()=>locked(c,()=>assert.fail()),/BUSY/);
  const f=path.join(c.control,'proofs','data');
  put(f,Buffer.from('abc'));
  assert.throws(()=>put(f,Buffer.from('def')),/CONFLICT/);
  put(f,Buffer.from('def'),sha(Buffer.from('abc')));
  fs.linkSync(f,path.join(c.home,'copy'));
  assert.throws(()=>read(f),/FILE/);
 });
 fs.writeFileSync(path.join(c.control,'STOP'),'');
 assert.throws(()=>locked(c,()=>assert.fail()),/STOP/);
});

function ready(c){
 const publication=readRelease(root);
 const doc=parseJSON(fs.readFileSync(path.join(root,'kit/entries/release.json')));
 Object.assign(c,{release:publication.release,publication,originMachine:publication.originMachine,
  doc,approval:parseJSON(fs.readFileSync(path.join(root,'kit/approval.json'))),
  rid:doc.supply.rid,rights:doc.supply.rights,now:'2026-01-01T02:00:03Z',reserve:900<<20,
  archive:'D:\\Example\\ew.zip',base:'D:\\Example\\media',dependencies:'D:\\Example\\dependencies'});
 const session='new-parent',account=digest('sample-account');
 return {session,account,turn:'initial',expires:'2026-01-01T04:00:00Z',observedAt:c.now,windows:{week:2},
  hostFingerprint:digest('host'),host:{observedAt:c.now,codex:{name:'OpenAI.Codex',architecture:'x64',
   signature:'Store',server:'app/resources/codex.exe',session,account},
   superpowers:{enabled:true,version:'7.1.0',pluginId:'superpowers@openai-curated-remote',
    remoteId:'plugins~Plugin_60aea7460bd4819199fd97a9553a5e12'}},
  capabilities:Object.fromEntries('accountBinding events projectTrial userOrigin singleController detach freshSession team browser'.split(' ').map(k=>[k,true])),
  stopped:false,authorized:true,leases:[],references:[],scopes:['READ','INSTALL','SAMPLES','TRIAL','RESTORE'],
  access:{target:true,bro:true,preimage:true,pending:null},reader:true,https:['portable'],packages:{},roots:{},streams:{},
  consent:{source:'app.userMessage',actions:['samples','stage'],decision:'install',trial:'trial',withdrawal:'withdraw',
   activation:null,allow:['bundle','public','external','opa','host'],approved:true,revoked:false}};
}
function grant(c,f){
 const decision=drive(c,'install',{facts:f});
 assert.equal(decision.state,'WAIT_CONSENT');
 f.consent.target=decision.target;
 const q=drive(c,'install',{facts:f});
 assert.equal(q.state,'WAIT_REVIEW');
 assert.equal(fs.existsSync(c.control),false);
 const record={session:'other',turn:'review',status:'completed',result:'PASS',input:q.input,hostFingerprint:q.hostFingerprint};
 const {hostFingerprint,...row}=record;
 f.review={...row,source:'app.read_thread',evidence:digest(record)};
 return {facts:f,operation:q.operation,reviewRecord:record};
}
test('bounded observations, review receipt, lost result and restart',t=>{
 const c=local(t),f=ready(c),input=grant(c,f);
 let calls=0;
 const io={inspect:()=>c,invoke:()=>{calls++;throw Error('lost result');}};
 assert.throws(()=>drive(c,'install',{...input,reviewRecord:{...input.reviewRecord,turn:'forged'}},io),/REVIEW_RECORD/);
 assert.equal(drive(c,'install',{...input,facts:{...f,stopped:true}},io).state,'STOPPED');
 assert.equal(fs.existsSync(c.control),false);
 const answer=drive(c,'install',input,io);
 assert.equal(answer.state,'RECONCILE',JSON.stringify(answer));
 assert.equal(calls,1);
 assert.equal(drive(c,'resume',{...input,flow:answer.flow},io).state,'RECONCILE');
 assert.throws(()=>drive(c,'resume',{...input,flow:answer.flow,facts:{...f,account:digest('different')}},io),/OWNER_CHANGED/);
 assert.equal(calls,1);
 assert.equal(drive(c,'status',{}).operation,input.operation);
});

import {canonical} from '../setup/common.mjs';
import {consentTarget} from '../setup/evidence.mjs';
import {paths} from '../setup/machine.mjs';
import {DatabaseSync} from 'node:sqlite';
import {save,inputs} from '../setup/store.mjs';
import {intent} from '../setup/engine.mjs';

test('an intervening writer cannot be silently adopted',t=>{
 const c=local(t),f=ready(c),input=grant(c,f);
 const pathToOwner=path.join(c.control,'d1/owner.json'),other=canonical({session:'earlier'});
 put(pathToOwner,other);
 let calls=0;
 assert.throws(()=>drive(c,'install',input,{inspect:()=>c,invoke:()=>{calls++;}}),/FOREIGN_INPUTS/);
 assert.equal(calls,0);
 assert.equal(load(c),null);
 assert.deepEqual(read(pathToOwner),other);
});
function configure(c,f){
 Object.assign(c,paths(c.home));
 f.consent.actions.push('withdraw','recover');
 f.consent.target=digest(consentTarget(c,f));
}
test('withdrawal and resumable supply keep their original operation and account',t=>{
 const c=local(t),f=ready(c);
 configure(c,f);
 const tag=c.rid.slice(0,16),slot=path.join(c.supply,tag);
 const source={rid:c.rid,release:c.release,device:c.device,user:c.user,owner:digest(f.account)};
 const operation='ew-'+'1'.repeat(32);
 const marker={...source,operation,schema:'EW.Slot/1',rights:c.rights};
 put(path.join(slot,'.complete.json'),canonical(marker));
 c.supplied=true;
 const q=drive(c,'withdraw',{facts:f});assert.equal(q.operation,operation);
 assert.throws(()=>drive(c,'withdraw',{facts:f,operation:'substitute'}),/OPERATION/);
 const r=drive(c,'install',{facts:f});
 const pending=intent(begin('install',c),'samples',r.operation);
 const s={engine:pending,flow:r.flow,session:f.session,account:f.account,device:c.device,user:c.user,
  identity:digest(c.identity),release:c.release,commit:c.commit,active:digest(c.active),performed:[r.operation],expectedInputs:inputs(c)};
 save(c,s,null);
 c.pending='supply';c.supplied=false;
 put(path.join(c.supply,'.'+tag+'.json'),canonical({...source,operation:r.operation,schema:'EW.AcquireIntent/1',slot}));
 const resume={facts:f,flow:r.flow};
 assert.throws(()=>drive(c,'resume',resume),/SUPPLY_INTENT/);
 f.access.pending=r.operation;
 const again=drive(c,'resume',resume);
 assert.equal(again.operation,r.operation);assert.equal(again.state,'WAIT_REVIEW');
 assert.equal(drive(c,'withdraw',resume).operation,r.operation);
});
test('an interrupted switch accepts only the attested before or after image',t=>{
 const c=local(t),f=ready(c);configure(c,f);
 const s=begin('install',c);s.position=5;
 const pending=intent(s,'activate','ew-test');
 const op='a'.repeat(32),flow=digest('flow');
 const before=digest(c.active);
 save(c,{engine:pending,flow,session:f.session,account:f.account,device:c.device,user:c.user,
  identity:digest(c.identity),release:c.release,commit:c.commit,active:before,performed:['ew-test'],expectedInputs:inputs(c)},null);
 const db=new DatabaseSync(path.join(c.control,'setup.db'));
 const data={actor:f.session,account:f.account,mode:'activate',artifact:c.release,
  binding:{targetOpId:op},before:{home:c.identity,state:before}};
 db.exec('CREATE TABLE projection(domain TEXT,k TEXT,body BLOB)');
 db.prepare('INSERT INTO projection VALUES(?,?,?)').run('control',digest('installing'),canonical(data));
 db.close();
 const next={home:c.identity,versions:[{artifactDigest:c.release}]};
 put(path.join(c.a1,'transaction.json'),canonical({opId:op,phase:'switch',owner:c.identity,
  changes:[{key:'active',before:null,after:canonical(next).toString('base64')}]}));
 c.pending='transaction';
 // No original sample was supplied. Both legitimate cases reach that independent check.
 for(const active of [null,next])assert.throws(()=>drive({...c,active},'recover',{facts:f,flow}),/SAMPLE/);
 assert.throws(()=>drive({...c,active:{unrelated:true}},'recover',{facts:f,flow}),/ACTIVE_CHANGED/);
});

test('withdrawal interruption requires the same receipt and owner',t=>{
 const c=local(t),f=ready(c); configure(c,f); c.supplied=true;
 const operation='ew-'+digest('slot').slice(0,32), tag=c.rid.slice(0,16);
 const request={schema:'EW.AcquireIntent/1',rid:c.rid,release:c.release,device:c.device,
  slot:path.join(c.supply,tag),user:c.user,owner:digest(f.account),operation};
 const flow=digest('flow'),engine=intent(begin('withdraw',c),'withdraw',operation);
 save(c,{engine,flow,session:f.session,account:f.account,device:c.device,user:c.user,
   identity:digest(c.identity),release:c.release,commit:c.commit,active:digest(c.active),
   performed:[operation],expectedInputs:inputs(c)},null);
 c.pending='withdrawal';f.access.pending=operation;
 const file=path.join(c.supply,'.'+tag+'.retired.pending');
 const bytes=canonical({schema:'EW.Retire/2',request});
 put(file,bytes);
 const q=drive(c,'resume',{facts:f,flow});
 assert.equal(q.operation,operation);assert.equal(q.state,'WAIT_REVIEW');
 put(file,canonical({schema:'EW.Retire/2',request:{...request,owner:digest('other')}}),sha(bytes));
 assert.throws(()=>drive(c,'resume',{facts:f,flow}),/SUPPLY_INTENT/);
});
