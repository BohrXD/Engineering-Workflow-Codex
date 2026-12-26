import test from 'node:test';
import assert from 'node:assert/strict';
import { nextStep, begin, accept, intent, closedLoop, interpret } from '../setup/engine.mjs';
const release='b'.repeat(64), account='aa', session='t', device='c'.repeat(64);
const machine={release,account,session,device,installed:'empty',supplied:false};
const ready={authorized:true,checks:[],events:true,trialProject:true,trialSession:true,connections:true,activation:true};
function apply(s,reply,options=ready){
 const step=nextStep(s,options);
 assert.equal(step.state,'RUN',JSON.stringify(step));
 return accept(intent(s,step.action,'op1'),{...reply,action:step.action,operationKey:'op1',exit:0});
}
test('bare request, neutral chat and protected scope',()=>{
 assert.equal(interpret('给我安装EW'),'install');
 assert.equal(interpret('请安装 Engineering Workflow 并全局启用'),'install');
 for (const x of ['EW 是什么','给我安装EWA','不要安装EW','安装EW然后卸载','为什么需要安装EW？']) assert.equal(interpret(x),null,x);
 assert.equal(interpret('更新 EW'),'update');
});
test('no approval does not even ask the installer to sample',()=>{
 let s=begin('install',machine);
 assert.equal(nextStep(s,{}).state,'WAIT_HOST');
 assert.equal(nextStep(s,{...ready,stopped:true}).state,'STOPPED');
 assert.equal(nextStep(s,{...ready,checks:['TRIAL','DEVICE']}).state,'BLOCKED');
 assert.equal(nextStep(s,ready).action,'samples');
});
test('controlled complete flow, exit zero wait and no duplicate effect',()=>{
 let s=begin('install',machine);
 s=apply(s,{state:'WAIT_SKILLS',operation:'op1'});
 assert.equal(nextStep(s,ready).state,'WAIT_SKILLS');
 s=apply(s,{state:'WAIT_EVENTS',samples:'a'.repeat(64),operation:'from-setup',events:'ev'},{...ready,refreshed:true});
 assert.equal(nextStep(s,{...ready,events:false}).state,'WAIT_EVENTS');
 assert.equal(nextStep(s,ready).action,'stage');
 s=apply(s,{state:'STAGED',stageDigest:'d'.repeat(64),targetDigest:release});
 assert.equal(nextStep(s,{...ready,trialProject:false}).state,'WAIT_TRIAL_PROJECT');
 s=apply(s,{state:'OPEN',trial:'a'.repeat(64),operation:'trial',targetDigest:release,stageDigest:'d'.repeat(64)});
 s=apply(s,{state:'BOUND',trial:'a'.repeat(64),operation:'trial2',targetDigest:release,stageDigest:'d'.repeat(64)});
 assert.equal(nextStep(s,{...ready,connections:false}).state,'WAIT_TRIAL_EVIDENCE');
 s=apply(s,{state:'CLOSED',trial:'a'.repeat(64),receipt:'c'.repeat(64),targetDigest:release,stageDigest:'d'.repeat(64)});
 assert.equal(nextStep(s,{...ready,activation:false}).state,'WAIT_ACTIVATION');
 s=apply(s,{state:'ACTIVE',targetDigest:release,stageDigest:'d'.repeat(64)});
 assert.equal(nextStep(s,ready).action,'check');
 s=apply(s,{state:'ACTIVE',targetDigest:release,stageDigest:'d'.repeat(64)});
 assert.equal(nextStep(s,ready).state,'WAIT_FIRST_USE');
 assert.equal(nextStep(closedLoop(s,'f'.repeat(64)),ready).state,'VERIFIED');
});
test('unknown results never replay, wrong targets and stop',()=>{
 let s=begin('install',machine);
 let running=intent(s,'samples','s1');
 assert.equal(nextStep(running,ready).state,'RECONCILE');
 assert.throws(()=>accept(running,{action:'samples',operationKey:'s2',state:'WAIT_EVENTS',exit:0}));
 assert.throws(()=>apply(s,{state:'ACTIVE',targetDigest:release}));
 assert.throws(()=>apply(s,{state:'WAIT_EVENTS',operation:'x'}));
 let rejected=accept(running,{action:'samples',operationKey:'s1',exit:2,state:'BLOCKED'});
 assert.notEqual(nextStep(rejected,ready).state,'RUN');
 assert.throws(()=>closedLoop(s,'f'.repeat(64)));
});
test('maintenance honors the old compatibility matrix and recovery',()=>{
 const current={...machine,installed:'current',closed:true};
 assert.equal(nextStep(begin('update',{...machine,installed:'legacy'}),ready).action,'samples');
 assert.equal(nextStep(begin('update',{...machine,installed:'other'}),ready).state,'INCOMPATIBLE');
 assert.equal(nextStep(begin('update',current),ready).action,'samples');
 assert.equal(nextStep(begin('rollback',current),ready).state,'BLOCKED');
 assert.equal(nextStep(begin('uninstall',machine),ready).state,'NOT_INSTALLED');
 assert.equal(nextStep(begin('repair',current),ready).action,'samples');
 assert.equal(nextStep(begin('install',{...machine,unknown:true}),ready).state,'RECONCILE');
 assert.equal(nextStep(begin('recover',{...machine,pending:'sample'}),ready).action,'recover');
 assert.equal(nextStep(begin('recover',machine),ready).state,'NO_PENDING_ACTION');
});

test('uncertain requests do not issue an action',()=>{
 for(const x of ['请勿安装 EW','先不安装EW','EW安装好了吗','我不需要卸载 EW','EW 会自动卸载吗','EW is already installed','check if EW is installed','EW 安装'])assert.equal(interpret(x),null,x);
 assert.equal(interpret('帮我从 GitHub 安装 EW'),'install');
 assert.equal(interpret('Please install EW'),'install');
});
test('maintenance uses existing trial, slot and historical report',()=>{
 const trial='f'.repeat(64);
 const s=begin('trial-cancel',{...machine,pending:'trial'});
 assert.equal(nextStep(s,ready).action,'trial-cancel');
 assert.throws(()=>apply(s,{state:'CANCELLED',trial,targetDigest:release}));
 assert.throws(()=>apply({...s,trial},{state:'CANCELLED',trial,targetDigest:'a'.repeat(64)}));
 assert.equal(apply({...s,trial},{state:'CANCELLED',trial,targetDigest:release}).last,'CANCELLED');
 assert.equal(nextStep(begin('withdraw',{...machine,supplied:true}),ready).action,'withdraw');
 for(const pending of ['trial','bro','withdrawal','supply'])assert.equal(nextStep(begin('recover',{...machine,pending}),ready).state,'RECONCILE');
 const r=begin('rollback-observe',machine);
 const record={status:'OK',historical:true,result:{},evidence:{}};
 assert.equal(apply(r,record).last,'OK');
 assert.throws(()=>apply(r,{...record,historical:false}));
});
