import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {canonical,parseJSON,need,sha} from './common.mjs';
import {sourceContext,drive} from './runner.mjs';
import {hostPrerequisites,inventoryCoverage,resourceSummary} from './requirements.mjs';
import {inspectMachine,inspectReadiness,readIdentity,directoryKey} from './machine.mjs';
import {observeHost,normalizeFacts,commitTrialLive} from './host.mjs';
import {read} from './store.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));

function invoke(ctx,action){
 const shell=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
 const script=path.join(ctx.base,'Install.ps1');
 need(sha(read(script))===ctx.doc.entries['Install.ps1'][1],'INSTALLER');
 const result=spawnSync(shell,['-NoLogo','-NoProfile','-NonInteractive','-File',script,
  '-Archive',ctx.archive,'-Digest',ctx.release,'-Action',action],{
  windowsHide:true,cwd:path.dirname(shell),maxBuffer:16<<20,stdio:['ignore','pipe','pipe']
 });
 need(!result.error&&Number.isInteger(result.status),'PROCESS');
 return {result:parseJSON(result.stdout,16<<20),exit:result.status};
}
function run(){
 const action=process.argv[2];
 const input=parseJSON(fs.readFileSync(0),16<<20);
 const source=sourceContext(root,input);
 if(input.facts?.stopped===true)return {state:'STOPPED',next:'respect-stop'};
 if(input.facts&&(input.facts.authorized!==true||input.facts.stopped!==false||
     (input.facts.consent?.revoked!==undefined&&input.facts.consent.revoked!==false)))
  return {state:'BLOCKED',code:'REVOKED',next:'authorization'};
 const inspect=()=>{
  const ctx=inspectMachine(root,source);
  const data=read(path.join(ctx.base,'distribution/release.lock.json'));
  need(sha(data)===ctx.doc.product.basis.releaseLock,'LOCK');
  ctx.lock=parseJSON(data);
  return ctx;
 };
 const ctx=inspect();
 if(ctx.issues.includes('STOP')||!input.facts||action==='status')return drive(ctx,action,input);
 // Plan remains account-free by default. A caller's claimed host row never
 // substitutes for the signed AppX observation, even in the read-only report.
 const planning=action==='plan';
 const raw=input.facts;
 const observedChecks=hostPrerequisites(ctx,raw);
 const summary=(facts,measured)=>({
  ...ctx.readiness,hostObserved:measured,
  archives:inventoryCoverage(ctx.capacity.sources,facts),
  storage:resourceSummary(ctx,'samples',facts)
 });
 function deferred(extra){
  const pre=drive(ctx,'plan',{...input,facts:undefined});
  const requested=inspectReadiness(ctx,{...raw,host:undefined},'samples').filter(k=>k!=='SUPERPOWERS');
  const issues=[...new Set([...pre.issues,...requested,...extra])];
  return {...pre,issues,readiness:summary(raw,false),pendingChecks:['NATIVE_HOST']};
 }
 if(planning&&input.observeHost!==true)return deferred(observedChecks);
 if(observedChecks.length){
  if(planning)return deferred(observedChecks);
  return {state:'BLOCKED',code:observedChecks[0],issues:observedChecks,
    readiness:ctx.readiness,next:'resolve-prerequisites'};
 }
 let host,facts;
 try{
  host=observeHost(ctx);
  // Validate timestamps after observation as well as before it.
  ctx.now=new Date().toISOString();
  facts=normalizeFacts(ctx,raw,host);
 }catch(e){
  if(!planning)throw e;
  return deferred([/^[A-Z0-9_]{1,60}$/.test(e.code)?e.code:'HOST_OBSERVATION']);
 }
 ctx.readiness=summary(facts,true);
 const reply=drive(ctx,action,{...input,facts},{
  inspect,commitTrialLive,directoryKey:folder=>directoryKey(readIdentity(folder)),
  invoke(c,k){
   const now=observeHost(c);
   need(host.account===now.account&&host.fingerprint===now.fingerprint,'HOST_CHANGED');
   return invoke(c,k);
  }
 });
 return host.diagnostics?.length?{...reply,diagnostics:host.diagnostics}:reply;
}
try{
 const reply=run();
 process.stdout.write(canonical(reply));
 if(['BLOCKED','RECONCILE','STOPPED'].includes(reply.state))process.exitCode=2;
}catch(e){
 const code=/^[A-Z0-9_]{1,60}$/.test(e.code)?e.code:'INVALID_INPUT';
 const state=code.startsWith('WAIT_')||['STOPPED','RECONCILE','BUSY'].includes(code)?code:'BLOCKED';
 process.stdout.write(canonical({state,code,next:'setup/host.md'}));
 if(!state.startsWith('WAIT_'))process.exitCode=2;
}
