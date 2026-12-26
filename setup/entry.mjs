import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {canonical,parseJSON,need,sha} from './common.mjs';
import {sourceContext,drive} from './runner.mjs';
import {inspectMachine,readIdentity,directoryKey} from './machine.mjs';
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
 if(ctx.issues.includes('STOP')||!input.facts||input.facts.stopped||['status','plan'].includes(action))return drive(ctx,action,input);
 const host=observeHost(ctx);
 const facts=normalizeFacts(ctx,input.facts,host);
 return drive(ctx,action,{...input,facts},{
  inspect,commitTrialLive,directoryKey:folder=>directoryKey(readIdentity(folder)),
  invoke(c,k){
   const now=observeHost(c);
   need(host.account===now.account&&host.fingerprint===now.fingerprint,'HOST_CHANGED');
   return invoke(c,k);
  }
 });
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
