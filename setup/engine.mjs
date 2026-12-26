// EW.Setup/1. Pure transition rules. No authority, environment or filesystem reads.
const pin = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s) && !/^0+$/.test(s);
function need(q,code) { if(!q) throw Object.assign(new Error(code),{code}); }
const tasks = {
 install:/安装|install/i, update:/更新|升级|upgrade|update/i, repair:/修复|重整|repair/i,
 check:/冷查|检查|自检|check/i, rollback:/回退|回滚|rollback/i, uninstall:/卸载|uninstall/i,
 recover:/恢复|recover/i, status:/状态|status/i, resume:/接续|继续|resume/i
};
export function interpret(goal) {
 if(typeof goal!=='string'||goal.length>300) return null;
 const s=goal.normalize('NFKC').trim().replace(/[!。.]$/,'').trim()
   .replace(/^(?:请|please\s+)?(?:帮我|给我|麻烦)?(?:从\s*github\s*)?/i,'').trim();
 const name=/(?:^|(?<=[^A-Za-z0-9_]))(?:ew|engineering[\s-]+workflow(?:[\s-]+codex)?)(?![a-z0-9_])/ig;
 if(s.match(name)?.length!==1)return null;
 const directive=s.replace(name,'#').replace(/\s+/g,'');
 if(directive==='取消#试用')return 'trial-cancel';
 if(/^安装#并全局启用$/.test(directive))return 'install';
 for(const [key,pattern] of Object.entries(tasks)) {
  if(new RegExp('^(?:'+pattern.source+')#$','i').test(directive))return key;
 }
 return null;
}

const answer=(state,reason,next,action=null)=>({state,reason,next,action});
const wait=(why,task)=>answer(why,why,task);
const block=reason=>answer('BLOCKED',reason,'resolve-prerequisites');
const plan={
 install:['samples','stage','trial-open','trial-bind','trial-close','activate','check'],
 update:['samples','stage','trial-open','trial-bind','trial-close','activate','check'],
 check:['samples','check'], repair:['samples','restage','trial-open','trial-bind','trial-close','activate','check'],
 rollback:['samples','rollback'], uninstall:['samples','uninstall'], recover:['recover'],
 'trial-cancel':['trial-cancel'],withdraw:['withdraw'],preflight:['preflight'],
 'rollback-observe':['rollback-observe']
};
const accepted={
 samples:['WAIT_EVENTS'],stage:['STAGED'],restage:['STAGED'],'trial-open':['OPEN'],
 'trial-bind':['BOUND'],'trial-close':['CLOSED'],'trial-cancel':['CANCELLED'],
 activate:['ACTIVE'],check:['ACTIVE'],rollback:['ROLLED_BACK'],uninstall:['UNINSTALLED'],
 recover:['RECONCILED','WAIT_EVENTS','INCOMPLETE','SHARED','RETIRED','REFERENCED','ABSENT','BOUND'],
 preflight:['READY'],withdraw:['READY'],'rollback-observe':['OK']
};

export function begin(request,machine) {
 need(Object.hasOwn(plan,request) && pin(machine.release),'UNSUPPORTED');
 const current=machine.installed==='current', old=machine.installed==='legacy';
 const s={schema:'EW.Setup/1',request,release:machine.release,position:0,
   sequence:plan[request],last:null,pending:null,hold:null,attempt:0};
 if(machine.unknown || (machine.pending && !['recover','trial-cancel','withdraw'].includes(request))) {
   s.hold=wait('RECONCILE','inspect-original');
 } else if(request==='withdraw' && (machine.pending?!['supply','withdrawal'].includes(machine.pending):!machine.supplied)) s.hold=block('NO_SUPPLY_INTENT');
 else if(request==='recover'&&['trial','supply','withdrawal','bro'].includes(machine.pending))
  s.hold=wait('RECONCILE',({trial:'resume-or-cancel-trial',supply:'resume-supply',withdrawal:'resume-withdraw',bro:'resume-bro'})[machine.pending]);
 else if(request==='recover'&&!machine.pending) s.hold=wait('NO_PENDING_ACTION','status');
 else if(request==='trial-cancel'&&machine.pending!=='trial') s.hold=block('NO_TRIAL');
 else if(machine.installed==='other' && !['preflight','recover'].includes(request)) s.hold=wait('INCOMPATIBLE','inspect-migration');
 else if(request==='rollback' && current && !machine.hasPrior) s.hold=block('NO_PREVIOUS_VERSION');
 else if(['uninstall','rollback','check'].includes(request)&&!current) s.hold=wait('NOT_INSTALLED','inspect-registration');
 else if(request==='update' && !current && !old) s.hold=wait('NOT_INSTALLED','install');
 else if(['install','update','repair'].includes(request)&&current) {
   s.sequence=plan.check;
   if(!machine.closed) s.hold=block('MISSING_CLOSED_TRIAL');
 } else if(request==='repair' && !machine.staged) s.hold=block('NO_REPAIRABLE_STAGE');
 else if(request==='install'&&old) s.hold=wait('WAIT_UPGRADE','confirm-explicit-update');
 return s;
}
export function nextStep(s,inputs={}) {
 if(inputs.stopped) return wait('STOPPED','respect-stop');
 if(s.pending) return wait('RECONCILE','inspect-original');
 if(s.hold) return s.hold;
 const k=s.sequence[s.position];
 if(!k) {
  if(s.last==='ACTIVE') return s.verified?answer('VERIFIED',null,'done'):wait('WAIT_FIRST_USE','ordinary-new-session');
  return answer(s.last==='READY'?'READY':s.last||'BLOCKED',null,'status');
 }
 if(inputs.authorized!==true) return wait('WAIT_HOST','collect-authorization-and-observations');
 if(!Array.isArray(inputs.checks)||inputs.checks.length) return block(inputs.checks?.[0]||'MISSING_CHECKS');
 if(s.last==='WAIT_SKILLS' && !inputs.refreshed) return wait('WAIT_SKILLS','refresh-user-skills');
 if(s.last==='WAIT_EVENTS'&&!inputs.events) return wait('WAIT_EVENTS','observe-probe-peer-stop');
 if(k==='trial-open'&&!inputs.trialProject) return wait('WAIT_TRIAL_PROJECT','confirm-dedicated-project');
 if(k==='trial-bind'&&!inputs.trialSession) return wait('WAIT_TRIAL_SESSION','observe-project-only-session');
 if(k==='trial-close'&&!inputs.connections) return wait('WAIT_TRIAL_EVIDENCE','observe-tools-release-and-detach');
 if(k==='activate'&&!inputs.activation) return wait('WAIT_ACTIVATION','confirm-user-activation');
 return answer('RUN',null,'execute',k);
}
export function intent(s,action,operationKey) {
 need(!s.hold&&!s.pending&&action&&s.sequence[s.position]===action&&accepted[action],'BAD_PHASE');
 need(typeof operationKey==='string'&&operationKey.trim()&&(!s.skillRetry||operationKey===s.skillRetry),'OPERATION');
 return {...s,pending:{action,operationKey},attempt:s.attempt+1};
}
export function accept(s,result) {
 const pending=s.pending;
 need(pending && result?.action===pending.action && result.operationKey===pending.operationKey,'WRONG_REPLY');
 const {action}=pending;
 const state=action==='rollback-observe'&&result.status==='OK'&&result.historical===true&&result.result&&result.evidence?'OK':
    action==='rollback-observe'?null:result.state;
 if(result.exit!==0||state==='BLOCKED') {
  return {...s,hold:answer('RECONCILE',result.code||'ACTION_NOT_COMPLETE','inspect-original')};
 }
 if(state==='WAIT_SKILLS') {
  need(['samples','stage','restage'].includes(action)&&result.operation===pending.operationKey,'BAD_WAIT');
  return {...s,last:state,skillRetry:result.operation,pending:null};
 }
 need(accepted[action].includes(state),'UNEXPECTED_RESULT');
 let t={...s,last:state,position:s.position+1,pending:null,skillRetry:null};
 if(state==='WAIT_EVENTS'){
  need(pin(result.samples)&&result.operation&&result.events,'SAMPLES');
  t.sample=result.samples;t.sampleOperation=result.operation;
 }
 if(['stage','restage','trial-open','trial-bind','trial-close','activate','check'].includes(action)){
  need(result.targetDigest===s.release&&pin(result.stageDigest),'WRONG_DEPLOYMENT');
  if(s.stage)need(s.stage===result.stageDigest,'STAGE_CHANGED');
  t.stage=result.stageDigest;
 }
 if(['OPEN','BOUND','CLOSED'].includes(state)){
  need(pin(result.trial)&&(!s.trial||s.trial===result.trial),'WRONG_TRIAL');
  t.trial=result.trial;
 }
 if(state==='CANCELLED')need(pin(result.trial)&&s.trial===result.trial&&result.targetDigest===s.release,'WRONG_TRIAL');
 if(state==='CLOSED'){need(pin(result.receipt),'NO_CLOSE_RECEIPT');t.closed=result.receipt;}
 if(action==='rollback')need(pin(result.targetDigest)&&result.targetDigest!==s.release,'ROLLBACK_TARGET');
 return t;
}
export function closedLoop(s,proof) {
 need(s.last==='ACTIVE'&&s.position===s.sequence.length&&!s.pending&&!s.hold&&pin(proof),'NO_FIRST_USE');
 return {...s,verified:proof};
}
