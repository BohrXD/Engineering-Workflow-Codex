// Reconcile only a first, fully observed refusal by the signed source checker.
// No slot, sample, trial or activation may have started. Absence alone never suffices.
import fs from 'node:fs';
import {join} from 'node:path';
import {digest,need,parseJSON,sha} from './common.mjs';
import {read,record,verifyJournalHistory,inputs} from './store.mjs';

const same=(a,b)=>digest(a)===digest(b);
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const id=x=>typeof x==='string'&&/^[a-zA-Z0-9._-]{1,128}$/.test(x)&&!/^(unknown|null)$/i.test(x);
const oldSetup='34ae3a2dab2bdaefa89644d18109dabebdacc78b';
function names(folder){
 const stat=fs.lstatSync(folder,{throwIfNoEntry:false});
 if(!stat)return [];
 need(stat.isDirectory()&&!stat.isSymbolicLink(),'RETRY_PATH');
 return fs.readdirSync(folder);
}
export function verifyNoSupplyWrites(ctx){
 need(ctx.installed==='empty'&&!ctx.supplied&&!ctx.staged&&ctx.active===null&&
  !ctx.pending&&!ctx.unknown&&!ctx.outstanding?.length,'RETRY_SIDE_EFFECT');
 for(const root of [ctx.a1,ctx.p1,ctx.supply])need(names(root).length===0,'RETRY_SIDE_EFFECT');
 const allowed=new Set(['assistant','proofs','objects','events','d1']);
 need(names(ctx.control).every(k=>allowed.has(k))&&
  same(names(join(ctx.control,'d1')).sort(),['live.json','owner.json'])&&
  !names(join(ctx.control,'objects')).length&&!names(join(ctx.control,'events')).length,'RETRY_SIDE_EFFECT');
}
export function retryInfo(ctx,s){
 if(!s||s.release!==ctx.release||s.commit!==oldSetup||s.engine?.request!=='install'||
    s.engine.position!==0||s.engine.attempt!==1||s.engine.last!==null||s.engine.pending?.action!=='samples'||
    s.engine.hold?.state!=='RECONCILE'||s.reply?.action!=='samples'||s.reply?.exit!==2||
    s.reply?.state!=='BLOCKED'||!pin(s.flow)||!Array.isArray(s.reply?.items)||
    !s.reply.items.some(r=>r.state==='DENY'&&r.reason==='READER'))return null;
 const op=s.engine.pending.operationKey;
 if(!id(op)||s.reply.operation!==op||s.reply.operationKey!==op)return null;
 // The old installation's attempt zero formula anchors flow to the operation
 // independently recorded by the old reviewer, owner and source receipt.
 if(op!=='ew-'+digest([s.flow,0,'samples',s.active,null]).slice(0,32))return null;
 return {flow:s.flow,operation:op,previousJournal:digest(s),receipt:digest(s.reply)};
}
function checkedRows(ctx,s,owner,plan){
 const r=s.reply,op=s.engine.pending.operationKey;
 const slot=join(ctx.supply,ctx.rid.slice(0,16));
 need(r.release===ctx.release&&r.rid===ctx.rid&&r.slot===slot,'RETRY_RECEIPT');
 const raw=read(join(ctx.dependencies,'supply.json'),16<<20);
 need(raw&&sha(raw)===ctx.rid,'SUPPLY_INDEX');
 const spec=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(raw));
 const rows=new Map();
 for(const row of r.items){
  const proof=row.evidence;
  need(typeof row.identity==='string'&&!rows.has(row.identity)&&proof?.release===ctx.release&&
   proof.rid===ctx.rid&&proof.phase===row.phase&&proof.identity===row.identity,'RETRY_RECEIPT');
  rows.set(row.identity,row);
 }
 const take=(key,phase,method,failed=false)=>{
  const row=rows.get(key);
  need(row?.phase===phase&&row.evidence.method===method&&
    (failed?row.state==='DENY'&&row.reason==='READER'&&row.evidence.observed?.error==='READER':
            row.state==='READY'&&row.reason==='MATCH'),'RETRY_RECEIPT');
  rows.delete(key);return row.evidence.observed;
 };
 const authority=take('authority','AUTHORITY','REVIEW');
 const permission=take('permission','AUTHORITY','SCOPE');
 need(authority.operation===op&&authority.sha256===owner.review&&
   permission.operation===op&&permission.action==='samples'&&same(permission.scope,plan.scope)&&
   same(authority.scope,plan.scope)&&same(plan.scope,['READ','RESTORE']),'RETRY_SOURCE');
 need(take('license','AUTHORITY','PROOF').sha256===plan.license&&
   take('observation','HOST','PROOF').sha256===plan.host.evidence&&
   take('host/codex','HOST','APPX').sha256===plan.host.evidence&&
   take('host/superpowers','HOST','SKILLS_LIST').sha256===plan.host.evidence,'RETRY_SOURCE');
 const target=take('target','TARGET','ACL');
 const bro=take('binding/bro','TARGET','PREIMAGE');
 need(target.device===ctx.device&&target.home===ctx.home&&target.sha256===plan.host.evidence&&
  bro.path===join(ctx.home,'.codex/skills/bro')&&
  (bro.prior==='ABSENT'?ctx.broState==='absent':bro.prior==='PRESENT'&&ctx.broState==='present'&&bro.sha256===ctx.bro),'RETRY_PREIMAGE');
 const txn=take('transaction','TARGET','INTENT');
 need(same(txn,{existing:false,pending:false,staging:false,retirement:null,slot}),'RETRY_SIDE_EFFECT');
 need(take('release','MEDIA','SHA256').sha256===ctx.release&&
    take('index','MEDIA','SHA256').sha256===ctx.rid,'RETRY_SOURCE');
 for(const key of Object.keys(spec.modules))take('module/'+key,'MEDIA','SHA256');
 take('stream/public','MEDIA','SHA256');
 if(rows.has('stream/opa'))take('stream/opa','MEDIA','SHA256');
 take('capacity','TARGET','STATFS');
 const git=[];
 for(const g of spec.groups){
  const key=g.root+'/'+g.path,failed=g.id==='git';
  const observation=take(key,'SOURCE','SHA256',failed);
  if(failed){
   need(observation.provider==='git'&&observation.sourceKey===g.sourceKey,'RETRY_RECEIPT');
   git.push(key);
  }
 }
 need(git.length>0&&!rows.size,'RETRY_RECEIPT');
 return git;
}
export function verifyRetry(ctx,s,f,confirmation,sourceProof){
 const info=retryInfo(ctx,s);
 need(info&&id(confirmation?.decision)&&same(confirmation,{source:'app.userMessage',decision:confirmation.decision,...info}),
   'RETRY_CONFIRMATION');
 need(ctx.release===s.engine.release&&s.activeImage===null&&s.active===digest(null)&&
  same(s.performed,[info.operation])&&s.session===f.session&&s.account===f.account&&
  f.reader===true&&f.access?.pending===null&&f.authorized===true&&f.stopped===false,'RETRY_OWNER');
 verifyNoSupplyWrites(ctx);
 verifyJournalHistory(ctx,s);
 const actual=inputs(ctx);
 need(same(s.inputs,actual)&&same(s.expectedInputs,actual)&&actual.connections===null,'RETRY_PREIMAGE');
 const {owner,reviewed,proof}=sourceProof;
 const oldApproval=parseJSON(proof(owner.review));
 const {evidence,approval,...original}=oldApproval;
 need(same(parseJSON(proof(evidence)),original)&&same(approval,ctx.approval)&&
   oldApproval.active===s.active&&oldApproval.action==='samples'&&oldApproval.turn===owner.turn&&
   oldApproval.session===f.session&&oldApproval.account===f.account&&oldApproval.artifactDigest===ctx.release&&
   oldApproval.targetMachine===ctx.device&&reviewed.active===s.active,'RETRY_APPROVAL');
 const plan=parseJSON(proof(oldApproval.supply));
 need(plan.operation===info.operation&&plan.session===s.session&&plan.action==='samples'&&plan.user===ctx.user&&
   plan.home===ctx.home&&plan.device===ctx.device&&plan.account===f.account&&plan.rights===ctx.rights&&
   plan.release===ctx.release&&plan.rid===ctx.rid&&plan.reader===true&&plan.access?.pending===null&&
   same(plan.packages,reviewed.packages)&&plan.license&&plan.host?.evidence,'RETRY_SOURCE');
 const oldReader=plan.packages?.['git.reader'];
 need(typeof oldReader==='string'&&!/\.exe$/i.test(oldReader)&&typeof f.packages?.['git.reader']==='string'&&
   !f.https?.length&&!f.streams?.external&&!f.roots?.git,'RETRY_READER');
 need(confirmation.decision!==reviewed.consent.decision&&
   (!f.consent||f.consent.decision!==reviewed.consent.decision),'RETRY_APPROVAL');
 const sources=checkedRows(ctx,s,owner,plan);
 return {...confirmation,sources,priorInputs:s.inputs,priorReview:s.order.request,priorReader:oldReader};
}
