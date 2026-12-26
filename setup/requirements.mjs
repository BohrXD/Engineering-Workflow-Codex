// Physical costs of the pinned .7 reader. No network or filesystem writes.
import {need,sha} from './common.mjs';
import {hasGitFiles} from './reader.mjs';
import {checkBudget,runtimeLimits,validateTimes} from './evidence.mjs';

const installers=new Set(['samples','stage','restage','preflight']);
const acquiring=k=>installers.has(k);

// See distribution/install.py _admission and the signed bootstrap's capacity check.
// Only this allowance is a fixed inner requirement, never an account quota.
export function installationReserve(archiveBytes,opaBytes){
 need(Number.isSafeInteger(archiveBytes)&&archiveBytes>0&&Number.isSafeInteger(opaBytes)&&opaBytes>0,'CAPACITY');
 need(archiveBytes===runtimeLimits.archiveBytes&&opaBytes===runtimeLimits.opaBytes,'RUNTIME_LAYOUT');
 return archiveBytes+opaBytes+runtimeLimits.bootstrapAllowance;
}

export function supplyCapacity(raw,rid,unit,git,sourceTable){
 need(Buffer.isBuffer(raw)&&sha(raw)===rid,'SUPPLY_INDEX');
 need(Number.isSafeInteger(unit)&&unit>0,'DISK_QUERY');
 // Entries are decoded only after byte-for-byte verification of the release index.
 const doc=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(raw));
 const round=n=>Math.ceil(n/unit)*unit;
 const files=doc.files.reduce((sum,row)=>sum+round(row[1]),0);
 // Project the exact allocation rule used by distribution/supply.mjs capacity().
 const slot=files+round(raw.length)+(doc.dirs.length+doc.links.length+16)*unit;
 const gitScratch=git.archive.size+git.reader.size;
 need(Number.isSafeInteger(slot)&&slot>0&&Number.isSafeInteger(gitScratch)&&gitScratch>0,'CAPACITY');
 return {unit,slot,gitScratch,...(sourceTable?{sources:sourceRequirements(doc,sourceTable)}:{})};
}
export function needsReader(facts,ctx){
 if(!facts?.roots?.git&&!facts?.streams?.external)return true;
 if(!ctx?.base||facts.authorized!==true||facts.stopped!==false||facts.access?.target!==true)return true;
 try{return !hasGitFiles(ctx,facts);}catch{return true;}
}
export function actionContext(ctx,action,facts){
 const install=acquiring(action);
 // A fixed release's inner maintenance calls explicitly allow zero extra reserve.
 // The real writers still check permissions, journal, slot and actual free space.
 const reserve=install?ctx.reserve:0;
 const data=ctx.capacity;
 const slot=install&&!ctx.supplied&&data?data.slot:0;
 const deferred=!!(slot&&facts&&needsReader(facts,ctx)&&
  (!facts.packages?.['git.archive']||!facts.packages?.['git.reader']));
 const required=(reserve??0)+slot+(deferred?data.gitScratch:0);
 return {...ctx,reserve,required};
}

export function configuredNames(defaults,index){
 const names=[...defaults];
 for(const [key,id] of Object.entries(index.aliases).sort(([a],[b])=>a<b?-1:a>b?1:0)){
  need(Object.hasOwn(index.modules,id),'ALIAS');
  if(key.startsWith('$')&&!Object.hasOwn(index.modules[id],'external'))names.push(key.slice(1));
 }
 need(new Set(names).size===names.length&&names.every(k=>/^[a-z][a-z0-9_.-]*$/.test(k)),'ALIAS');
 return names;
}

export function resourceSummary(ctx,action='samples',facts){
 const {required,reserve}=actionContext(ctx,action,facts);
 return {action,available:ctx.free,required,reserve,unit:ctx.capacity.unit,
  slotBytes:ctx.supplied||!acquiring(action)?0:ctx.capacity.slot,
  sourceDependent:!!(!ctx.supplied&&acquiring(action)&&!facts),
  possibleGitScratch:!ctx.supplied&&acquiring(action)?ctx.capacity.gitScratch:0,
  sufficient:ctx.free>=required};
}

const validId=x=>typeof x==='string'&&/^[a-zA-Z0-9_.-]{1,128}$/.test(x)&&!/^(unknown|null)$/i.test(x);
export function hostPrerequisites(ctx,f){
 const issues=[...ctx.issues];
 if(!ctx.desktop)issues.push(ctx.desktopError??'APP_NOT_RUNNING');
 if(ctx.alternate)issues.push('CODEX_HOME');
 if(f?.authorized!==true||f?.stopped!==false||
   (f?.consent?.revoked!==undefined&&f.consent.revoked!==false))issues.push('REVOKED');
 if(!validId(f?.session)||!validId(f?.turn))issues.push('NATIVE_SESSION');
 if(f?.capabilities?.accountBinding!==true)issues.push('ACCOUNT_BINDING');
 if(!Array.isArray(f?.leases)||f.leases.length)issues.push('LEASES');
 if(!Array.isArray(f?.scopes)||!f.scopes.length)issues.push('SCOPE');
 try{validateTimes(ctx.now,f?.observedAt,f?.expires);}catch{issues.push('HOST_TIME');}
 try{checkBudget(f?.windows,f?.budgetControls);}catch{issues.push('BUDGET');}
 return [...new Set(issues)];
}

// Counts are a coverage forecast, never a validation of cached bytes.
// The signed resolver alone decides per-file precedence and integrity.
export function sourceRequirements(doc,sources){
 const spec={...doc.portable.packages,opa:sources.opa};
 for(const key of ['archive','reader','sdk'])spec['git.'+key]=sources.git[key];
 for(const recipe of sources.npm.recipes){
  for(const input of recipe.inputs)spec['npm.'+input.name]=sources.npm.packages[input.name];
 }
 for(const item of Object.values(spec))need(item&&Number.isSafeInteger(item.size)&&
  /^[0-9a-f]{64}$/.test(item.sha256),'SUPPLY_INDEX');
 return spec;
}
export function inventoryCoverage(spec,f){
 const keys=Object.keys(spec);
 const unique=new Map(Object.values(spec).map(r=>[r.sha256,r.size]));
 const granted=k=>f?.https==='all'||(Array.isArray(f?.https)&&f.https.includes(/^p[0-9]+$/.test(k)?'portable':k));
 const mixed=!!(Object.keys(f?.roots??{}).length||Object.keys(f?.streams??{}).length);
 const mapped=keys.filter(k=>typeof f?.packages?.[k]==='string'&&f.packages[k].length>0);
 const omitted=keys.filter(k=>!mapped.includes(k)&&!granted(k));
 return {keys:keys.length,unique:unique.size,bytes:[...unique.values()].reduce((a,b)=>a+b,0),
  mapped:mapped.length,uncovered:mixed||!f?null:omitted.length,
  missingExample:mixed||!f?[]:omitted.slice(0,5),verification:'UNVERIFIED'};
}
