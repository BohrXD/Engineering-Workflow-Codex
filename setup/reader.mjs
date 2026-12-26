import fs from 'node:fs';
import path from 'node:path';
import {need,parseJSON,sha} from './common.mjs';

const actions=new Set(['samples','preflight','stage','restage']);
const stops=['Setup/STOP','Setup/d1/STOP','A1/STOP','P1/STOP'];
const pin=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const local=value=>typeof value==='string'&&/^[A-Za-z]:\\/.test(value)&&
 path.normalize(value)===value&&value.normalize('NFC')===value&&
 value.slice(3).split('\\').every(part=>part&&!/[. ]$|[:*?"<>|/\0-\x1f]|~\d+(?:\.|$)/.test(part)&&
  !/^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i.test(part));
const inside=(root,file)=>{
 const rel=path.relative(root,file);
 return rel===''||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep));
};

function plain(file,directory,{missing=false,single=true,code='READER_PATH'}={}) {
 need(local(file),code);
 for(let at=file; ; at=path.dirname(at)){
  const st=fs.lstatSync(at,{bigint:true,throwIfNoEntry:false});
  if(st) {
   need((at!==file||directory)?st.isDirectory():st.isFile()&&(!single||st.nlink===1n),code);
   const actual=fs.realpathSync.native(at);
   need(actual.toLowerCase()===at.toLowerCase(),code);
  } else need(missing,code);
  if(at===path.parse(at).root)break;
 }
 return fs.lstatSync(file,{bigint:true,throwIfNoEntry:false});
}

function read(file,code,max) {
 const before=plain(file,false,{code});
 need(before.size<=BigInt(max),code);
 const fd=fs.openSync(file,'r');
 try {
  const equal=s=>s.dev===before.dev&&s.ino===before.ino&&s.nlink===1n&&
   s.size===before.size&&s.mtimeNs===before.mtimeNs&&s.ctimeNs===before.ctimeNs;
  need(equal(fs.fstatSync(fd,{bigint:true})),code);
  const bytes=Buffer.alloc(Number(before.size));
  let done=0;
  while(done<bytes.length){
   const n=fs.readSync(fd,bytes,done,bytes.length-done,done);
   need(n>0,code);
   done+=n;
  }
  need(equal(fs.fstatSync(fd,{bigint:true}))&&equal(plain(file,false,{code})),code);
  return bytes;
 }finally{fs.closeSync(fd);}
}

function rootOf(ctx) {
 need(local(ctx.home)&&ctx.root===path.join(ctx.home,'AppData','Local','EngineeringWorkflow'),'READER_PATH');
 return ctx.root;
}

function rights(ctx) {
 const bytes=read(path.join(ctx.base,'distribution','supply-rights.json'),'READER_RIGHTS',4<<20);
 need(pin(ctx.rights)&&ctx.doc?.supply?.rights===ctx.rights&&sha(bytes)===ctx.rights,'READER_RIGHTS');
 return parseJSON(bytes);
}

function readerSpec(rights) {
 const spec=rights.sources?.git?.reader;
 need(pin(spec?.sha256)&&Number.isSafeInteger(spec.size)&&spec.size>0,'READER_RIGHTS');
 return {sha256:spec.sha256,size:spec.size};
}

function verified(file,spec,code) {
 const bytes=read(file,code,spec.size);
 need(bytes.length===spec.size&&sha(bytes)===spec.sha256,code);
 return bytes;
}

function makePlan(ctx,source,spec) {
 const root=rootOf(ctx);
 need(local(source)&&!['A1','P1','R','Readers','Setup'].some(area=>inside(path.join(root,area),source))&&
  !inside(path.join(ctx.home,'.codex'),source)&&!inside(path.join(ctx.home,'.agents'),source),'READER_SOURCE');
 return {source,target:path.join(root,'Readers',spec.sha256,'7zr.exe'),...spec};
}

function originalGit(ctx,folder,policy) {
 if(!folder||!plain(folder,true,{missing:true}))return false;
 const raw=read(path.join(ctx.base,'distribution','release.lock.json'),'READER_RIGHTS',4<<20);
 need(sha(raw)===policy.basis?.lock,'READER_RIGHTS');
 const git=parseJSON(raw).components.find(component=>component.id==='git');
 need(git?.artifacts?.length,'READER_RIGHTS');
 return git.artifacts.every(row=>plain(path.join(folder,row.path),row.kind!=='file',{missing:true,single:false}));
}

export function hasGitFiles(ctx,facts) {
 const stream=facts.streams?.external;
 if(stream&&plain(stream,false,{missing:true}))return true;
 return !!(facts.roots?.git&&originalGit(ctx,facts.roots.git,rights(ctx)));
}

export function planReader(ctx,action,facts) {
 const source=facts?.packages?.['git.reader'];
 if(!actions.has(action)||ctx.supplied||facts?.reader!==true||facts.access?.target!==true||
  facts.authorized!==true||facts.stopped!==false||!source)return null;
 assertRunning(ctx);
 if(hasGitFiles(ctx,facts))return null;
 const policy=rights(ctx);
 const plan=makePlan(ctx,source,readerSpec(policy));
 verified(source,plan,'READER_SOURCE');
 return !ctx.retry&&path.extname(source).toLowerCase()==='.exe'?null:plan;
}

function assertRunning(ctx) {
 const root=rootOf(ctx);
 need(!ctx.issues?.includes('STOP')&&!stops.some(name=>
  fs.lstatSync(path.join(root,name),{throwIfNoEntry:false})),'STOPPED');
}

function verifyPlan(ctx,plan) {
 assertRunning(ctx);
 const expected=makePlan(ctx,plan.source,readerSpec(rights(ctx)));
 need(plan.target===expected.target&&plan.sha256===expected.sha256&&plan.size===expected.size&&
  (ctx.retry||path.extname(plan.source).toLowerCase()!=='.exe'),'READER_PLAN');
 return verified(plan.source,expected,'READER_SOURCE');
}

function targetState(plan) {
 const dir=path.dirname(plan.target);
 const target=plain(plan.target,false,{missing:true,code:'READER_TARGET_CONFLICT'});
 if(plain(dir,true,{missing:true,code:'READER_TARGET_CONFLICT'})){
  const entries=fs.readdirSync(dir);
  need(target?entries.length===1&&entries[0]==='7zr.exe':entries.length===0,'READER_TARGET_CONFLICT');
 }
 if(target)verified(plan.target,plan,'READER_TARGET_CONFLICT');
 return !!target;
}

export function checkReader(ctx,plan) {
 if(!plan)return;
 verifyPlan(ctx,plan);
 need(targetState(plan),'READER_TARGET_MISSING');
 assertRunning(ctx);
}

export function ensureReader(ctx,plan) {
 if(!plan)return;
 const bytes=verifyPlan(ctx,plan);
 if(!targetState(plan)){
  // The caller holds the setup mutex. Check each ancestor around exclusive creation.
  const root=rootOf(ctx);
  plain(root,true,{code:'READER_TARGET_CONFLICT'});
  const readers=path.join(root,'Readers');
  for(const directory of [readers,path.dirname(plan.target)]){
   assertRunning(ctx);
   if(!plain(directory,true,{missing:true,code:'READER_TARGET_CONFLICT'}))fs.mkdirSync(directory);
   plain(directory,true,{code:'READER_TARGET_CONFLICT'});
  }
  assertRunning(ctx);
  if(!targetState(plan)){
   const fd=fs.openSync(plan.target,'wx');
   try {
    fs.writeFileSync(fd,bytes);
    fs.fsyncSync(fd);
   }finally{fs.closeSync(fd);}
  }
 }
 checkReader(ctx,plan);
}
