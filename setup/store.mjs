// User-side journal. Open the writer lock only after checking the parent grant.
import fs from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {createRequire} from 'node:module';
import {canonical,digest,need,parseJSON,sha} from './common.mjs';

const {join,dirname}=path;
function inspect(file,create=false) {
 need(path.isAbsolute(file)&&path.normalize(file)===file,'PATH');
 const dirs=[];
 for(let d=dirname(file);d!==dirname(d);d=dirname(d))dirs.push(d);
 for(const dir of dirs.reverse()){
  let f=fs.lstatSync(dir,{throwIfNoEntry:false});
  if(!f&&!create)return null;
  if(!f){
   try{fs.mkdirSync(dir);}catch(e){if(e.code!=='EEXIST')throw e;}
   f=fs.lstatSync(dir);
  }
  need(f.isDirectory()&&!f.isSymbolicLink(),'DIR');
 }
 const stat=fs.lstatSync(file,{throwIfNoEntry:false,bigint:true});
 if(!stat)return null;
 need(stat.isFile()&&stat.nlink===1n,'FILE');
 return stat;
}
export function read(file,limit=16<<20) {
 const before=inspect(file);
 if(!before)return null;
 need(before.size<=BigInt(limit),'FILE_SIZE');
 const data=fs.readFileSync(file),after=inspect(file);
 need(after&&before.ino===after.ino&&before.mtimeNs===after.mtimeNs&&after.size===BigInt(data.length),'FILE_CHANGED');
 return data;
}
export function record(file) {
 const data=read(file);
 need(data,'MISSING_RECORD');
 return parseJSON(data,16<<20);
}
export function fingerprint(file) {
 const b=read(file);
 return b?sha(b):null;
}
export function put(file,bytes,previous=null) {
 need(Buffer.isBuffer(bytes)&&bytes.length<=16<<20,'FILE_SIZE');
 inspect(file,true);
 const expected=sha(bytes),old=fingerprint(file);
 if(old===expected)return;
 need(old===previous,'CONFLICT');
 const temp=join(dirname(file),'.ew-'+randomUUID());
 const fd=fs.openSync(temp,'wx',0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 need(fingerprint(temp)===expected&&fingerprint(file)===previous,'CONFLICT');
 fs.renameSync(temp,file);
 need(fingerprint(file)===expected,'PUBLICATION');
}
function area(ctx) {
 need(ctx.control===join(ctx.home,'AppData/Local/EngineeringWorkflow/Setup'),'CONTROL');
 return join(ctx.control,'assistant');
}
export function stop(ctx) {
 for(const d of [ctx.control,join(ctx.control,'d1'),join(dirname(ctx.control),'A1'),join(dirname(ctx.control),'P1')])
  need(!inspect(join(d,'STOP')),'STOPPED');
}
export function locked(ctx,fn) {
 stop(ctx);
 const file=join(area(ctx),'writer.db');
 inspect(file,true);
 for(const suffix of ['-wal','-shm','-journal'])inspect(file+suffix);
 const {DatabaseSync}=createRequire(import.meta.url)('node:sqlite');
 const db=new DatabaseSync(file);
 try{
  try{db.exec('PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE');}catch{need(false,'BUSY');}
  stop(ctx);
  return fn();
 }finally{db.close();}
}

export function readJournal(ctx) {
 const data=read(join(area(ctx),'state.json'));
 if(!data)return null;
 const row=parseJSON(data,16<<20);
 const value=row.value;
 need(row.schema==='EW.SetupJournal/1'&&value&&row.key===digest(value)&&
      /^[a-f0-9]{64}$/.test(value.release)&&/^[a-f0-9]{40}$/.test(value.commit)&&
      value.device===ctx.device&&value.user===ctx.user&&value.identity===digest(ctx.identity),'JOURNAL');
 return value;
}
export function load(ctx) {
 const value=readJournal(ctx);
 need(!value||(value.release===ctx.release&&value.commit===ctx.commit),'JOURNAL');
 return value;
}
const packet=value=>({schema:'EW.SetupJournal/1',key:digest(value),value});
export function verifyJournalHistory(ctx,value) {
 const row=packet(value);
 need(read(join(area(ctx),'history',row.key+'.json'))?.equals(canonical(row)),'HANDOFF_HISTORY');
}
function publishJournal(ctx,value,previous) {
 const row=packet(value);
 put(join(area(ctx),'history',row.key+'.json'),canonical(row));
 put(join(area(ctx),'state.json'),canonical(row),previous?digest(packet(previous)):null);
}
export function save(ctx,value,previous) {
 need(digest(load(ctx))===digest(previous),'CHANGED_STATE');
 publishJournal(ctx,value,previous);
}
export function saveHandoff(ctx,value,previous) {
 need(previous.commit!==ctx.commit&&previous.release===ctx.release&&value.commit===ctx.commit&&
   value.handoff.previousJournal===digest(previous)&&digest(readJournal(ctx))===digest(previous),'CHANGED_STATE');
 verifyJournalHistory(ctx,previous);
 publishJournal(ctx,value,previous);
}
export function materialize(ctx,prepared,original) {
 const {proofs,files,owner,live}=prepared;
 for(const [key,bytes] of proofs) {
  need(key===sha(bytes),'PROOF_HASH');
  stop(ctx);put(join(ctx.control,'proofs',key),bytes);
 }
 for(const [rel,data] of files) {
  const connections=rel==='d1/connections.json';
  need(connections||/^d1\/s-[a-f0-9]{12}-[a-f0-9]{12}\/events\/(probe|peer|stop)\.json$/.test(rel),'WRITE_SCOPE');
  stop(ctx);put(join(ctx.control,rel),data,connections?original.connections:null);
 }
 for(const name of ['objects','events']){
  inspect(join(ctx.control,name,'reserved'),true);
 }
 stop(ctx);
 put(join(ctx.control,'d1/live.json'),canonical(live),original.live);
 stop(ctx);
 put(join(ctx.control,'d1/owner.json'),canonical(owner),original.owner);
}
export function inputs(ctx) {
 const file=k=>fingerprint(join(ctx.control,'d1',k+'.json'));
 return {owner:file('owner'),live:file('live'),connections:file('connections')};
}
