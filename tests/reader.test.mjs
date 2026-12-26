import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {test} from 'node:test';
import {sha} from '../setup/common.mjs';
import {checkReader,ensureReader,planReader} from '../setup/reader.mjs';

function fixture(t) {
 const folder=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ew-reader-'));
 t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
 const home=path.join(folder,'home');
 const root=path.join(home,'AppData','Local','EngineeringWorkflow');
 const base=path.join(folder,'verified');
 fs.mkdirSync(path.join(root,'Setup','d1'),{recursive:true});
 fs.mkdirSync(path.join(base,'distribution'),{recursive:true});
 const source=path.join(folder,'original');
 const bytes=Buffer.from('controlled reader bytes for the read-only adapter test');
 fs.writeFileSync(source,bytes);
 const spec={sha256:sha(bytes),size:bytes.length};
 const raw=Buffer.from(JSON.stringify({sources:{git:{reader:spec}}}));
 const rights=sha(raw);
 fs.writeFileSync(path.join(base,'distribution','supply-rights.json'),raw);
 const ctx={root,base,home,rights,doc:{supply:{rights}},supplied:false};
 const facts={authorized:true,stopped:false,reader:true,access:{target:true},packages:{'git.reader':source}};
 return {base,bytes,ctx,facts,source,spec};
}
const windows={skip:process.platform!=='win32'};

test('reader plan does not write, verifies exact bytes, and is reusable after exclusive creation',windows,t=>{
 const {ctx,facts,source,bytes,spec}=fixture(t);
 const plan=planReader(ctx,'samples',facts);
 assert.deepEqual(plan,{source,target:path.join(ctx.root,'Readers',spec.sha256,'7zr.exe'),...spec});
 assert.equal(fs.existsSync(path.dirname(plan.target)),false);
 assert.throws(()=>checkReader(ctx,plan),/READER_TARGET_MISSING/);
 ensureReader(ctx,plan);
 const initial=fs.statSync(plan.target,{bigint:true});
 assert.deepEqual(fs.readFileSync(plan.target),bytes);
 assert.equal(checkReader(ctx,plan),undefined);
 ensureReader(ctx,plan);
 assert.equal(fs.statSync(plan.target,{bigint:true}).mtimeNs,initial.mtimeNs);
 assert.deepEqual(fs.readFileSync(source),bytes);
});

test('reader honors source authority and rejects drift and wrong .exe bytes',windows,t=>{
 const {ctx,facts,source,bytes}=fixture(t);
 for(const action of ['check','withdraw','rollback'])assert.equal(planReader(ctx,action,facts),null);
 assert.equal(planReader({...ctx,supplied:true},'samples',facts),null);
 assert.equal(planReader(ctx,'samples',{...facts,reader:false}),null);
 assert.equal(planReader(ctx,'samples',{...facts,access:{target:false}}),null);
 assert.equal(planReader(ctx,'samples',{...facts,stopped:true}),null);
 assert.throws(()=>planReader({...ctx,rights:'0'.repeat(64)},'samples',facts),/READER_RIGHTS/);
 const exe=source+'.exe';
 fs.writeFileSync(exe,bytes);
 const direct={...facts,packages:{'git.reader':exe}};
 assert.equal(planReader(ctx,'samples',direct),null);
 fs.writeFileSync(exe,Buffer.alloc(bytes.length));
 assert.throws(()=>planReader(ctx,'samples',direct),/READER_SOURCE/);
 const alias=source+'-linked';
 fs.linkSync(source,alias);
 assert.throws(()=>planReader(ctx,'samples',facts),/READER_SOURCE/);
});

test('reader accepts no mixed, partial, linked, relocated or stopped target',windows,t=>{
 const {ctx,facts,source,bytes}=fixture(t);
 const plan=planReader(ctx,'preflight',facts);
 const dir=path.dirname(plan.target);
 fs.mkdirSync(dir,{recursive:true});
 const extra=path.join(dir,'foreign');
 fs.writeFileSync(extra,'retain this file');
 assert.throws(()=>ensureReader(ctx,plan),/READER_TARGET_CONFLICT/);
 assert.equal(fs.readFileSync(extra,'utf8'),'retain this file');
 fs.unlinkSync(extra);
 fs.writeFileSync(plan.target,bytes.subarray(0,2));
 assert.throws(()=>ensureReader(ctx,plan),/READER_TARGET_CONFLICT/);
 assert.deepEqual(fs.readFileSync(plan.target),bytes.subarray(0,2));
 fs.unlinkSync(plan.target);
 fs.linkSync(source,plan.target);
 assert.throws(()=>ensureReader(ctx,plan),/READER_TARGET_CONFLICT|READER_SOURCE/);
 fs.unlinkSync(plan.target);
 assert.throws(()=>ensureReader(ctx,{...plan,target:source+'.exe'}),/READER_PLAN/);
 fs.writeFileSync(source,Buffer.alloc(bytes.length));
 assert.throws(()=>ensureReader(ctx,plan),/READER_SOURCE/);
 fs.writeFileSync(source,bytes);
 const outside=path.join(ctx.home,'outside');
 fs.mkdirSync(outside);
 fs.rmdirSync(dir);
 fs.symlinkSync(outside,dir,'junction');
 assert.throws(()=>ensureReader(ctx,plan),/READER_TARGET_CONFLICT/);
 assert.deepEqual(fs.readdirSync(outside),[]);
 fs.rmdirSync(dir);
 fs.writeFileSync(path.join(ctx.root,'Setup','d1','STOP'),'stopped');
 assert.throws(()=>planReader(ctx,'preflight',facts),/STOPPED/);
 assert.throws(()=>ensureReader(ctx,plan),/STOPPED/);
 assert.equal(fs.existsSync(plan.target),false);
});
