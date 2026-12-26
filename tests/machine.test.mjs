import {test} from 'node:test';
import assert from 'node:assert/strict';
import {inspectReadiness, observeTree, directoryKey, paths, readIdentity} from '../setup/machine.mjs';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
test('empty profile observed without any installation writes, shared names and owner limits',t=>{
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'ewplan-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const ctx={home,release:'c'.repeat(64),rid:'a'.repeat(64),bro:'b'.repeat(64),aliases:['engineering-workflow']};
 const first=observeTree(ctx);
 assert.equal(first.installed,'empty');assert.deepEqual(fs.readdirSync(home),[]);
 fs.mkdirSync(path.join(home,'.agents/skills/engineering-workflow'),{recursive:true});
 fs.mkdirSync(path.join(home,'.codex/skills/bro'),{recursive:true});
 fs.writeFileSync(path.join(home,'.codex/skills/bro/SKILL.md'),'foreign');
 const r=observeTree(ctx);
 assert(r.issues.includes('SKILL_CONFLICT:engineering-workflow'));
 assert(r.issues.includes('BRO_CONFLICT'));
 fs.mkdirSync(paths(home).a1,{recursive:true});
 fs.writeFileSync(path.join(paths(home).a1,'active.json'),'{');
 assert.throws(()=>observeTree(ctx));
});
test('missing plugin, capabilities, host or storage are collected, not skipped',()=>{
 const x=inspectReadiness({issues:['DISK','HOST'],desktop:false},null);
 for(const key of ['DISK','HOST','NATIVE_HOST']) assert(x.includes(key));
 assert(!x.includes('OK'));
});
test('Win32 folder identity uses the same full volume and object IDs as the existing Python runtime',{skip:process.platform!=='win32'},()=>{
 const dir=process.cwd();
 const q=spawnSync('python',['-I','-B','-c','import os,json;s=os.stat(".");print(json.dumps([str(s.st_dev),str(s.st_ino),str(s.st_birthtime_ns)]))'],{encoding:'utf8'});
 assert.equal(q.status,0);
 const b=readIdentity(dir);
 assert.deepEqual(b,JSON.parse(q.stdout));
 assert.match(directoryKey(b),/^[a-f0-9]{64}$/);
});

test('preflight respects the release lock and outstanding intents',t=>{
 const facts={authorized:true,leases:[],access:{target:true,bro:true,preimage:true}};
 for(const version of ['7.0.0','7.01.0','7.1.01','7.1.0','7.2.0','8.0.0']){
  const got=inspectReadiness({issues:[],desktop:true},{...facts,host:{superpowers:{enabled:true,version}}},'check');
  assert.equal(got.includes('SUPERPOWERS'),!['7.1.0','7.2.0'].includes(version),version);
 }
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'ewplan-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const ctx={home,release:'c'.repeat(64),rid:'a'.repeat(64)};
 const {control,supply}=paths(home);
 fs.mkdirSync(path.join(control,'d1'),{recursive:true});
 fs.mkdirSync(supply,{recursive:true});
 fs.writeFileSync(path.join(control,'d1/bro.json'),'{"phase":"RETIRING"}');
 assert.equal(observeTree(ctx).pending,'bro');
 fs.writeFileSync(path.join(supply,'.aaaaaaaaaaaaaaaa.retired.pending'),'{}');
 assert.equal(observeTree(ctx).unknown,true);
 fs.writeFileSync(path.join(control,'d1/bro.json'),'{"phase":"RETIRED"}');
 assert.equal(observeTree(ctx).pending,'withdrawal');
 fs.writeFileSync(path.join(control,'setup.db'),'bad');
 assert.equal(observeTree(ctx).unknown,true);
});
