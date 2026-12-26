// EW.Portable/1。所有输入均来自调用方已核目录头。只在内存中按确切偏移取字节，
// 不将归档内名称解释成文件路径，也不启动安装脚本、包管理器或其他程序。
import {createHash} from 'node:crypto';
import {gunzipSync,inflateRawSync} from 'node:zlib';

const MAX=320*1024*1024;
const natural=x=>Number.isSafeInteger(x) && x>=0;
const digest=b=>createHash('sha256').update(b).digest('hex');
const hosts=['registry.npmjs.org','files.pythonhosted.org','codeload.github.com'];
function need(test,reason='RECIPE') {
  if(!test) throw Object.assign(new Error(reason),{reason});
}
function literal(value) {
  need(typeof value==='string' && value.length<=16*1024*1024,'BASE64');
  const data=Buffer.from(value,'base64');
  need(data.toString('base64')===value,'BASE64');
  return data;
}
function verifyPackages(packages) {
  const keys=Object.keys(packages), urls=new Set(), hashes=new Set();
  need(keys.length && keys.length<=512,'PACKAGE_COUNT');
  let downloaded=0, expanded=0;
  for(let i=0;i<keys.length;i++) {
    const meta=packages['p'+i];
    need(meta && Object.keys(meta).sort().join(',')==='expanded,format,sha256,size,source','PACKAGE_FIELDS');
    const u=new URL(meta.source);
    need(u.protocol==='https:' && hosts.includes(u.hostname) && !u.username && !u.password &&
      !u.port && !u.search && !u.hash && u.href===meta.source && !urls.has(u.href),'PACKAGE_URL');
    need(/^[0-9a-f]{64}$/.test(meta.sha256) && !hashes.has(meta.sha256),'PACKAGE_ID');
    urls.add(u.href);hashes.add(meta.sha256);
    const wheel=u.hostname==='files.pythonhosted.org';
    need(meta.format===(wheel?'raw':'gzip') && (!wheel ||
      (u.pathname.endsWith('.whl') && meta.size===meta.expanded)),'PACKAGE_FORMAT');
    for(const n of [meta.size,meta.expanded]) need(natural(n) && n>0 && n<=MAX,'PACKAGE_SIZE');
    downloaded+=meta.size;expanded+=meta.expanded;
    need(downloaded<=512*1024*1024 && expanded<=1024*1024*1024,'PACKAGE_TOTAL');
  }
}
export function compilePortable({files,portable},oldPublic) {
  need(portable.schema==='EW.Portable/1' && Object.keys(portable).sort().join(',')==='packages,public,rows,schema');
  const {packages}=portable, rows=new Map(), used=new Set(), published=new Set();
  verifyPackages(packages);
  need(Array.isArray(portable.public) && Array.isArray(portable.rows),'RECIPE_ROWS');
  let i=0, j=0;
  for(const [number,[key,size,,kind]] of files.entries()) {
    if(oldPublic.has(key)) continue;
    if(portable.public[j]===number) {
      need(kind==='public','PUBLIC');
      published.add(key);j++;continue;
    }
    if(key.startsWith('git/') || key.startsWith('tools/bin/node_modules/@openai/codex/') ||
      key==='tools/bin/node_modules/bun/bin/bun.exe' || kind==='opa') continue;
    const row=portable.rows[i++];
    need(kind==='external' && Array.isArray(row) && row.length===2 && row[0]===number &&
      Array.isArray(row[1]) && row[1].length && !rows.has(key),'RECIPE_ROWS');
    let n=0;
    for(const part of row[1]) {
      need(Array.isArray(part),'SEGMENT');
      if(part.length===1) n+=literal(part[0]).length;
      else {
        const [pid,start,length,codec,count]=part;
        need(part.length===5 && typeof pid==='string' && Object.hasOwn(packages,pid) &&
          part.slice(1).every(natural) && count<=MAX && start<=packages[pid].expanded-length,'RANGE');
        need(codec===0 && length===count || codec===1 && packages[pid].format==='raw','CODEC');
        n+=count;
        used.add(pid);
      }
      need(n<=size && n<=MAX,'OUTPUT_SIZE');
    }
    need(n===size,'OUTPUT_SIZE');
    rows.set(key,row[1]);
  }
  need(i===portable.rows.length && j===portable.public.length && used.size===Object.keys(packages).length,
    'RECIPE_COVERAGE');
  return {packages,rows,published};
}
function verified(data,meta) {
  need(Buffer.isBuffer(data) && data.length===meta.size && digest(data)===meta.sha256,'PACKAGE_DIGEST');
  if(meta.integrity) need('sha512-'+createHash('sha512').update(data).digest('base64')===meta.integrity,'SRI');
}
function expand(data,meta) {
  if(meta.format==='raw') return data;
  const {buffer,engine}=gunzipSync(data,{info:true,maxOutputLength:meta.expanded});
  need(buffer.length===meta.expanded && engine.bytesWritten===data.length,'EXPANDED_SIZE');
  return buffer;
}
export function assemble([key,size,hash],book,pool) {
  const parts=book.rows.get(key);
  need(parts,'RECIPE_MISSING');
  const buffers=parts.map(part=>{
    if(part.length===1) return literal(part[0]);
    const [pid,start,length,codec,n]=part;
    const source=pool.get(pid).expanded;
    need(start<=source.length-length,'RANGE');
    const data=source.subarray(start,start+length);
    if(!codec) return data;
    const {buffer,engine}=inflateRawSync(data,{info:true,maxOutputLength:Math.max(1,n)});
    need(buffer.length===n && engine.bytesWritten===length,'DEFLATE');
    return buffer;
  });
  const data=buffers.length===1?buffers[0]:Buffer.concat(buffers);
  need(data.length===size && digest(data)===hash,'MEMBER_DIGEST');
  return data;
}

// 同一原件跨配方只展开一次。旧键与 p 键的许可分别判，同一摘要并不转授来源。
export async function sourcePool(packages,legacy,plan,required,{read,network,guard}) {
  const registry=new Map(), byHash=new Map(), jobs=new Set(), queue=[];
  for(const table of [packages,legacy]) for(const [key,meta] of Object.entries(table)) {
    const url=meta.url??meta.source;
    let job=byHash.get(meta.sha256);
    if(!job) {
      job={url,meta,keys:[],permissions:new Set()};
      byHash.set(meta.sha256,job);
    }
    need(job.url===url && job.meta.size===meta.size,'SOURCE_COLLISION');
    if(table===legacy) job.legacy=meta;
    job.keys.push(key);registry.set(key,job);
  }
  for(const key of required) {
    const job=registry.get(key);
    need(job,'UNKNOWN_PACKAGE');
    job.permissions.add(key);
    // 明确使用旧生产配方的同一材料时，必须保留原有批准。
    if(Object.hasOwn(packages,key)) for(const other of job.keys)
      if(Object.hasOwn(legacy,other)) job.permissions.add(other);
    jobs.add(job);
  }
  const statistics={archives:jobs.size,downloaded:0,downloadBytes:0,expanded:0};
  function accept(job,data,file) {
    verified(data,job.meta);
    if(job.legacy && job.meta!==job.legacy) verified(data,job.legacy);
    const expanded=job.meta.format?expand(data,job.meta):null;
    if(expanded) statistics.expanded+=expanded.length;
    job.result={data,file,expanded};
  }
  for(const job of jobs) {
    guard(true);
    try {
      const local=new Map();
      let body=null, file=null;
      for(const name of job.keys) {
        const path=plan.packages[name];
        if(path && !local.has(path)) {
          const data=read(path,job.meta);
          if(data) {
            verified(data,job.meta);
            body=data;file=path;
          }
          local.set(path,!!data);
        }
        // 只复用实际读到并且核验通过的缓存。相同缺失路径的每个键仍须独立获准。
        if(local.get(path) || (!path && !job.permissions.has(name))) continue;
        const scope=Object.hasOwn(packages,name)?'portable':name;
        need(plan.https.includes(scope),!path && job.keys.length>1?'PACKAGE_PERMISSION':'MISSING');
      }
      if(body) accept(job,body,file);
      else queue.push(job);
    } catch(error) {job.error=error;}
  }
  // 先核本地输入和全部缺口，再发出有具体授权的外取请求。撤权时等已开始的请求退出。
  const ready=![...jobs].some(job=>job.error);
  let cursor=0, stopped, firstFailure;
  async function worker() {
    while(ready && !stopped && !firstFailure && cursor<queue.length) {
      const job=queue[cursor++];
      try {
        guard(true);
        const data=await network(job.meta,job.keys);
        guard(true);
        accept(job,data,null);
        statistics.downloaded++;statistics.downloadBytes+=data.length;
      } catch(error) {
        job.error=error || Error('REQUEST_FAILED');
        firstFailure??=job;
        try {guard(true);} catch(e) {stopped??=e;}
      }
    }
  }
  await Promise.all(Array.from({length:Math.min(6,queue.length)},worker));
  if(stopped)throw stopped;
  guard(true);
  // 组装时仍可取回每个已在途请求的真实结果。未启动项保留首错原因，不能冒充缺包。
  const skipped=firstFailure?'NOT_STARTED':'INCOMPLETE_SOURCES';
  for(;cursor<queue.length;cursor++) {
    queue[cursor].error=Object.assign(new Error(skipped,{cause:firstFailure?.error}),{reason:skipped});
  }
  return {statistics,get(key) {
    const job=registry.get(key);
    need(jobs.has(job),'UNKNOWN_PACKAGE');
    if(job.error)throw job.error;
    need(job.result,'MISSING');
    return job.result;
  }};
}
