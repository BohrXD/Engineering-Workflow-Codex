// D01-P/1。仅由已核的引导控制器驱动。宿主身份、ACL、安装审查在 PS 入口取证。
// 此模块不从 PATH 启动解释器、不执行安装脚本、不创建用户技能或签发授权。
import * as fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {spawnSync} from 'node:child_process';
import {isDeepStrictEqual as same} from 'node:util';
import {fileURLToPath} from 'node:url';
import {compilePortable,assemble,sourcePool} from './portable.mjs';

const {join,dirname} = path;
const script = fileURLToPath(import.meta.url);
const rightsDigest = 'cb50ef2e395fe0dc00545d9aab8b0e140449368c8528225b7d22c35467fdab40';
const BRO = 'skills/bro/SKILL.md';
const PNPM = 'bmad/node_modules/.pnpm/';
const MAX = 4 << 20;
const INDEX = 16 << 20;
const CHUNK = Buffer.alloc(1 << 20);
const bytes = doc => Buffer.from(JSON.stringify(doc) + '\n');
const digest = data => createHash('sha256').update(data).digest('hex');
const pin = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v) && v !== '0'.repeat(64);
const id = v => typeof v === 'string' && v.length > 0 && v.length <= 256 &&
  v.trim() === v && !/^(?:unknown|null)$/i.test(v) && !/[\0-\x1f]/.test(v);
const natural = n => Number.isSafeInteger(n) && n >= 0;
const object = x => !!x && Object.getPrototypeOf(x) === Object.prototype;
const cmp = (a,b) => Buffer.compare(Buffer.from(a),Buffer.from(b));
const keyOf = g => g.root + '/' + g.path;
function need(condition, reason='MISMATCH') {
  if (!condition) throw Object.assign(new Error(reason),{reason});
}
const reason = e => e.reason || (e.code==='ENOENT' ? 'MISSING' : e.code || 'INVALID');
const subset = (a,b) => object(a) && Object.keys(b).every(k=>same(a[k],b[k]));
const keys = (a,allowed) => object(a) && Object.keys(a).every(k=>allowed.includes(k));
function parse(buf) {
  need(buf.length<=MAX,'LIMIT');
  const text = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buf);
  // JSON.parse 会覆盖同名字段。逐个消耗完整字符串并对比解析后的对象键总数。
  let count=0;
  const value=JSON.parse(text,(_,v)=>{
    if(object(v)) count+=Object.keys(v).length;
    if(typeof v==='number') need(Number.isSafeInteger(v),'NUMBER');
    return v;
  });
  for(const m of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) if(m[1]) count--;
  need(count===0 && object(value),'DUPLICATE');
  return value;
}
function relative(key) {
  need(id(key) && key.normalize('NFC')===key,'PATH');
  for (const part of key.split('/')) {
    need(part && !/[. ]$|[\\:*?"<>|\0-\x1f]/.test(part) &&
      !/^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i.test(part),'PATH');
  }
  return key;
}
function absolute(p) {
  need(typeof p==='string' && /^[A-Za-z]:\\/.test(p) && path.resolve(p)===p,'PATH');
  if(p.length>3) {
    const parts=p.slice(3).split('\\');
    for(const part of parts) relative(part);
    need(!parts.some(part=>/~\d+(?:\.|$)/.test(part)),'ALIAS');
  }
  return p;
}
const stat = p => fs.lstatSync(p,{bigint:true,throwIfNoEntry:false});
const exists = p => !!stat(p);
const identity = s => [s.dev,s.ino,s.birthtimeNs].join('/');
const fingerprint = s => [identity(s),s.nlink,s.size,s.mtimeNs,s.ctimeNs].join('/');
function directories(p,missing=false) {
  const dirs=[];
  for(let at=absolute(p);at!==dirname(at);at=dirname(at)) dirs.push(at);
  for(const k of dirs.reverse()) {
    const info=stat(k);
    if(!info && missing) return false;
    need(info, 'MISSING');
    need(info.isDirectory() && !info.isSymbolicLink(),'REPARSE');
  }
  return true;
}
function plain(p,limit,single=true) {
  const info=stat(p);
  need(info,'MISSING');
  need(info.isFile() && (!single || info.nlink===1n),'IDENTITY');
  need(info.size<=BigInt(limit),'SIZE');
  return info;
}
function opened(p,limit,fn,single=true) {
  const initial=plain(p,limit,single);
  const fd=fs.openSync(p,'r');
  const check=()=>need(fingerprint(initial)===fingerprint(fs.fstatSync(fd,{bigint:true})),'CHANGED');
  try {
    check();
    const result=fn(fd,Number(initial.size));
    check();
    need(fingerprint(initial)===fingerprint(plain(p,limit,single)),'CHANGED');
    return result;
  } finally {fs.closeSync(fd);}
}
function read(p,limit=MAX) {
  directories(dirname(p));
  return opened(p,limit,fd=>fs.readFileSync(fd));
}
function transfer(fd,size,start=0,total=null,sink=null) {
  const hash=createHash('sha256');
  for(let pos=0;pos<size;) {
    const n=fs.readSync(fd,CHUNK,0,Math.min(CHUNK.length,size-pos),start+pos);
    need(n>0,'TRUNCATED');
    const data=CHUNK.subarray(0,n);
    hash.update(data);
    if(total) total.update(data);
    if(sink) sink(data);
    pos+=n;
  }
  return hash.digest('hex');
}
function verify(p,size,hash,single=true) {
  return opened(p,size,(fd,n)=>{
    need(n===size,'SIZE');
    const sha256=transfer(fd,n);
    need(sha256===hash,'DIGEST');
    return {sha256,size:n};
  },single);
}
const rawRights=read(join(dirname(script),'supply-rights.json'));
need(digest(rawRights)===rightsDigest,'RIGHTS');
const policy=parse(rawRights);
const rawLock=read(join(dirname(script),'release.lock.json'));
need(digest(rawLock)===policy.basis.lock,'LOCK');
const lock=parse(rawLock);
const fallback=lock.components.flatMap(c=>c.artifacts.map(a=>({...a,id:c.id})));
fallback.push({root:'skills',id:'bro',path:'bro/SKILL.md',mode:'external',kind:'file',
  count:1,sha256:policy.skills[BRO]});
const recipes=policy.sources;
const packages={opa:recipes.opa};
for(const k of ['archive','reader','sdk']) packages['git.'+k]=recipes.git[k];
for(const {inputs} of recipes.npm.recipes)
  for(const {name} of inputs) packages['npm.'+name]=recipes.npm.packages[name];

function time(value) {
  need(typeof value==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z$/.test(value)
       && Number.isFinite(Date.parse(value)),'TIME');
  return Date.parse(value);
}
function budget(owner,live) {
  const b=owner.budgetControls ?? {pending:false,hardLimitReached:false,rule:{enabled:false}};
  need(b.pending===false && b.hardLimitReached===false && object(live.windows),'BUDGET');
  const items=Object.values(live.windows);
  need(items.length && items.every(n=>natural(n) && n>0 && n<=100),'BUDGET');
  if(same(b.rule,{enabled:false})) return;
  const {enabled,compare,percent}=b.rule;
  need(enabled===true && natural(percent) && percent<=100 && ['LE','LT'].includes(compare)
    && (compare==='LE'?Math.min(...items)>percent:Math.min(...items)>=percent),'BUDGET');
}
function authorize(command,q) {
  need(['preflight','restore','withdraw'].includes(command) && process.platform==='win32'
    && process.arch==='x64' && pin(q.release) && pin(q.rid) && pin(q.device) && id(q.user)
    && id(q.action),'REQUEST');
  const {home,device,user,release,rid,action}=q;
  for(const k of [home,q.archive,q.expanded]) absolute(k);
  const base=join(home,'AppData/Local/EngineeringWorkflow'), ctl=join(base,'Setup');
  const d1=join(ctl,'d1'), ownerPath=join(d1,'owner.json'), livePath=join(d1,'live.json');
  const pinned=new Map();
  function metadata(p,expected) {
    const data=read(p);
    if(expected) need(digest(data)===expected,'EVIDENCE');
    pinned.set(p,fingerprint(stat(p)));
    return parse(data);
  }
  const proof=key=>{
    need(pin(key),'EVIDENCE');
    return metadata(join(ctl,'proofs',key),key);
  };
  const owner=metadata(ownerPath), live=metadata(livePath);
  const {account,session,turn}=owner;
  need([account,session,turn].every(id) && account!==session && owner.home===home &&
    owner.artifactDigest===release && owner.approved===true && owner.source==='app.userMessage'
    && Array.isArray(owner.scope) && owner.scope.some(s=>['READ','RESTORE','INSTALL'].includes(s)),'OWNER');
  need(subset(live,{source:'app.get_usage_limits',session,account,authorized:true,stopped:false,leases:[]}),
    'REVOKED');
  budget(owner,live);
  const review=proof(owner.review);
  const {evidence,approval,...body}=review;
  need(same(proof(evidence),body) && subset(review,{action,home,account,session,turn,
    artifactDigest:release,targetMachine:device}) && pin(review.manifest),'REVIEW');
  const plan=proof(review.supply);
  const {operation,scope,streams,roots,dependencies,https:allowed}=plan;
  need(subset(plan,{schema:'EW.Acquire/1',release,rid,action,device,user,home,account,
    session,turn,rights:rightsDigest}) && id(operation) && natural(plan.reserve)
    && Array.isArray(scope) && scope.includes('READ') && Array.isArray(plan.references)
    && plan.references.every(id),'GRANT');
  need(keys(roots,['tools','skills','skilling','python','bmad','spec','git']) &&
    keys(streams,['external','opa']) && object(plan.packages) && Object.keys(plan.packages).every(k=>
      Object.hasOwn(packages,k) || /^p(?:0|[1-9][0-9]{0,2})$/.test(k) && Number(k.slice(1))<364)
    && typeof plan.reader==='boolean' && Array.isArray(allowed)
    && allowed.every(k=>typeof k==='string' && (k==='portable' || Object.hasOwn(packages,k))) &&
    new Set(allowed).size===allowed.length,'SOURCE_SCOPE');
  const root=join(base,'R'), tag=rid.slice(0,16), slot=join(root,tag);
  for(const p of [dependencies,...Object.values(roots),...Object.values(streams),...Object.values(plan.packages)]) {
    absolute(p);
    for(const dir of [root,ctl]) {
      const rel=path.relative(dir,p);
      need(path.isAbsolute(rel) || rel.startsWith('..'+path.sep) || rel==='..','TARGET_SOURCE');
    }
  }
  const end=time(plan.expires), start=time(live.observedAt);
  need(end<=time(owner.expires),'EXPIRY');
  const anchors=[home,base,ctl,d1,join(ctl,'proofs')].map(p=>[p,identity(stat(p))]);
  const stop=[join(ctl,'STOP'),join(d1,'STOP')];
  function guard(deep=false) {
    const now=Date.now();
    need(now<end && now>=start && now-start<=600000,'EXPIRED');
    need(!stop.some(exists),'STOPPED');
    if(deep) {
      directories(d1);
      for(const [p,identity0] of anchors) need(identity(stat(p))===identity0,'IDENTITY');
    }
    for(const [p,f] of pinned) {
      // 即使按大件分块，也不沿用已换掉的许可、宿主回执或独立审查。
      const st=stat(p);
      need(st && st.isFile() && fingerprint(st)===f,'REVOKED');
    }
  }
  guard(true);
  return {q,plan,owner,review,proof,guard,operation,root,slot,
    journal:join(root,'.'+tag+'.json'),work:join(root,'.'+tag+'.work'),
    retired:join(root,'.'+tag+'.retired'),ownerHash:digest(bytes(account)),
    binding:{source:'app.controller',operation,release,rid,device,user,account}};
}

// 固定的是本版锁、组件、模块、分组及权利语义。完整字节 rid 仍必须来自独立审查。
const catalogue='08f19ef396a53f3d3efcb11d39b52e97224ee5aadc5fc6dd49bc6d11dd78cf86';
function decodeIndex(raw,rid) {
  need(raw.length<=INDEX && digest(raw)===rid,'INDEX_DIGEST');
  const doc=JSON.parse(raw.toString('utf8'));
  need(bytes(doc).equals(raw),'INDEX_ENCODING');
  const {files,dirs,links,streams,relocations,...header}=doc;
  need(digest(bytes(header))===catalogue && same(policy,doc.policy),'CATALOGUE');
  const off={external:0,opa:0,public:0};
  need(same(Object.keys(streams),Object.keys(off)),'STREAMS');
  const names=new Set(), directorySet=new Set(), byKey=new Map(), groups=new Map();
  const add=key=>{
    const name=relative(key).toUpperCase();
    need(!names.has(name),'COLLISION');
    names.add(name);
  };
  const leaf=key=>{
    add(key);
    for(let dir=path.posix.dirname(key);dir!=='.';dir=path.posix.dirname(dir)) directorySet.add(dir);
  };
  for(const g of doc.groups) if(g.mode==='external') groups.set(keyOf(g),{g,rows:[],parts:[]});
  const pub=new Map(Object.entries(policy.skills));
  const omx='tools/bin/node_modules/oh-my-codex/',patch='tools/pure-codex-01/bundle/';
  pub.set(policy.omx.notice,policy.omx.noticeSha256);
  for(const [file,versions] of Object.entries(policy.omx.patches)) {
    pub.set(omx+'dist/'+file,versions.accepted);
    for(const [name,h] of Object.entries(versions)) pub.set(patch+name+'/'+file,h);
  }
  const book=compilePortable(doc,new Set([...pub.keys(),patch+'manifest.json']));
  let last='';
  for(const row of files) {
    const [key,n,h,kind,offset]=row;
    leaf(key);
    need(row.length===5 && cmp(last,key)<0 && natural(n) && pin(h) && natural(offset)
      && Object.hasOwn(off,kind) && off[kind]===offset,'LAYOUT');
    const expected=pub.has(key) || key===patch+'manifest.json' || book.published.has(key)?'public'
      : key===keyOf(recipes.opa)?'opa':'external';
    need(kind===expected && (!pub.has(key) || pub.get(key)===h),'CLASSIFICATION');
    pub.delete(key);
    last=key;
    off[kind]+=n;
    let parent=key;
    while(!groups.has(parent)) {
      parent=path.posix.dirname(parent);
      need(parent!=='.','UNDECLARED');
    }
    const group=groups.get(parent);
    group.rows.push(row);
    group.parts.push([key.slice(parent.length+1),n,h]);
    byKey.set(key,row);
  }
  need(!pub.size,'PUBLIC');
  for(const k of Object.keys(off))
    need(natural(off[k]) && streams[k].size===off[k] && pin(streams[k].sha256),'STREAM_SIZE');
  const aux=policy.supplement;
  need(byKey.get(aux.target+'/package.json')?.[2]===aux.packageSha256 &&
    byKey.get(aux.target+'/'+aux.entry)?.[2]===aux.entrySha256,'SUPPLEMENT');
  let supplement=false;
  last='';
  for(const pair of links) {
    const [key,to]=pair;
    leaf(key);
    need(pair.length===2 && cmp(last,key)<0 && to.startsWith(PNPM) && byKey.has(to+'/package.json'),'LINK');
    last=key;
    if(key===aux.path) {
      need(to===aux.target,'LINK');
      supplement=true;
    } else {
      need(key.startsWith(PNPM),'LINK');
      groups.get(PNPM.slice(0,-1)).parts.push([key.slice(PNPM.length),0,'junction:'+to.slice(PNPM.length)]);
    }
  }
  need(supplement && same([...directorySet].sort(cmp),dirs),'DIRECTORIES');
  for(const d of dirs) add(d);
  need(same(relocations,[...new Set(relocations)].sort(cmp)) &&
    relocations.every(k=>byKey.get(k)?.[3]==='external'),'RELOCATIONS');
  for(const [k,{g,rows,parts}] of groups) {
    need(parts.length===g.count && same([...new Set(rows.map(r=>r[3]))].sort(),g.streams),'GROUP');
    if(g.kind==='file') need(same(parts,[['',g.size,g.sha256]]),'GROUP_FILE');
    else {
      const hash=createHash('sha256');
      let total=0;
      for(const r of parts.sort((a,b)=>cmp(a[0],b[0]))) { hash.update(bytes(r)); total+=r[1]; }
      need(g.size===total && g.sha256===hash.digest('hex'),'GROUP_TREE');
    }
  }
  return {doc,raw,byKey,groups,book};
}

// 默认不联网。只消费受审目录中固定的 URL、字节数和摘要，拒绝降级及非预期跳转。
function request(url) {
  return new Promise((resolve,reject)=>{
    const r=https.get(url,{agent:false,rejectUnauthorized:true,signal:AbortSignal.timeout(180000)},resolve);
    r.on('error',reject);
  });
}
export async function acquire(input,guard,transport=request) {
  // 新来源只能通过已验目录头和当前许可取得。
  if(transport===request) need(Object.values(packages).some(v=>same(v,input)),'SOURCE_SCOPE');
  return download(input,guard,transport);
}
async function download(input,guard,transport=request) {
  const url=input.url??input.source, origin=new URL(url);
  need(origin.protocol==='https:' && !origin.username && !origin.password && !origin.port &&
    !origin.hash && !origin.search && ['github.com','raw.githubusercontent.com','registry.npmjs.org',
      'codeload.github.com','files.pythonhosted.org']
      .includes(origin.hostname),'HTTPS');
  guard(true);
  let response=await transport(url);
  if([301,302,303,307,308].includes(response.statusCode)) {
    response.destroy?.();
    const next=new URL(response.headers.location);
    need(origin.hostname==='github.com' && next.origin==='https://release-assets.githubusercontent.com' &&
      next.pathname.startsWith('/github-production-release-asset/') && !next.username && !next.password,'REDIRECT');
    guard(true);
    response=await transport(next.href);
  }
  try {
    need(response.statusCode===200 && !response.headers['content-encoding'] &&
      (!response.headers['content-length'] || response.headers['content-length']===String(input.size)),'STATUS');
    const data=Buffer.alloc(input.size);
    let offset=0;
    for await(const chunk of response) {
      guard();
      need(chunk.length+offset<=input.size,'SIZE');
      chunk.copy(data,offset);offset+=chunk.length;
    }
    need(offset===input.size && digest(data)===input.sha256,'DOWNLOAD_DIGEST');
    guard(true);
    return data;
  } finally {response.destroy?.();}
}
function tarFiles(raw,meta,expanded) {
  need('sha512-'+createHash('sha512').update(raw).digest('base64')===meta.integrity,'SRI');
  const tar=expanded??gunzipSync(raw,{maxOutputLength:recipes.npm.maxUnpackedBytes});
  const listing=new Map();
  for(let pos=0;pos<tar.length;) {
    const head=tar.subarray(pos,pos+512);
    need(head.length===512,'TAR');
    if(head.every(b=>b===0)) {
      need(tar.subarray(pos).every(b=>b===0),'TAR_TAIL');
      break;
    }
    const field=(at,n)=>head.subarray(at,at+n).toString('utf8').split('\0')[0];
    const prefix=field(345,155);
    const name=(prefix?prefix+'/':'')+field(0,100);
    const size=Number.parseInt(field(124,12),8);
    pos+=512;
    need([0,48].includes(head[156]) && name.startsWith('package/') && natural(size)
      && pos+size<=tar.length,'TAR_MEMBER');
    const k=relative(name.slice(8));
    need(!listing.has(k),'TAR_DUPLICATE');
    listing.set(k,tar.subarray(pos,pos+size));
    pos+=Math.ceil(size/512)*512;
  }
  need(listing.size===meta.count,'TAR_COUNT');
  return listing;
}
function gitFiles(reader,archive,sdk,guard) {
  const cfg=recipes.git;
  function launch(args,maxBuffer) {
    guard(true);
    const result=spawnSync(reader,args.concat(archive),{cwd:dirname(reader),windowsHide:true,
      timeout:120000,maxBuffer,env:{SystemRoot:process.env.SystemRoot,PATH:''}});
    guard(true);
    need(!result.error && result.status===0 && !result.stderr.length,'READER');
    return result.stdout;
  }
  const text=launch(['l','-t7z','-sccUTF-8','-ba','-slt'],16<<20).toString('utf8');
  const members=new Map(), selected=new Map();
  let size=0;
  for(const group of text.trim().split(/\r?\n\r?\n/)) {
    const attrs={};
    for(const line of group.split(/\r?\n/)) {
      const mark=line.indexOf(' = ');
      if(mark>0) attrs[line.slice(0,mark)]=line.slice(mark+3);
    }
    if(attrs.Attributes.includes('D')) continue;
    const key=relative(attrs.Path.replaceAll('\\','/')), n=Number(attrs.Size);
    need(attrs.Encrypted==='-' && natural(n) && !members.has(key) &&
      (size+=n)<cfg.expandedLimitExclusive,'GIT_CONTENTS');
    members.set(key,n);
  }
  need(members.size===cfg.archiveCount,'GIT_COUNT');
  const data=launch(['x','-t7z','-so'],size+1);
  need(data.length===size,'GIT_SIZE');
  let offset=0;
  for(const [key,n] of members) {
    if(cfg.members.some(p=>key===p || key.startsWith(p+'/'))) selected.set('git/'+key,data.subarray(offset,offset+n));
    offset+=n;
  }
  for(const alias of cfg.aliases) {
    // 受审 PortableGit 三个同名派发器与最终本地安装字节不同。
    // 只替换固定档内登记的三项，保留其余成员并按本版树锁复算。
    const original=selected.get('git/'+alias);
    need(original?.length===43880 && selected.has('git/'+cfg.aliasSource),'GIT_ALIAS');
    selected.set('git/'+alias,selected.get('git/'+cfg.aliasSource));
  }
  need(!selected.has('git/'+cfg.sdk.target),'GIT_SDK');
  selected.set('git/'+cfg.sdk.target,sdk);
  return selected;
}
function inputsFor(g) {
  if(g.id==='git') return ['git.reader','git.archive','git.sdk'];
  if(g.id==='opa') return ['opa'];
  const rule=recipes.npm.recipes.find(r=>keyOf(r)===keyOf(g));
  need(rule,'MISSING');
  return rule.inputs.map(item=>'npm.'+item.name);
}
function selectedInputs(ctx,index,required,online) {
  const {guard}=ctx;
  return sourcePool(index.book.packages,packages,ctx.plan,required,{
    guard,
    read(file,meta) {
      if(!directories(dirname(file),true) || !exists(file)) return null;
      return read(file,meta.size);
    },
    async network(meta,names) {
      need(online && ctx.canAcquire,'TARGET_BLOCKED');
      const key=names.find(k=>k.startsWith('git.'));
      const part=key?ctx.gitParts?.get(key.slice(4)):null;
      if(part?.size===meta.size) {
        need(fingerprint(stat(part.file))===part.identity,'GIT_REPLACED');
        return read(part.file,meta.size);
      }
      return download(meta,guard);
    }
  });
}
function encodedSources(ctx,pool) {
  function npm(recipe) {
    const result=new Map(), k=keyOf(recipe);
    for(const item of recipe.inputs) {
      const key='npm.'+item.name;
      const {data,expanded}=pool.get(key);
      const listing=tarFiles(data,packages[key],expanded);
      if(recipe.action==='archive') result.set(k,data);
      if(recipe.action==='tree') for(const [p,b] of listing) result.set(k+'/'+item.prefix+p,b);
      if(recipe.action==='file') result.set(k,listing.get(item.file));
      if(recipe.action==='stock') for(const p of item.files) result.set(k+'/'+p,listing.get(item.prefix+p));
    }
    return result;
  }
  let gitResult;
  return g=>{
    if(g.id==='opa') return new Map([[keyOf(g),pool.get('opa').data]]);
    if(g.id==='git') {
      need(ctx.plan.reader,'READER_PERMISSION');
      const [reader,archive,sdk]=inputsFor(g).map(pool.get);
      if(!reader.file || !archive.file) return {reader,archive,sdk};
      return gitResult??=gitFiles(reader.file,archive.file,sdk.data,ctx.guard);
    }
    return npm(recipes.npm.recipes.find(r=>keyOf(r)===keyOf(g)));
  };
}

function receipt(q) {
  const {release,rid}=q;
  const items=[];
  function add(identity,phase,method,observed,error=null,next='CONTINUE') {
    const code=error?reason(error):next==='EXTRACT_AND_VERIFY'?'ARCHIVE_VERIFIED':'MATCH';
    const state=error?(code==='MISSING'?'MISSING':'DENY'):'READY';
    const evidence={release,rid,identity,phase,method,observed:error?{...observed,error:code}:observed};
    items.push({identity,phase,state,reason:code,evidence,next:error?
      (state==='MISSING'?'PROVIDE_APPROVED_SOURCE':phase==='SOURCE'?'VERIFY_ORIGINAL':'RECHECK_'+phase):next});
  }
  function check(identity,phase,method,fn) {
    try {
      const observed=fn();
      add(identity,phase,method,observed);
      return true;
    } catch(e) {add(identity,phase,method,{},e);return false;}
  }
  const good=()=>items.every(r=>r.state==='READY');
  return {items,good,add,check,finish(ctx){
    return {release,rid,items,state:good()?'READY':'BLOCKED',slot:ctx?.slot??null,operation:ctx?.operation??null};
  }};
}
function checkHost(ctx,out) {
  const {q,owner,proof,plan,binding}=ctx;
  const {host,access,references,operation}=plan;
  const {account,session}=owner;
  const license=out.check('license','AUTHORITY','PROOF',()=>{
    const raw=proof(plan.license);
    need(same(raw,{...binding,rights:rightsDigest,expires:plan.expires,
      allow:['bundle','public','external','opa','host']}),'LICENSE');
    return {sha256:plan.license,rights:rightsDigest};
  });
  const observed=out.check('observation','HOST','PROOF',()=>{
    const {evidence,...facts}=host;
    const when=time(host.observedAt);
    need(when<=Date.now() && Date.now()-when<=600000,'EXPIRED');
    need(same(proof(evidence),{...binding,home:q.home,session,...facts,access,references}),'HOST_PROOF');
    return {sha256:evidence,observedAt:facts.observedAt};
  });
  out.check('host/codex','HOST','APPX',()=>{
    need(observed && subset(host.codex,{name:'OpenAI.Codex',architecture:'x64',signature:'Store',
      server:'app/resources/codex.exe',session,account}),'APP_UNAVAILABLE');
    return {name:host.codex.name,signature:host.codex.signature,sha256:host.evidence};
  });
  out.check('host/superpowers','HOST','SKILLS_LIST',()=>{
    const p=host.superpowers;
    need(observed && subset(p,{pluginId:'superpowers@openai-curated-remote',enabled:true,
      remoteId:'plugins~Plugin_60aea7460bd4819199fd97a9553a5e12'}) && /^7\.\d+\.\d+$/.test(p.version),'PLUGIN');
    return {pluginId:p.pluginId,version:p.version,sha256:host.evidence};
  });
  out.check('target','TARGET','ACL',()=>{
    need(observed && access.target===true && access.preimage===true,'PREIMAGE');
    need(access.pending===null || access.pending===operation,'PENDING');
    need(q.home.length<=66,'HOME_LENGTH');
    directories(ctx.root,true);
    return {home:q.home,device:q.device,units:q.home.length,sha256:host.evidence};
  });
  out.check('binding/bro','TARGET','PREIMAGE',()=>{
    need(observed && access.bro===true,'BRO_PERMISSION');
    const folder=join(q.home,'.codex/skills/bro'), alias=join(q.home,'.agents/skills/bro');
    need(!directories(alias,true),'BRO_ALIAS');
    if(!directories(folder,true)) return {path:folder,prior:'ABSENT',sha256:host.evidence};
    need(same(fs.readdirSync(folder),['SKILL.md']),'BRO_OCCUPIED');
    const raw=read(join(folder,'SKILL.md'));
    need(digest(raw)===policy.skills[BRO],'BRO_CONFLICT');
    return {path:folder,prior:'PRESENT',sha256:digest(raw),size:raw.length};
  });
  return license && observed;
}
function checkMedia(ctx,out) {
  const {q,review}=ctx;
  const trusted=out.check('release','MEDIA','SHA256',()=>{
    directories(dirname(q.archive));
    const size=Number(plain(q.archive,200<<20).size);
    const image=verify(q.archive,size,q.release);
    need(digest(read(join(q.expanded,'release.json')))===review.manifest,'MANIFEST');
    const identity=read(join(q.expanded,'distribution/supply-id.json'));
    need(identity.equals(bytes({rid:q.rid,rights:rightsDigest,schema:'EW.SupplyId/1'})) &&
      digest(read(join(q.expanded,'distribution/supply-rights.json')))===rightsDigest,'SUPPLY_ID');
    return {...image,manifest:review.manifest};
  });
  for(const g of fallback.filter(g=>g.mode==='bundle')) {
    out.check(keyOf(g),'SOURCE','SHA256',()=>{
      const p=join(q.expanded,'media',keyOf(g));
      directories(dirname(p));
      if(keyOf(g)==='tools/bin/node.exe')
        need(p.toLowerCase()===process.execPath.toLowerCase(),'NODE_IMAGE');
      return {...verify(p,g.size,g.sha256),source:'bundle'};
    });
  }
  return trusted;
}
function checkStream(file,kind,index,errors) {
  const {doc}=index;
  const info=doc.streams[kind];
  const total=createHash('sha256');
  let damaged=0;
  const source=opened(file,info.size,(fd,n)=>{
    need(n===info.size,'STREAM_SIZE');
    for(const [key,size,h,stream,offset] of doc.files) {
      if(stream!==kind) continue;
      if(transfer(fd,size,offset,total)!==h) {
        errors.set(key,{reason:'FILE_DIGEST'});
        damaged++;
      }
    }
    const sha256=total.digest('hex');
    need(sha256===info.sha256 || damaged>0,'STREAM_DIGEST');
    return {sha256,size:n,damaged};
  });
  return source;
}
function readLink(p,expected) {
  const actual=fs.readlinkSync(p).replace(/^\\\\\?\\/,'');
  need(path.normalize(actual)===expected && actual===expected,'LINK_TARGET');
}
function tree(root,items,links,base=root,partial=false,extra=[],sourceExclusions=null,nested=null) {
  let interrupted=null;
  // 逐层枚举真实名称，先核节点类型再深入，不跟随任何注册。
  const expected=new Map(items.map(([k,n,h])=>[k,{n,h}]));
  const registrations=new Map(links), allowed=new Set(extra);
  const parents=new Set();
  for(const k of [...expected.keys(),...registrations.keys()])
    for(let p=path.posix.dirname(k);p!=='.';p=path.posix.dirname(p)) parents.add(p);
  directories(root);
  const todo=[''];
  while(todo.length) {
    const parent=todo.pop();
    for(const name of fs.readdirSync(join(root,parent))) {
      if(!parent && name===nested) continue;
      if(sourceExclusions && (sourceExclusions.has(name) || /\.(?:pyc|pyo|log)$/.test(name))) continue;
      const key=parent?parent+'/'+name:name, p=join(root,key), st=stat(p);
      need(st,'CHANGED');
      if(allowed.delete(key)) {need(st.isFile() && st.nlink===1n,'SPECIAL');continue;}
      if(parents.delete(key)) {
        need(st.isDirectory() && !st.isSymbolicLink(),'REPARSE');
        todo.push(key);
      } else if(registrations.has(key)) {
        need(st.isSymbolicLink(),'LINK_TYPE');
        readLink(p,join(base,registrations.get(key)));
        registrations.delete(key);
      } else {
        const item=expected.get(key);
        need(item,'UNDECLARED');
        if(partial && st.isFile() && st.nlink===1n && st.size<BigInt(item.n)) {
          need(!interrupted,'MULTIPLE_INCOMPLETE');
          interrupted={key,size:Number(st.size),identity:fingerprint(st)};
        } else verify(p,item.n,item.h,sourceExclusions===null);
        expected.delete(key);
      }
    }
  }
  need(partial || !(expected.size || registrations.size || parents.size || allowed.size),'INCOMPLETE');
  return {files:items.length-expected.size-Number(!!interrupted),links:links.length-registrations.size,interrupted};
}
function original(base,group,index) {
  const {g,rows}=group;
  const p=join(base,g.path);
  if(!directories(dirname(p),true) || !exists(p)) return false;
  if(g.kind==='file') verify(p,g.size,g.sha256,false);
  else {
    const prefix=keyOf(g)+'/';
    const names=rows.map(([k,n,h])=>[k.slice(prefix.length),n,h]);
    const links=index.doc.links.filter(([k])=>k.startsWith(prefix))
      .map(([k,to])=>[k.slice(prefix.length),to.slice(prefix.length)]);
    const art=fallback.find(a=>keyOf(a)===g.sourceKey);
    need(art,'UNKNOWN_GROUP');
    const ignored=new Set(['.git','.omx','.cache','__pycache__',...(art.exclude??[])]);
    tree(p,names,links,p,false,[],ignored,keyOf(g)==='skills/gstack'?'node_modules':null);
  }
  return true;
}
function marker(ctx,index) {
  const {q,ownerHash,operation}=ctx;
  const {streams,rights}=index.doc;
  return {schema:'EW.Slot/1',rid:q.rid,bin:streams.public.sha256,streams,release:q.release,
    device:q.device,user:q.user,operation,rights,owner:ownerHash};
}
// 未发布目录只能接续同号材料。完整件、正确前缀和未经确认的残件分别处理。
function prefix(file,expected,code) {
  if(!exists(file)) return null;
  const st=plain(file,expected.length);
  const actual=read(file,expected.length);
  need(fingerprint(stat(file))===fingerprint(st) && expected.subarray(0,actual.length).equals(actual),code);
  return actual.length===expected.length ? null : {size:actual.length,identity:fingerprint(st)};
}
function checkSlot(ctx,index,p,partial=false) {
  const {doc,raw}=index;
  directories(p);
  const complete=join(p,'.complete.json'), stored=join(p,'supply.json');
  const staging=partial && !exists(complete);
  ctx.indexPrefix=staging?prefix(stored,raw,'SLOT_INDEX'):null;
  if(!staging) need(read(stored,INDEX).equals(raw),'SLOT_INDEX');
  let mark;
  if(!staging) {
    mark=parse(read(complete));
    const created=marker(ctx,index);
    need(pin(mark.release) && id(mark.operation) &&
         same(mark,{...created,release:mark.release,operation:mark.operation}),'BINDING');
  }
  const extra=['supply.json','.complete.json'];
  ctx.gitParts=staging?gitInventory(ctx,p,extra):new Map();
  if(staging && (ctx.indexPrefix || !exists(stored))) {
    need(fs.readdirSync(p).every(k=>extra.includes(k)),'OUT_OF_ORDER');
    // 旧次序可能先留下已通过 gitInventory 的原号暂存，不能据此放行其他文件。
  }
  ctx.inventory=tree(p,doc.files,doc.links,ctx.slot,staging,extra);
  ctx.inventoryRoot={path:p,id:identity(stat(p))};
  if(ctx.indexPrefix) ctx.inventory.indexPrefix=ctx.indexPrefix.size;
  if(ctx.gitParts.size) ctx.inventory.git=[...ctx.gitParts].map(([key,part])=>({key,size:part.size}));
  return mark;
}
// 只在所有独立行均通过后，按目录原始次序核对三流的实际拼接摘要。
function verifySelection(ctx,index,sources,cached=false) {
  const hashes=new Map(Object.keys(index.doc.streams).map(k=>[k,createHash('sha256')]));
  let ordinal=0;
  for(const [key,n,h,kind] of index.doc.files) {
    if(ordinal++%128===0) ctx.guard(true);
    const sink=hashes.get(kind);
    const src=cached?{file:join(ctx.slot,key),offset:0}:sources.get(key);
    need(src,'SOURCE');
    if(src.data) sink.update(src.data);
    else {
      if(src.version) need(fingerprint(stat(src.file))===src.version,'SOURCE_CHANGED');
      opened(src.file,src.version?Number.MAX_SAFE_INTEGER:n,(fd,size)=>{
        need((src.version || size===n) && transfer(fd,n,src.offset,sink)===h,'SOURCE_CHANGED');
      },!src.original);
    }
  }
  for(const [kind,hash] of hashes) need(hash.digest('hex')===index.doc.streams[kind].sha256,'STREAM_DIGEST');
  ctx.guard(true);
}
async function resolveSources(ctx,index,out,cached,available) {
  const sources=new Map(), errors=new Map(), streams=new Map();
  const {groups,book}=index, {plan}=ctx;
  for(const kind of ['external','opa','public']) {
    const file=kind==='public'?join(plan.dependencies,'supply.bin'):plan.streams[kind];
    if(!file || cached || !available) continue;
    try {
      ctx.guard(true);
      if(!directories(dirname(file),true) || !exists(file)) continue;
      const actual=checkStream(file,kind,index,errors);
      streams.set(kind,{file,version:fingerprint(stat(file))});
      out.add('stream/'+kind,'MEDIA','SHA256',actual,actual.damaged?{reason:'STREAM_DAMAGE'}:null);
    } catch(e) {
      streams.set(kind,{error:e});
      out.add('stream/'+kind,'MEDIA','SHA256',{},e);
    }
  }
  // 不按整组的 streams 齐缺二选一。先按实物祖先得到每一行所需的真实来源，
  // 只为需要的行取得原档。每个来源只请求一次，同一许可失效不得继续排队。
  const choices=new Map(), required=new Set();
  let canFetch=out.good();
  for(const [identity,group] of groups) {
    const {g,rows}=group;
    const choice={routes:new Set(),parts:[]};
    choices.set(identity,choice);
    try {
      need(available,'SOURCE_AUTHORITY');
      if(cached) {choice.routes.add('slot');continue;}
      ctx.guard(true);
      const base=plan.roots[g.root];
      if(base && original(base,group,index)) {
        for(const [key] of rows) sources.set(key,{file:join(base,key.slice(g.root.length+1)),offset:0,original:true});
        choice.routes.add('tree');continue;
      }
      for(const row of rows) {
        const [key,,,kind,offset]=row;
        const stream=streams.get(kind);
        if(stream) {
          if(stream.error || errors.has(key)) throw stream.error || errors.get(key);
          sources.set(key,{...stream,offset});
          choice.routes.add(kind);
        } else if(book.rows.has(key)) {
          for(const part of book.rows.get(key)) if(part.length===5) required.add(part[0]);
          choice.parts.push(row);
          choice.routes.add('portable');
        } else {
          if(g.id==='git') need(plan.reader,'READER_PERMISSION');
          for(const input of inputsFor(g)) required.add(input);
          choice.routes.add('recipe');
        }
      }
    } catch(e) {choice.error=e;canFetch=false;}
  }
  const pool=await selectedInputs(ctx,index,required,canFetch);
  const decode=encodedSources(ctx,pool);
  for(const [identity,{g,rows}] of groups) {
    const choice=choices.get(identity);
    const evidence={provider:g.id,sourceKey:g.sourceKey,version:g.version,license:g.license};
    try {
      if(choice.error) throw choice.error;
      for(const row of choice.parts) {
        ctx.guard();
        sources.set(row[0],{data:assemble(row,book,pool)});
      }
      if(choice.routes.has('recipe')) {
        const decoded=decode(g);
        if(decoded instanceof Map) {
          for(const [key,size,h] of rows) {
            const data=decoded.get(key);
            need(data && data.length===size && digest(data)===h,'RECIPE');
            sources.set(key,{data});
          }
          const count=[...decoded.keys()].filter(k=>k===identity || k.startsWith(identity+'/')).length;
          need(count===rows.length,'EXTRA_MEMBER');
        } else {
          need(g.id==='git' && decoded.reader && decoded.archive && decoded.sdk,'RECIPE');
          ctx.deferredGit=decoded;
          ctx.deferredKeys??=new Set();
          for(const [key] of rows) ctx.deferredKeys.add(key);
          out.add(identity,'SOURCE','ARCHIVE_SHA256',{...evidence,
            archive:recipes.git.archive.sha256,reader:recipes.git.reader.sha256,
            sdk:recipes.git.sdk.sha256},null,'EXTRACT_AND_VERIFY');
          continue;
        }
      }
      const source=[...choice.routes].sort().join('+');
      out.add(identity,'SOURCE','SHA256',{...evidence,count:g.count,size:g.size,sha256:g.sha256,source});
    } catch(e) {out.add(identity,'SOURCE','SHA256',evidence,e);}
  }
  if(out.good() && !ctx.deferredGit) out.check('selection','MEDIA','SHA256',()=>{
    verifySelection(ctx,index,sources,cached);
    return {streams:index.doc.streams,...pool.statistics};
  });
  return sources;
}
function intent(ctx) {
  const {q,operation,ownerHash}=ctx;
  return {schema:'EW.AcquireIntent/1',release:q.release,rid:q.rid,device:q.device,user:q.user,
    operation,owner:ownerHash,slot:ctx.slot};
}
function checkIntent(ctx) {
  need(same(parse(read(ctx.journal)),intent(ctx)),'OTHER_OPERATION');
}
function capacity(ctx,index,cached) {
  const fsinfo=fs.statfsSync(ctx.q.home,{bigint:true});
  const unit=Number(fsinfo.bsize);
  const free=Number(fsinfo.bavail*fsinfo.bsize);
  const round=n=>Math.ceil(n/unit)*unit;
  const {files,dirs,links}=index.doc;
  const data=files.reduce((n,row)=>n+round(row[1]),0);
  const max=Math.max(...files.map(([k])=>join(ctx.work,k).length));
  const aux=ctx.deferredGit ? recipes.git.archive.size+recipes.git.reader.size : 0;
  const peak=ctx.plan.reserve+(cached?0:data+aux+round(index.raw.length)+(dirs.length+links.length+16)*unit);
  need(natural(peak) && free>=peak,'SPACE');
  need(max<32767,'LENGTH');
  return {free,peak,max,unit,volume:path.parse(ctx.q.home).root};
}

function authorizeEffect(command,ctx) {
  const {plan,owner,q}=ctx;
  if(command==='restore') {
    need(plan.scope.includes('RESTORE') && owner.scope.includes('INSTALL')
      && ['samples','stage','restage'].includes(q.action)
      && (q.action==='stage' || owner.scope.includes(q.action.toUpperCase())),'RESTORE_SCOPE');
  } else if(command==='withdraw') {
    need(plan.scope.includes('WITHDRAW') && owner.scope.includes('RESTORE') &&
      !plan.references.length,'REFERENCED');
  }
}
function beforeWrite(ctx) {
  ctx.guard(true);
  const {plan}=ctx;
  need(Date.now()-time(plan.host.observedAt)<=600000,'HOST_EXPIRED');
  need(plan.access.pending===null || plan.access.pending===ctx.operation,'PENDING');
  directories(ctx.root,true);
  if(ctx.rootId) need(identity(stat(ctx.root))===ctx.rootId,'ROOT_CHANGED');
  if(ctx.journalId) need(fingerprint(stat(ctx.journal))===ctx.journalId,'INTENT_CHANGED');
  if(ctx.workId) need(identity(stat(ctx.work))===ctx.workId,'WORK_CHANGED');
}
function create(ctx,p,pump,resume=null) {
  directories(dirname(p));
  beforeWrite(ctx);
  const fd=fs.openSync(p,resume?'r+':'wx');
  try {
    let remaining=resume?.size??0;
    if(resume) need(fingerprint(fs.fstatSync(fd,{bigint:true}))===resume.identity,'CHANGED');
    const previous=resume?Buffer.alloc(CHUNK.length):null;
    pump(chunk=>{
      let pos=0;
      while(remaining && pos<chunk.length) {
        const n=Math.min(remaining,previous.length,chunk.length-pos);
        need(fs.readSync(fd,previous,0,n,null)===n && chunk.subarray(pos,pos+n).equals(previous.subarray(0,n)),
          'INTERRUPTED_CONTENT');
        remaining-=n;pos+=n;
      }
      while(pos<chunk.length) {
        if(pos || chunk.length>=CHUNK.length) beforeWrite(ctx);
        const n=fs.writeSync(fd,chunk,pos,Math.min(CHUNK.length,chunk.length-pos));
        need(n>0,'WRITE');pos+=n;
      }
    });
    need(!remaining && identity(stat(p))===identity(fs.fstatSync(fd,{bigint:true})),'REPLACED');
  } finally {fs.closeSync(fd);}
}
// 两个下载件只能在本次工作目录内独占创建。原号、目录和文件身份都匹配后，
// 才能续写、执行或清退。单独保存每块摘要，撤回时无需联网取得同一前缀。
const gitNames={reader:'.git-reader.exe',archive:'.git-archive.7z'};
function blocks(data) {
  const result=[];
  for(let i=0;i<data.length;i+=CHUNK.length) result.push(digest(data.subarray(i,i+CHUNK.length)));
  return result;
}
function gitOwner(ctx,folder,key,fileId) {
  return {schema:'EW.GitInput/1',request:intent(ctx),folder:identity(stat(folder)),
    fileId,key,sha256:recipes.git[key].sha256};
}
function gitInventory(ctx,folder,extra=[]) {
  const parts=new Map();
  for(const [key,name] of Object.entries(gitNames)) {
    const file=join(folder,name), receipt=file+'.owner', spec=recipes.git[key];
    if(!exists(receipt)) {need(!exists(file),'GIT_OCCUPIED');continue;}
    const {hashes,...owner}=parse(read(receipt));
    need(id(owner.fileId) && same(owner,gitOwner(ctx,folder,key,owner.fileId)) &&
      Array.isArray(hashes) && hashes.length===Math.ceil(spec.size/CHUNK.length) &&
      hashes.every(pin),'GIT_OWNER');
    const part={file,receipt,owner,hashes,receiptId:fingerprint(stat(receipt)),size:null};
    if(exists(file)) {
      const st=plain(file,spec.size);
      need(identity(st)===owner.fileId,'GIT_REPLACED');
      const data=read(file,spec.size);
      need(fingerprint(stat(file))===fingerprint(st),'GIT_REPLACED');
      if(data.length===spec.size) need(digest(data)===spec.sha256,'GIT_DIGEST');
      else need(data.length%CHUNK.length===0 &&
        same(blocks(data),hashes.slice(0,data.length/CHUNK.length)),'GIT_PREFIX');
      part.size=data.length;
      part.identity=fingerprint(st);
      extra.push(name);
    }
    extra.push(name+'.owner');
    parts.set(key,part);
  }
  return parts;
}
function unstageGit(ctx,part) {
  const {file,receipt,identity:version,receiptId}=part;
  if(version) {
    beforeWrite(ctx);
    need(fingerprint(stat(receipt))===receiptId && fingerprint(stat(file))===version,'GIT_REPLACED');
    fs.unlinkSync(file);
  }
  beforeWrite(ctx);
  need(!exists(file) && fingerprint(stat(receipt))===receiptId,'GIT_REPLACED');
  fs.unlinkSync(receipt);
}
function stageGit(ctx,key,data,part) {
  const file=join(ctx.work,gitNames[key]), receipt=file+'.owner';
  const spec=recipes.git[key];
  need(data.length===spec.size && digest(data)===spec.sha256,'GIT_DIGEST');
  if(part && part.size===null) {
    // 上次清退已经删除实物，当前只核实并收回本操作的登记。
    unstageGit(ctx,part);
    part=null;
  }
  if(!part) {
    const hashes=blocks(data);
    need(!exists(file) && !exists(receipt),'GIT_OCCUPIED');
    beforeWrite(ctx);
    const fd=fs.openSync(file,'wx');
    try {
      const owner=gitOwner(ctx,ctx.work,key,identity(fs.fstatSync(fd,{bigint:true})));
      create(ctx,receipt,sink=>sink(bytes({...owner,hashes})));
    } finally {fs.closeSync(fd);}
    part=gitInventory(ctx,ctx.work).get(key);
  }
  need(same(part.hashes,blocks(data)) && fingerprint(stat(receipt))===part.receiptId,'GIT_OWNER');
  if(part.size<spec.size) create(ctx,file,sink=>sink(data),part);
  need(identity(stat(file))===part.owner.fileId,'GIT_REPLACED');
  verify(file,spec.size,spec.sha256);
  return file;
}
function materializeGit(ctx,index,sources) {
  const inputs=ctx.deferredGit;
  const paths={};
  for(const key of ['reader','archive']) {
    const spec=recipes.git[key], input=inputs[key];
    paths[key]=input.file || stageGit(ctx,key,input.data,ctx.gitParts?.get(key));
    verify(paths[key],spec.size,spec.sha256);
  }
  const owned=gitInventory(ctx,ctx.work);
  const entries=gitFiles(paths.reader,paths.archive,inputs.sdk.data,ctx.guard);
  for(const [k,n,h] of index.doc.files) {
    if(!k.startsWith('git/')) continue;
    const data=entries.get(k);
    need(data?.length===n && digest(data)===h,'GIT_RECIPE');
    if(ctx.deferredKeys.has(k)) sources.set(k,{data});
    entries.delete(k);
  }
  need(entries.size===0,'GIT_EXTRA');
  for(const [key,part] of owned) {
    need(!inputs[key].file && part.size===recipes.git[key].size,'GIT_OWNER');
    unstageGit(ctx,part);
  }
}
// 文件身份和真实成员内容都要可追溯。前缀不能从待验证的短件本身推算。
function provePrefix(index,root,partial,source) {
  need(source,'RECONCILE');
  const {key,size}=partial;
  const row=index.byKey.get(key);
  need(row && size<row[1],'INVALID_PREFIX');
  const [,n,h]=row;
  const file=join(root.path,key);
  directories(dirname(file));
  need(identity(stat(root.path))===root.id && fingerprint(plain(file,n))===partial.identity,'PREFIX_IDENTITY');
  let hash;
  if(source.data) {
    need(source.data.length===n && digest(source.data)===h,'SOURCE_CHANGED');
    hash=digest(source.data.subarray(0,size));
  } else {
    directories(dirname(source.file));
    if(source.version) need(fingerprint(stat(source.file))===source.version,'SOURCE_CHANGED');
    hash=opened(source.file,source.version?Number.MAX_SAFE_INTEGER:n,(fd,count)=>{
      need(source.version || count===n,'SIZE');
      need(transfer(fd,n,source.offset)===h,'SOURCE_CHANGED');
      return transfer(fd,size,source.offset);
    },!source.original);
  }
  const facts=verify(file,size,hash);
  need(identity(stat(root.path))===root.id && fingerprint(stat(file))===partial.identity,'PREFIX_IDENTITY');
  return {key,...facts,memberSha256:h,memberSize:n};
}
// 撤回只读获准的本地原件或锁定流，绝不向网络或解档工具申请缺失内容。
async function withdrawalSource(ctx,index,partial) {
  const [key,,,stream,offset]=index.byKey.get(partial.key);
  const root=key.slice(0,key.indexOf('/')), base=ctx.plan.roots[root];
  if(base) {
    const file=join(base,key.slice(root.length+1));
    if(directories(dirname(file),true) && exists(file)) return {file,offset:0,original:true};
  }
  const file=stream==='public'?join(ctx.plan.dependencies,'supply.bin'):ctx.plan.streams[stream];
  if(!file || !directories(dirname(file),true) || !exists(file)) {
    const parts=index.book.rows.get(key);
    need(parts,'RECONCILE');
    const required=new Set(parts.filter(p=>p.length===5).map(p=>p[0]));
    const pool=await selectedInputs(ctx,index,required,false);
    return {data:assemble(index.byKey.get(key),index.book,pool)};
  }
  const spec=index.doc.streams[stream], version=fingerprint(plain(file,spec.size));
  verify(file,spec.size,spec.sha256);
  need(fingerprint(stat(file))===version,'SOURCE_CHANGED');
  return {file,offset,version};
}
function writeMember(ctx,row,src,resume=null) {
  const [key,n,h]=row,dest=join(ctx.work,key);
  if(!resume && exists(dest)) {verify(dest,n,h);return;}
  need(src,'SOURCE');
  if(src.data) {
    need(src.data.length===n && digest(src.data)===h,'CHANGED');
    create(ctx,dest,sink=>sink(src.data),resume);
  } else {
    directories(dirname(src.file));
    if(src.version) need(fingerprint(stat(src.file))===src.version,'SOURCE_CHANGED');
    opened(src.file,src.version?Number.MAX_SAFE_INTEGER:n,(fd,size)=>{
      need(src.version || size===n,'SIZE');
      create(ctx,dest,sink=>need(transfer(fd,n,src.offset,null,sink)===h,'COPY_DIGEST'),resume);
    },!src.original);
  }
  if(resume) verify(dest,n,h);
}
function restore(ctx,index,sources,out) {
  recheckTransaction(ctx,'restore');
  const {work,root,slot,journal}=ctx;
  if(!exists(root)) {beforeWrite(ctx);fs.mkdirSync(root);}
  directories(root);
  ctx.rootId=identity(stat(root));
  if(!exists(journal)) create(ctx,journal,sink=>sink(bytes(intent(ctx))));
  checkIntent(ctx);
  ctx.journalId=fingerprint(stat(journal));
  if(exists(slot)) {
    // 原子发布后、清除意图前中断时只对账。
    const original=checkSlot(ctx,index,slot);
    need(original.operation===ctx.operation,'OTHER_OPERATION');
  } else {
    if(!exists(work)) {beforeWrite(ctx);fs.mkdirSync(work);}
    ctx.workId=identity(stat(work));
    const file=join(work,'supply.json');
    if(ctx.indexPrefix || !exists(file)) create(ctx,file,sink=>sink(index.raw),ctx.indexPrefix);
    need(read(file,INDEX).equals(index.raw),'SLOT_INDEX');
    if(ctx.deferredGit) {
      materializeGit(ctx,index,sources);
      verifySelection(ctx,index,sources);
    }
    // 第一件短文件核实并续完之前，不创建别的业务件。重复 STOP 最多留一个短件。
    const interrupted=ctx.inventory?.interrupted;
    if(interrupted) {
      const {key}=interrupted, source=sources.get(key);
      beforeWrite(ctx);
      need(out.check('resume-prefix','TARGET','SHA256',()=>
        provePrefix(index,ctx.inventoryRoot,interrupted,source)),'PREFIX_UNVERIFIED');
      writeMember(ctx,index.byKey.get(key),source,interrupted);
    }
    for(const key of index.doc.dirs) {
      const p=join(work,key);
      if(!exists(p)) {
        directories(dirname(p));
        beforeWrite(ctx);
        fs.mkdirSync(p);
      }
      need(stat(p).isDirectory(),'NOT_DIRECTORY');
    }
    for(const row of index.doc.files) {
      const key=row[0];
      if(key!==interrupted?.key) writeMember(ctx,row,sources.get(key));
    }
    // 先核实体。注册写入最终绝对地址，工作目录内禁止解引用暂未发布的注册。
    for(const [key,target] of index.doc.links) {
      const p=join(work,key), targetDir=join(work,target), final=join(slot,target);
      directories(targetDir);
      const [,n,h]=index.byKey.get(target+'/package.json');
      verify(join(targetDir,'package.json'),n,h);
      if(!exists(p)) {
        directories(dirname(p));
        beforeWrite(ctx);
        fs.symlinkSync(final,p,'junction');
      }
      readLink(p,final);
    }
    const complete=join(work,'.complete.json');
    if(!exists(complete)) {
      tree(work,index.doc.files,index.doc.links,slot,false,['supply.json']);
      need(read(file,INDEX).equals(index.raw),'SLOT_INDEX');
      ctx.guard(true);
      create(ctx,complete,sink=>sink(bytes(marker(ctx,index))));
    }
    need(same(parse(read(complete)),marker(ctx,index)),'BINDING');
    ctx.guard(true);
    beforeWrite(ctx);
    need(!exists(slot),'OCCUPIED');
    fs.renameSync(work,slot);
    ctx.workId=null;
    need(same(checkSlot(ctx,index,slot),marker(ctx,index)),'POSTCONDITION');
  }
  ctx.guard(true);
  checkIntent(ctx);
  beforeWrite(ctx);
  fs.unlinkSync(journal);
  return {files:index.doc.files.length,dirs:index.doc.dirs.length,links:index.doc.links.length,
    sha256:ctx.q.rid,slot};
}
// 同槽只有一个在办撤回意图。历史按原号定位，摘要不是归属凭据。
// PS 与 Python 引导须共用用户根和槽级互斥，覆盖检查、执行与回执核对。
function archivePaths(ctx,legacy=false) {
  const base=ctx.retired, dir=legacy?base:base+'.'+digest(bytes(ctx.operation));
  return {dir,archived:dir+'.json',pending:base+(legacy?'.intent':'.pending'),
    done:legacy?null:dir+'.done'};
}
function readWithdrawal(ctx,proof,legacy) {
  const record=parse(read(proof));
  const {request,source,folder,transaction}=record;
  need(record.schema===(legacy?'EW.Retire/1':'EW.Retire/2') &&
    (source==='slot' || source==='work' || (!legacy && source===null)) &&
    (source===null?folder===null:id(folder)) &&
    (transaction===null?source==='slot':id(transaction)),'RETIREMENT');
  need(object(request) && pin(request.release) && pin(request.owner) && pin(request.device) &&
    id(request.operation) && id(request.user) &&
    same(request,{...intent(ctx),release:request.release,owner:request.owner,device:request.device,
      user:request.user,operation:request.operation}),'RETIREMENT_BINDING');
  return record;
}
// NTFS 同名文件删除后立即改名，目标名称可能继承旧创建时间。
// 仅跨改名使用卷号、文件号、长度和最后写入，另核原意图及实物内容。
function movedId(st,legacy=false) {
  need(st && st.ino!==0n,'IDENTITY');
  return legacy?identity(st):[st.dev,st.ino,st.size,st.mtimeNs].join('/');
}
function archivedParts(paths,record) {
  const legacy=record.schema==='EW.Retire/1';
  const {folder,transaction,request}=record;
  const moved=exists(paths.dir), filed=exists(paths.archived);
  if(moved) {
    directories(paths.dir);
    need(folder && movedId(stat(paths.dir),legacy)===folder,'NOT_OWNED');
  }
  if(filed) need(transaction && movedId(plain(paths.archived,MAX),legacy)===transaction &&
      same(parse(read(paths.archived)),request),'RECEIPT_CONFLICT');
  need(!filed || !folder || moved,'RECONCILE');
  return {moved,filed,complete:(!folder || moved) && (!transaction || filed)};
}
function reconcile(ctx,command,paths,record,done,legacy=false) {
  need(same(record.request,intent(ctx)),'OTHER_OPERATION');
  need(command==='withdraw','WITHDRAW_PENDING');
  const {moved,filed,complete}=archivedParts(paths,record);
  const {source,folder,transaction}=record;
  const location=folder?(moved?paths.dir:ctx[source]):null;
  if(done) {
    // 旧操作仅核自己的归档，不把后来发布的同版槽认作它的来源。
    need(complete && !exists(ctx.work) && !exists(ctx.journal),'RECONCILE');
  } else {
    need(!paths.done || !exists(paths.done),'OCCUPIED');
    for(const key of ['slot','work'])
      need(exists(ctx[key])===(source===key && !moved),'RECONCILE');
    if(location) {
      directories(location);
      need(movedId(stat(location),legacy)===folder,'NOT_OWNED');
    }
    need(exists(ctx.journal)===(!!transaction && !filed),'RECONCILE');
    if(transaction) {
      need(ctx.plan.access.pending===ctx.operation,'RECONCILE');
      if(!filed) {
        checkIntent(ctx);
        need(movedId(stat(ctx.journal),legacy)===transaction,'RECONCILE');
      }
    }
  }
  const proof=done && !legacy?paths.done:paths.pending;
  return {record,paths,location,moved,filed,done,legacy,proofId:movedId(plain(proof,MAX),legacy)};
}
function retirement(ctx,command) {
  const paths=archivePaths(ctx), old=archivePaths(ctx,true);
  const pending=exists(paths.pending);
  if(exists(old.pending)) {
    const record=readWithdrawal(ctx,old.pending,true);
    const historical=archivedParts(old,record).complete;
    if(!historical || record.request.operation===ctx.operation) {
      need(!pending && !exists(paths.done) && !exists(paths.dir) && !exists(paths.archived),'OCCUPIED');
      return reconcile(ctx,command,old,record,historical,true);
    }
  } else if(command==='withdraw' || !exists(ctx.slot)) {
    // 旧的无凭证材料不归新操作所有。
    need(!exists(old.dir) && !exists(old.archived),'OCCUPIED');
  }
  if(pending) return reconcile(ctx,command,paths,readWithdrawal(ctx,paths.pending,false),false);
  if(exists(paths.done)) return reconcile(ctx,command,paths,readWithdrawal(ctx,paths.done,false),true);
  need(!exists(paths.dir) && !exists(paths.archived),'OCCUPIED');
  return null;
}
function transactionState(ctx,command) {
  const {slot,journal,work,plan}=ctx;
  directories(ctx.root,true);
  const stage=retirement(ctx,command);
  const existing=!stage?.done && exists(slot), pending=exists(journal), staging=exists(work);
  if(!existing && !stage?.done)
    need(!exists(work+'.reader.exe') && !exists(work+'.archive.7z'),'GIT_OCCUPIED');
  if(existing) directories(slot);
  if(staging) directories(work);
  need(!staging || (pending && !existing),'OCCUPIED');
  if(pending) {
    checkIntent(ctx);
    need(plan.access.pending===ctx.operation,'RECONCILE');
  }
  if(command==='withdraw' && !stage) need(existing || pending,'NOT_OWNED');
  const observed={existing,pending,staging,slot,retirement:stage?.done?'DONE':
    stage?.moved || stage?.filed?'MOVED':stage?'PREPARED':null};
  const snapshot=[ctx.root,existing && slot,staging && work,pending && journal]
    .map(p=>p && exists(p)?fingerprint(stat(p)):null);
  return {stage,observed,snapshot};
}
function recheckTransaction(ctx,command) {
  beforeWrite(ctx);
  const current=transactionState(ctx,command);
  need(same(current,ctx.transaction),'TRANSACTION_CHANGED');
  return current;
}
function withdraw(ctx,index) {
  const {slot,work,journal}=ctx;
  need(!ctx.plan.references.length,'REFERENCED');
  const initial=recheckTransaction(ctx,'withdraw');
  let stage=initial.stage;
  const prior=stage?stage.location:initial.observed.existing?slot:initial.observed.staging?work:null;
  if(prior) {
    const mark=checkSlot(ctx,index,prior,stage?stage.record.source==='work':prior===work);
    if(ctx.inventory.interrupted || ctx.withdrawPrefix) {
      const checked=ctx.withdrawPrefix;
      need(checked && same(ctx.inventory.interrupted,checked.partial) &&
        same(ctx.inventoryRoot,checked.root),'RECONCILE');
      provePrefix(index,checked.root,checked.partial,checked.source);
    }
    if(mark) need(same(mark,marker(ctx,index)),'NOT_OWNED');
  }
  recheckTransaction(ctx,'withdraw');
  if(!stage) {
    const record={schema:'EW.Retire/2',request:intent(ctx),
      source:!prior?null:prior===work?'work':'slot',folder:prior?movedId(stat(prior)):null,
      transaction:initial.observed.pending?movedId(stat(journal)):null};
    create(ctx,archivePaths(ctx).pending,sink=>sink(bytes(record)));
    stage=retirement(ctx,'withdraw');
    need(same(stage.record,record),'NOT_OWNED');
  }
  const {paths,record,proofId}=stage;
  function refresh() {
    const current=retirement(ctx,'withdraw');
    need(current?.proofId===proofId && same(current.record,record),'NOT_OWNED');
    return current;
  }
  if(!stage.done && record.folder && !stage.moved) {
    beforeWrite(ctx);
    stage=refresh();
    need(!stage.moved && !stage.filed && !stage.done,'RECONCILE');
    fs.renameSync(stage.location,paths.dir);
    stage=refresh();
  }
  if(!stage.done && record.transaction && !stage.filed) {
    beforeWrite(ctx);
    stage=refresh();
    need(!stage.filed && !stage.done && (!record.folder || stage.moved),'RECONCILE');
    fs.renameSync(journal,paths.archived);
    stage=refresh();
  }
  if(!stage.done) {
    // 目录和原 journal 全部归位后，最后一次改名才释放槽级撤回意图。
    beforeWrite(ctx);
    stage=refresh();
    need(!stage.legacy && !stage.done && (!record.folder || stage.moved) &&
      (!record.transaction || stage.filed) && !exists(paths.done),'RECONCILE');
    fs.renameSync(paths.pending,paths.done);
    stage=refresh();
  }
  need(stage.done,'RECONCILE');
  return {retained:record.folder?paths.dir:paths.archived,sha256:ctx.q.rid,operation:ctx.operation};
}
async function preflight(command,ctx,out) {
  const {q,plan,slot,work}=ctx;
  const available=checkHost(ctx,out);
  const media=checkMedia(ctx,out);
  out.check('permission','AUTHORITY','SCOPE',()=>{
    authorizeEffect(command,ctx);
    return {operation:ctx.operation,action:q.action,scope:plan.scope};
  });
  let cached=false, index;
  const target=out.check('transaction','TARGET','INTENT',()=>{
    ctx.transaction=transactionState(ctx,command);
    ctx.retiring=ctx.transaction.stage;
    return ctx.transaction.observed;
  });
  const {existing,pending,staging}=ctx.transaction?.observed??{};
  out.check('index','MEDIA','SHA256',()=>{
    const base=target && ctx.retiring?.record.source==='slot'?ctx.retiring.location:
      target && existing?slot:plan.dependencies;
    const raw=read(join(base,'supply.json'),INDEX);
    index=decodeIndex(raw,q.rid);
    return {size:raw.length,sha256:q.rid,lock:index.doc.lock,rights:index.doc.rights};
  });
  if(!index) {
    // 仅索引不可用时按本版变换清单定位缺失目标。保留原键，但不冒充观测摘要。
    const migrated=new Map([
      ['tools/gstack/node_modules','skills/gstack/node_modules'],
      ['spec/bin/specify.exe','spec/bin/specify.cmd'],
      ['spec/venv/Scripts/python.exe','spec/venv/Scripts/python.cmd'],
      ['spec/venv/Scripts/specify.exe','spec/venv/Scripts/specify.cmd']
    ]);
    for(const g of fallback) if(g.mode!=='bundle') {
      const sourceKey=keyOf(g);
      out.add(migrated.get(sourceKey)??sourceKey,'SOURCE','SHA256',
        {provider:g.id,sourceKey,requires:'index'},{reason:'MISSING'});
    }
    return {};
  }
  for (const mod of Object.values(index.doc.modules)) out.check('module/'+mod.id,'MEDIA','SHA256',()=>{
    const p=join(q.expanded,mod.path);
    directories(dirname(p));
    return verify(p,mod.size,mod.sha256);
  });
  if(target && (existing || staging || ctx.retiring?.location)) {
    cached=out.check('inventory','TARGET','INVENTORY',()=>{
      const location=ctx.retiring?.location??(existing?slot:work);
      const mark=checkSlot(ctx,index,location,ctx.retiring?ctx.retiring.record.source==='work':!existing);
      if(pending && mark) need(same(mark,marker(ctx,index)),'STALE_INTENT');
      if(command==='withdraw' && mark) need(same(mark,marker(ctx,index)),'NOT_OWNED');
      return {...ctx.inventory,complete:!!mark};
    }) && existing;
  }
  if(command==='withdraw') {
    const partial=ctx.inventory?.interrupted;
    if(partial) try {
      need(available && media && out.good(),'RECONCILE');
      const source=await withdrawalSource(ctx,index,partial);
      const root=ctx.inventoryRoot;
      const facts=provePrefix(index,root,partial,source);
      ctx.withdrawPrefix={root,partial,source};
      out.add('prefix','TARGET','SHA256',facts);
    } catch(e) {out.add('prefix','TARGET','SHA256',{},e);}
    return {index};
  }
  ctx.canAcquire=out.good();
  const sources=await resolveSources(ctx,index,out,cached,available && media);
  if(ctx.gitParts?.size) out.check('git-stage','TARGET','IDENTITY',()=>{
    for(const [key,part] of ctx.gitParts) {
      const input=ctx.deferredGit?.[key];
      need(input && !input.file && same(part.hashes,blocks(input.data)),'GIT_SOURCE_CHANGED');
    }
    return {operation:ctx.operation,keys:[...ctx.gitParts.keys()]};
  });
  const interrupted=ctx.inventory?.interrupted;
  if(interrupted) {
    const {key,size}=interrupted;
    if(ctx.deferredKeys?.has(key)) {
      out.add('prefix','TARGET','ARCHIVE_SHA256',{key,size,archive:recipes.git.archive.sha256,
        reader:recipes.git.reader.sha256,sdk:recipes.git.sdk.sha256},null,'EXTRACT_AND_VERIFY');
    } else out.check('prefix','TARGET','SHA256',()=>
      provePrefix(index,ctx.inventoryRoot,interrupted,sources.get(key)));
  }
  out.check('capacity','TARGET','STATFS',()=>capacity(ctx,index,cached));
  return {index,sources,cached,pending};
}
export async function run(command,q) {
  const out=receipt(q);
  let ctx;
  if(!out.check('authority','AUTHORITY','REVIEW',()=>{
    ctx=authorize(command,q);
    return {sha256:ctx.owner.review,operation:ctx.operation,scope:ctx.plan.scope};
  })) return out.finish();
  try {
    const {index,sources,cached,pending}=await preflight(command,ctx,out);
    ctx.guard(true);
    if(out.good() && command==='restore') {
      if(!cached || pending) out.add('restore','RESULT','INVENTORY',restore(ctx,index,sources,out));
      else recheckTransaction(ctx,'restore');
    }
    if(out.good() && command==='withdraw')
      out.add('withdraw','RESULT','RENAME',withdraw(ctx,index));
    ctx.guard(true);
  } catch(e) {out.add('failure','RESULT','RECONCILE',{operation:ctx.operation},e);}
  return out.finish(ctx);
}
if(process.argv[1]===script) {
  try {
    const data=[];
    let total=0;
    for await(const b of process.stdin) {
      total+=b.length;
      need(total<=MAX,'LIMIT');
      data.push(b);
    }
    const q=parse(Buffer.concat(data));
    need(process.argv.length===3 && dirname(dirname(script))===q.expanded,'ENTRY');
    const result=await run(process.argv[2],q);
    process.stdout.write(bytes(result));
    process.exitCode=result.state==='READY'?0:2;
  } catch(error) {
    process.stdout.write(bytes({state:'BLOCKED',reason:reason(error)}));
    process.exitCode=2;
  }
}
