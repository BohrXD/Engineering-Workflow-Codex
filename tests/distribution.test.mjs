import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {discover, readRelease, resolveSource, measureTree} from '../setup/resolve.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const file = path => readFileSync(new URL('../' + path, import.meta.url));
const digest = data => createHash('sha256').update(data).digest('hex');
const repository = 'BohrXD/Engineering-Workflow-Codex';
const repo = {full_name:repository, id:1512546798, owner:{login:'BohrXD'}, fork:false};
const pin = {repository, repositoryId:repo.id, tag:'v1.2.0-d01.7.setup.3', commit:'1'.repeat(40),
  tree:measureTree(root), sha256:'2'.repeat(64), size:180000000};
const facts = {channel:'preview', pin, observed:{...pin}, offline:true};
const rejected = (code, fn) => assert.throws(fn, e => e.code === code);
const resolve = overrides => resolveSource(root, {...facts,...overrides});

test('EW by itself never warrants executing a search result', () => {
  const fake = {...repo,id:101};
  rejected('WAIT_SOURCE', () => discover([repo]));
  rejected('WAIT_SOURCE', () => discover([fake],pin));
  rejected('WAIT_SOURCE', () => discover([repo],{...pin,repositoryId:101}));
  rejected('WAIT_SOURCE', () => discover([{...repo,owner:{login:'Else'}}],pin));
  rejected('WAIT_SOURCE', () => discover([{...repo,fork:true}],pin));
  assert.deepEqual(discover([fake,repo],pin), repo);
});

test('previously approved exact offline copies cannot claim to be latest', () => {
  const local = resolve({});
  assert.equal(local.latest, null);
  assert.equal(local.runtime,'1.2.0-d01.7');
  assert.equal(local.setup,'1.0.0-preview.3');
  assert.equal(local.tag,pin.tag);
  assert.equal(local.asset,'EW-1.2.0-d01.7-Setup-1.0.0-preview.3-win-x64.zip');
  const old = {...pin,tag:'v'+local.runtime};
  rejected('WAIT_SOURCE', () => resolve({pin:old,observed:old}));
  rejected('WAIT_VERSION', () => resolve({version:old.tag}));
  const prior = {...pin,tag:'v'+local.runtime+'.setup.2'};
  rejected('WAIT_SOURCE', () => resolve({pin:prior,observed:prior}));
  rejected('WAIT_VERSION', () => resolve({version:prior.tag}));
  assert.equal(resolve({version:pin.tag}).setup,local.setup);
  assert.equal(resolve({channel:undefined,version:local.runtime}).tag,pin.tag);
  for(const channel of ['stable',undefined]) rejected('WAIT_CHANNEL', () => resolve({channel}));
  rejected('WAIT_VERSION', () => resolve({version:'1.2.0-d01.6'}));
  rejected('WAIT_SOURCE', () => resolve({pin:undefined}));
  rejected('WAIT_SOURCE', () => resolve({offline:false}));
  for (const [key,value] of Object.entries({repository:'fake/EW',repositoryId:4,tag:'main',
    commit:'a'.repeat(40),tree:'b'.repeat(40),sha256:'c'.repeat(64),size:7})) {
    rejected('WAIT_SOURCE', () => resolve({observed:{...pin,[key]:value}}));
  }
  const wrong = {...pin,tree:'c'.repeat(40)};
  rejected('WAIT_SOURCE', () => resolve({pin:wrong,observed:wrong}));
});

test('first-party terms and unchanged upstream notices are distinct release inputs', () => {
  const local = readRelease(root);
  assert.equal(local.release,'3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82');
  assert.equal(local.rid,'48156dc779c732928131281d8f1bd9e79fcf4cbcbea1c4eb52f583cfded187b0');
  assert.match(local.originMachine,/^[0-9a-f]{64}$/);
  const origin = JSON.parse(file('release/origin.json'));
  assert.deepEqual(Object.keys(origin).sort(),['approval','originMachine','release','rid','source']);
  assert.equal(origin.approval,digest(file('kit/approval.json')));
  assert.equal(origin.source,JSON.parse(file('kit/approval.json')).source.commit);
  for (const path of ['LICENSE','NOTICE.md','kit/notices/F2-rights-notices.txt',
    'kit/notices/F2-rights-pdf-notices.txt','src/docs/许可.md','kit/entries/licenses.json']) {
    assert.equal(local.licenses[path],digest(file(path)));
  }
  assert.equal(Object.keys(local.licenses).length,6);
  const terms = file('LICENSE').toString();
  for (const term of ['LicenseRef-EW-MITNC-NC-ND-1.0','Claude','Anthropic','noncommercial',
    'modify','redistribute','separate','GitHub','third-party','prior']) assert.ok(terms.includes(term),term);
});

test('online evidence ties the annotated tag and all three GitHub assets to local bytes', () => {
  const {asset} = readRelease(root);
  const meta = {fileHash:'3'.repeat(64),fileSize:20000,sumsHash:'4'.repeat(64),sumsSize:250};
  const assets = [[asset,pin.sha256,pin.size],['EW-FILES.txt',meta.fileHash,meta.fileSize],
    ['SHA256SUMS',meta.sumsHash,meta.sumsSize]].map(([name,hash,size]) => ({
      name,size,digest:'sha256:'+hash,state:'uploaded',
      browser_download_url:'https://github.com/'+repository+'/releases/download/'+pin.tag+'/'+name
    }));
  const message = ['EW.Setup/1',repo.id,pin.tag,pin.commit,pin.tree,pin.sha256,pin.size,
    meta.fileHash,meta.fileSize,meta.sumsHash,meta.sumsSize].join(' ')+'\n';
  const ref = {ref:'refs/tags/'+pin.tag,object:{type:'tag',sha:'5'.repeat(40)}};
  const remote = {repo,ref,tag:{sha:ref.object.sha,tag:pin.tag,message,object:{type:'commit',sha:pin.commit}},
    commit:{sha:pin.commit,tree:{sha:pin.tree}},
    release:{draft:false,prerelease:true,tag_name:pin.tag,target_commitish:pin.commit,assets}};
  const online = value => resolve({remote:value,offline:false});
  assert.equal(online(remote).tag,pin.tag);
  for (const mutate of [
    r=>r.repo.id++, r=>r.ref.object.sha='1'.repeat(40), r=>r.tag.object.sha='7'.repeat(40),
    r=>r.tag.message+='extra',r=>r.commit.tree.sha='6'.repeat(40),r=>r.release.tag_name='latest',
    r=>r.release.prerelease=false,r=>r.release.draft=true,r=>r.release.target_commitish='9'.repeat(40),
    r=>r.release.assets.pop(),r=>r.release.assets[0].size++,r=>r.release.assets[1].digest='sha256:bad',
    r=>r.release.assets[2].browser_download_url='https://invalid.example/SHA256SUMS'
  ]) {
    const candidate = structuredClone(remote);
    mutate(candidate);
    rejected('WAIT_SOURCE', () => online(candidate));
  }
});

test('the acquisition script and release automation select the same setup as the channel', () => {
  const {asset,tag,setup} = readRelease(root);
  const workflow = file('.github/workflows/preview.yml').toString();
  const acquire = file('release/Acquire-EW.ps1').toString();
  assert.ok(workflow.includes("tags: ['"+tag+"']"));
  assert.ok(workflow.includes('TAG: '+tag+'\n'));
  assert.ok(workflow.includes('$dir/'+asset+'"'));
  assert.ok(acquire.includes("$tag = '"+tag+"'"));
  assert.ok(acquire.includes("$asset = '"+asset+"'"));
  assert.ok(file('Install-EW.ps1').toString().includes("tag='"+tag+"'"));
  assert.ok(file('NOTICE.md').toString().includes('EW Setup '+setup+' '));
});
