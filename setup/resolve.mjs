// The native parent must authenticate the publisher and verify the download
// before loading this module. These checks never confer execution permission.
import {createHash} from 'node:crypto';
import {lstatSync, readFileSync, readdirSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';

const channelHash = 'e8147ed7ef5ec43b3a024e0fd1d075cba52d7e068b85d6cdf681c909037ed9be';
const repository = 'BohrXD/Engineering-Workflow-Codex';
const repositoryId = 1512546798;
const hex = (value, n) => typeof value === 'string' && value.length === n &&
  /^[0-9a-f]+$/.test(value) && !/^0+$/.test(value);
const size = value => Number.isSafeInteger(value) && value > 0 && value <= 512 * 1024 * 1024;
function need(ok, code = 'WAIT_SOURCE') {
  if (!ok) throw Object.assign(new Error(code), {code});
}

function regular(path, dir) {
  const s = lstatSync(path);
  need(dir ? s.isDirectory() : s.isFile() && s.nlink === 1 && size(s.size));
  return s;
}

function at(root) {
  const absolute = resolve(root);
  for (let path = absolute; ; path = dirname(path)) {
    regular(path, true);
    if (path === dirname(path)) break;
  }
  return absolute;
}

function verified(root, relative, expected) {
  const parts = relative.split('/');
  let file = root;
  for (const part of parts.slice(0,-1)) {
    file = join(file, part);
    regular(file, true);
  }
  file = join(file, parts.at(-1));
  need(regular(file, false).size <= 16 * 1024 * 1024);
  const data = readFileSync(file);
  need(createHash('sha256').update(data).digest('hex') === expected);
  return data;
}

export function readRelease(root) {
  try {
    root = at(root);
    // Only the exact previously reviewed JSON encodings can be parsed.
    const read = (path, hash) => JSON.parse(verified(root,path,hash).toString('utf8'));
    const c = read('setup/channel.json',channelHash);
    const origin = read('release/origin.json',c.origin);
    const layout = read('kit/layout.json',c.layout);
    const approval = read('kit/approval.json',c.approval);
    const desc = 'kit/Engineering-Workflow-' + c.runtime + '-win-x64.release.json';
    const media = read(desc,layout.extra[desc]);
    for (const [path,hash] of Object.entries(c.licenses)) verified(root,path,hash);
    verified(root,'kit/EW-Dependencies/supply.json',c.rid);
    verified(root,'kit/entries/release.json',media.manifest);
    need(c.repository === repository && c.repositoryId === repositoryId);
    need([layout.version,approval.version,media.version].every(v => v === c.runtime));
    need([layout.source,approval.source.commit,media.source.commit].every(v => v === c.source));
    need(layout.archiveSHA256 === c.release && media.artifactDigest === c.release);
    need(layout.rid === c.rid && media.supply.rid === c.rid && media.approval === c.approval);
    for (const key of ['release','rid','source','approval']) need(origin[key] === c[key]);
    need(hex(origin.originMachine,64));
    const {tag,channel,runtime,setup,licenses,asset} = c;
    return {repository,repositoryId,tag,channel,runtime,setup,...origin,licenses,asset};
  } catch { need(false); }
}

// Recompute a Git tree directly from ordinary 100644 files. No Git or
// repository history is needed on a target that received the exact ZIP.
// Git's SHA-1 object IDs identify the tree. SHA-256 authenticates the asset.
function objectId(type, bytes) {
  return createHash('sha1').update(type+' '+bytes.length+'\0').update(bytes).digest();
}
function tree(path, top) {
  const rows = [];
  const seen = new Set();
  for (const name of readdirSync(path)) {
    const file = join(path,name);
    const dir = lstatSync(file).isDirectory();
    regular(file,dir);
    if (top && dir && (name === '.git' || name === '.ew-local')) continue;
    need(!seen.has(name.toLowerCase()));
    seen.add(name.toLowerCase());
    const id = dir ? tree(file,false) : objectId('blob',readFileSync(file));
    const record = Buffer.concat([Buffer.from((dir ? '40000 ' : '100644 ')+name+'\0'),id]);
    rows.push({sort:Buffer.from(name + (dir ? '/' : '')),record});
  }
  need(rows.length);
  rows.sort((a,b) => a.sort.compare(b.sort));
  return objectId('tree',Buffer.concat(rows.map(row => row.record)));
}
export function measureTree(root) {
  try { return tree(at(root),true).toString('hex'); }
  catch { need(false); }
}

export function discover(candidates, pin) {
  need(pin?.repository === repository && pin.repositoryId === repositoryId && Array.isArray(candidates));
  const matches = candidates.filter(r => r?.full_name === repository && r.id === repositoryId &&
    r.owner?.login === 'BohrXD' && r.fork === false);
  need(matches.length === 1);
  return matches[0];
}

function checkRemote(r, pin, asset) {
  need(r);
  discover([r.repo],pin);
  const {ref,tag,commit,release} = r;
  need(ref?.ref === 'refs/tags/'+pin.tag && ref.object?.type === 'tag' && hex(ref.object.sha,40));
  need(tag?.sha === ref.object.sha && tag.tag === pin.tag && tag.object?.type === 'commit' &&
    tag.object.sha === pin.commit && commit?.sha === pin.commit && commit.tree?.sha === pin.tree);
  need(release?.draft === false && release.prerelease === true && release.tag_name === pin.tag &&
    release.target_commitish === pin.commit && Array.isArray(release.assets) && release.assets.length === 3);
  const fields = ['EW.Setup/1',repositoryId,pin.tag,pin.commit,pin.tree];
  for (const name of [asset,'EW-FILES.txt','SHA256SUMS']) {
    const a = release.assets.find(candidate => candidate?.name === name);
    need(a?.state === 'uploaded' && size(a.size) && typeof a.digest === 'string' &&
      a.digest.startsWith('sha256:') && hex(a.digest.slice(7),64));
    need(a.browser_download_url === 'https://github.com/'+repository+'/releases/download/'+pin.tag+'/'+name);
    if (name === asset) need(a.size === pin.size && a.digest === 'sha256:'+pin.sha256);
    fields.push(a.digest.slice(7),a.size);
  }
  need(tag.message === fields.join(' ')+'\n' || tag.message === fields.join(' '));
}

// pin is an independent receipt. observed comes from the parent's freshly
// measured copy. Never construct both from a downloaded channel or command.
export function resolveSource(root, facts = {}) {
  const c = readRelease(root);
  const {channel, version, pin, observed, offline, remote} = facts;
  if (version !== undefined) need(version === c.runtime || version === c.tag,'WAIT_VERSION');
  need(channel === 'preview' || (channel === undefined && version !== undefined),'WAIT_CHANNEL');
  need(pin?.repository === repository && pin.repositoryId === repositoryId && pin.tag === c.tag);
  need(hex(pin.commit,40) && hex(pin.tree,40) && hex(pin.sha256,64) && size(pin.size));
  for (const key of ['repository','repositoryId','tag','commit','tree','sha256','size']) {
    need(observed?.[key] === pin[key]);
  }
  if (offline === false) checkRemote(remote,pin,c.asset);
  else need(offline === true && remote === undefined);
  need(measureTree(root) === pin.tree);
  return {...c,latest:null};
}
