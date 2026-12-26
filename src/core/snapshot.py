"""Non-executing, read-authorized inventory of a stable independent directory."""
from pathlib import Path
import hashlib,os,re,stat,unicodedata
from adapters.discovery import inspect_project
from core.store import digest,require


def safe_relative(name):
    require(type(name) is str and name and unicodedata.normalize('NFC',name)==name,'IDENTITY')
    for part in name.split('/'):
        require(part and part[-1] not in ' .' and not re.search(r'[\\:*?"<>|\x00-\x1f]',part),'SCOPE')
        require(not re.match(r'^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)',part,re.I),'SCOPE')
    return name


def _identity(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,getattr(s,"st_birthtime_ns",s.st_ctime_ns))


def _probe(p,allow):
    require(allow(p) is True,'SCOPE')
    s=p.lstat()
    require(not (stat.S_ISLNK(s.st_mode) or
                 getattr(s,'st_file_attributes',0)&stat.FILE_ATTRIBUTE_REPARSE_POINT),'IDENTITY')
    require(stat.S_ISDIR(s.st_mode) or (stat.S_ISREG(s.st_mode) and s.st_nlink==1),'IDENTITY')
    return s


def _read(p,allow,metadata=False):
    before=_probe(p,allow)
    require(stat.S_ISREG(before.st_mode),'IDENTITY')
    buf=bytearray()
    sha=hashlib.sha256()
    with p.open('rb') as stream:
        require(_identity(before)==_identity(os.fstat(stream.fileno())),'IDENTITY')
        while chunk:=stream.read(1<<18):
            if metadata:
                require(len(buf)+len(chunk)<=4*1024*1024,'SCOPE')
                buf.extend(chunk)
            sha.update(chunk)
        require(_identity(before)==_identity(os.fstat(stream.fileno())),'STALE')
    require(_identity(before)==_identity(_probe(p,allow)),'STALE')
    return bytes(buf) if metadata else (sha.hexdigest(),before)


def _head(root,allow):
    # Resolve only loose or packed local heads, without executing repository hooks.
    git=root/'.git'
    try:s=_probe(git,allow)
    except FileNotFoundError:return 'NO_GIT'
    require(stat.S_ISDIR(s.st_mode),'IDENTITY')
    head=_read(git/'HEAD',allow,True).decode('ascii').strip()
    if head.startswith('ref: '):
        ref=safe_relative(head[5:])
        require(ref.startswith('refs/heads/'),'IDENTITY')
        path=git/ref
        try:
            for parent in list(path.parents)[::-1]:
                if parent.is_relative_to(git):_probe(parent,allow)
            head=_read(path,allow,True).decode('ascii').strip()
        except FileNotFoundError:
            try:packed=_read(git/'packed-refs',allow,True).decode().splitlines()
            except FileNotFoundError:packed=[]
            found=[line.split(' ')[0] for line in packed if line.endswith(' '+ref)]
            require(len(found)<=1,'IDENTITY')
            if not found:return 'UNBORN'
            head=found[0]
    require(re.fullmatch('(?:[a-f0-9]{40}|[a-f0-9]{64})',head),'IDENTITY')
    return head


def _index(root,allow):
    git=root/'.git'
    try:
        directory=_probe(git,allow)
    except FileNotFoundError:
        return {}
    require(stat.S_ISDIR(directory.st_mode),'IDENTITY')
    try:_probe(git/'index.lock',allow)
    except FileNotFoundError:pass
    else:raise ValueError('STALE')
    # Conservative fingerprint includes the exact on-disk index and split-index
    # bases. Do not spawn git status or refresh the original repository.
    require(allow(git) is True,'SCOPE')
    entries={}
    for p in git.iterdir():
        folded=p.name.casefold()
        if folded=='index' or folded.startswith('sharedindex.'):
            require(folded==p.name and folded not in entries,'IDENTITY')
            sha,_=_read(p,allow)
            entries[p.name]=sha
    return entries


def captureSnapshot(root,policy,decisions,authorize_read,*,record=None,after_scan=None):
    """Caller supplies isolated, write-fenced root. Scan twice and fail on drift.
    Identity evidence lives outside the source. No ignored/untracked content is
    silently dropped. Only the root .git control directory is metadata.
    """
    root=Path(root)
    require(type(policy) is str and re.fullmatch('[a-f0-9]{64}',policy),'SCOPE')
    inspect_project(root,authorize_read)
    def scan():
        rows=[];seen=set();dirs={};identities={}
        head=_head(root,authorize_read)
        index=_index(root,authorize_read)
        def visit(directory):
            start=_probe(directory,authorize_read)
            require(stat.S_ISDIR(start.st_mode),'IDENTITY')
            dirs[str(directory.relative_to(root))]=_identity(start)
            for p in directory.iterdir():
                name=safe_relative(p.relative_to(root).as_posix())
                require(name.upper() not in seen,'CONFLICT')
                seen.add(name.upper())
                if p.name.casefold()=='.git':
                    require(p==root/'.git','IDENTITY')
                    continue
                st=_probe(p,authorize_read)
                if stat.S_ISDIR(st.st_mode):
                    visit(p);continue
                value,prior=_read(p,authorize_read)
                require(_identity(st)==_identity(prior),'STALE')
                fact={'path':name,'identity':[str(v) for v in _identity(prior)]}
                h=digest(fact)
                ref={'kind':'Identity','key':h,'version':'1.0.0','digest':h}
                rows.append(dict(path=name,bytes=prior.st_size,digest=value,identityRef=ref,purpose='input'))
                identities[h]=fact
            require(_identity(start)==_identity(_probe(directory,authorize_read)),'STALE')
        visit(root)
        require(head==_head(root,authorize_read),'STALE')
        require(index==_index(root,authorize_read),'STALE')
        return head,index,sorted(rows,key=lambda r:r['path'].encode()),dirs,identities
    result=scan()
    if after_scan:after_scan()
    require(result==scan(),'STALE')
    head,index,rows,dirs,identities=result
    if record:
        for row in rows:
            ref=row['identityRef'];record(ref,identities[ref['digest']])
    return dict(files=rows,head=head,dirty=digest([head,index,rows]),policy=policy,answers=digest(decisions))

