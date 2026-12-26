"""I18 controller-only workspaces. Import authorized bytes, never source Git config/history.
The host provisions an exclusive parent. Only the controller may write beneath it.
"""
from pathlib import Path
import hashlib, os, shutil, subprocess, stat
from core.snapshot import _probe, _read, safe_relative
from core.store import digest, ident, require
from core.tickets import _live

def ref(kind,value):
    h=digest(value)
    return dict(kind=kind,key=h,digest=h,version='1.0.0')

def effect(office,ctx,action,target,execute,resources=(),*,reserve=None,payload=None):
    """ctx is trusted controller state, never read from a proposal."""
    store=office.store
    ticket,_=office.reserve(ctx['run'],ctx['card'],ctx['attempt'],action,target,
        ctx['grantRef'],ctx['epoch'],store.seq(),resources=resources,apply=reserve,payload=payload)
    require(ticket is not None,'USED')
    key=ticket['ticketId']
    office.consume(ticket,action,target)
    # Crash or uncertain effect leaves USED/PENDING for I21, never auto-retry.
    with store._tx() as tx:
        current=tx.get('ticket',key)
        require(current=={**ticket,'state':'USED'} and
                tx.get('outbox',key)['status']=='PENDING','USED')
        office._check(tx,current)
        require(_live(current['expires']),'REVOKED')
        result=execute(tx,key)
        tx.record(digest(['effect',key]),{'ticket':key,'result':digest(result)},tx.seq)
    office.settle(key,0,'confirmed')
    return result

def _private(p):
    return True  # Used only after controller has checked the isolated root.

def _dir(p):
    require(p.is_absolute() and '..' not in p.parts and p.resolve(strict=True)==p,'IDENTITY')
    for x in (*reversed(p.parents),p):
        st=_probe(x,_private)
        require(stat.S_ISDIR(st.st_mode),'IDENTITY')
    return [str(st.st_dev),str(st.st_ino),str(getattr(st,'st_birthtime_ns',st.st_ctime_ns))]

def path_in(root,name):
    parts=safe_relative(name).split('/')
    require(all(part.lower() not in ('.git','.codex','.agents') and '~' not in part for part in parts),'SCOPE')
    p=root
    for part in parts:
        if p.exists():
            names={a.name.upper():a.name for a in p.iterdir()}
            require(names.get(part.upper(),part)==part,'IDENTITY')
        p=p/part
        try:_probe(p,_private)
        except FileNotFoundError:pass
    return p

def inventory(root):
    _dir(root)
    result={}
    def walk(p):
        for x in p.iterdir():
            st=_probe(x,_private)
            name=x.relative_to(root).as_posix()
            safe_relative(name)
            if stat.S_ISDIR(st.st_mode):walk(x)
            else:
                require(name.lower() not in ('.git/objects/info/alternates','.git/commondir'),'IDENTITY')
                result[name]=_read(x,_private)[0]
    walk(root)
    return result

def _git(root,*args,data=b''):
    env={k:os.environ[k] for k in ('SystemRoot','PATH','TEMP','TMP') if k in os.environ}
    env.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM='1',GIT_TERMINAL_PROMPT='0',
        GIT_AUTHOR_NAME='EW',GIT_COMMITTER_NAME='EW',GIT_AUTHOR_EMAIL='ew@example.invalid',
        GIT_COMMITTER_EMAIL='ew@example.invalid',GIT_AUTHOR_DATE='2001-01-01T00:00:00Z',
        GIT_COMMITTER_DATE='2001-01-01T00:00:00Z',GIT_ATTR_NOSYSTEM='1')
    exe=Path(shutil.which('git')).resolve(strict=True)
    require(not exe.is_relative_to(root),'IDENTITY')
    return subprocess.run([str(exe),'-c','core.hooksPath='+os.devnull,'-c','core.fsmonitor=false',
        '-c','core.autocrlf=false',*args],cwd=root,env=env,input=data,
        capture_output=True,check=True,timeout=60).stdout.decode().strip()

def _commit(root,files,parent=None,*,origin=None):
    # Plumbing ignores project filters, ignore files, hooks and user settings.
    rows=bytearray()
    for name in sorted(files):
        data=path_in(origin or root,name).read_bytes()
        require(hashlib.sha256(data).hexdigest()==files[name],'STALE')
        blob=_git(root,'hash-object','-w','--stdin',data=data)
        rows.extend(('100644 '+blob+'\t'+name+'\0').encode())
    _git(root,'read-tree','--empty')
    _git(root,'update-index','-z','--index-info',data=bytes(rows))
    tree=_git(root,'write-tree')
    commit=_git(root,'commit-tree',tree,*(['-p',parent] if parent else []),'-m','verified snapshot')
    if origin is None:_git(root,'update-ref','HEAD',commit)
    return commit

def prepareSandbox(office,ctx,source,baseline,parent,lease,resources,allow):
    source,parent=Path(source),Path(parent)
    require(allow(source) is True and _dir(source) and _dir(parent),'SCOPE')
    require(not parent.is_relative_to(source) and not source.is_relative_to(parent),'SCOPE')
    require(ident(lease).isalnum() and not (parent/lease).exists(),'IDENTITY')
    root=parent/lease
    ids=sorted(set([ident(x) for x in resources]+['ws.'+digest(str(root).upper())]))
    target=digest([str(source),digest(baseline),str(root),ids])
    pending=dict(root=str(root),resources=ids,status='PREPARING',base=digest(baseline))
    def hold(tx,t):
        tx.claim(ids,lease)
        tx.once('lease',lease,{**pending,'ticket':t['ticketId']})
    def create(tx,key):
        require(tx.get('lease',lease)=={**pending,'ticket':key},'IDENTITY')
        root.mkdir()
        _git(root,'init','-q','--template=','-b','isolated')
        files={}
        for row in baseline['files']:
            name=row['path']
            dst=path_in(root,name)
            src=source
            for part in name.split('/'):
                src=src/part
                _probe(src,allow)
            sha,st=_read(src,allow)
            from core.snapshot import _identity
            fact=dict(path=name,identity=[str(x) for x in _identity(st)])
            require(sha==row['digest'] and row['identityRef']==ref('Identity',fact),'STALE')
            dst.parent.mkdir(parents=True,exist_ok=True)
            with dst.open('xb') as f:f.write(src.read_bytes())
            files[name]=sha
        head=_commit(root,files)
        identity=ref('WorkspaceIdentity',[str(root),_dir(root)])
        objects=ref('Identity',_dir(root/'.git/objects'))
        ws=dict(identity=identity,objects=objects,lease=lease,resources=ids)
        tx.put('lease',lease,dict(ws=ws,root=str(root),base=digest(baseline),head=head,initial=head,
            files=inventory(root),status='READY',owner=[ctx[x] for x in ('run','card','attempt','epoch')]))
        return ws
    return effect(office,ctx,'PREPARE',target,create,reserve=hold,payload=pending)

def inspect(tx,ws,ctx=None):
    row=tx.get('lease',ws['lease'])
    require(row and row['ws']==ws and row['status']!='RETIRED','IDENTITY')
    if ctx:require(row['owner']==[ctx[x] for x in ('run','card','attempt','epoch')],'SCOPE')
    root=Path(row['root'])
    require(ref('WorkspaceIdentity',[str(root),_dir(root)])==ws['identity'] and
            ref('Identity',_dir(root/'.git/objects'))==ws['objects'],'IDENTITY')
    require(inventory(root)==row['files'],'STALE')
    return root,row

def preview(office,ctx,ws,peer):
    """Import verified peer bytes into this isolated object store only."""
    require(ws['lease']!=peer['lease'],'IDENTITY')
    def merge(tx,key):
        root,row=inspect(tx,ws,ctx)
        src,other=inspect(tx,peer)
        require(row['status']==other['status']=='CANDIDATE' and row['base']==other['base']
                and row['initial']==other['initial'] and row['owner'][::3]==other['owner'][::3]
                and ws['objects']!=peer['objects'],'IDENTITY')
        files={n:h for n,h in other['files'].items() if not n.startswith('.git/')}
        right=_commit(root,files,row['initial'],origin=src)
        require(right==other['head'],'IDENTITY')
        _git(root,'read-tree',row['head'])
        try:tree=_git(root,'merge-tree','--write-tree',row['head'],right)
        except subprocess.CalledProcessError as exc:
            if exc.returncode!=1:raise
            tree=None
        row['files']=inventory(root)
        tx.put('lease',ws['lease'],row)
        return tree
    tree=effect(office,ctx,'INTEGRATE',digest([ws,peer]),merge)
    require(tree is not None,'CONFLICT')
    return tree

def retire(office,ctx,ws):
    """Fence and release resources. Retain immutable evidence for owner cleanup."""
    def close(tx,key):
        root,row=inspect(tx,ws,ctx)
        require(row['status']!='WRITING','CONFLICT')
        row['status']='RETIRED'
        tx.release(ws['resources'],ws['lease'])
        tx.put('lease',ws['lease'],row)
        return ws['identity']
    return effect(office,ctx,'CLOSE',digest(ws),close)

PROFILE=['-c','windows.sandbox="mxc"','-c',
         'permissions.ew.filesystem={":minimal"="read",":workspace_roots"="read"}',
         '-c','permissions.ew.network.enabled=false']

def runApproved(codex,root,procedure,registry):
    """Controller-owned registry maps procedure ID to a pinned executable, digest and fixed argv."""
    exe,sha,args=registry[ident(procedure)]
    require(Path(exe).is_absolute() and _read(Path(exe),_private)[0]==sha,'IDENTITY')
    require(Path(codex).is_absolute() and _dir(root),'IDENTITY')
    env={k:os.environ[k] for k in ('SystemRoot','SystemDrive','WINDIR','ProgramData','ProgramFiles','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP','PATH') if k in os.environ}
    return subprocess.run([str(codex),*PROFILE,'sandbox','--include-managed-config','-P','ew',
        '--',str(exe),*args],cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=90)

