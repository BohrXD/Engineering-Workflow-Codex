"""I18 write agent. Private controller methods, never executable by workers."""
from base64 import b64decode
import hashlib,os
from adapters.isolation import effect,inspect,inventory,path_in,_commit,ref
from core.decode import validate_worker
from core.store import digest,require

def applyProposal(office,ctx,ws,raw,assignment,allowed):
    obj=validate_worker(raw,('PatchProposal',))
    require(obj['assignmentRef']==assignment and obj['attempt']==ctx['attempt'],'SCOPE')
    batch=hashlib.sha256(raw).hexdigest()
    plan=[]
    seen=set()
    with office.store._tx() as tx:
        root,row=inspect(tx,ws,ctx)
        require(row['status']=='READY' and row['base']==obj['base'],'STALE')
        for item in obj['files']:
            name=item['path']
            require(name in allowed and name.upper() not in seen,'SCOPE')
            seen.add(name.upper())
            p=path_in(root,name)
            require(p.parent.is_dir() and not p.is_dir(),'SCOPE')
            require((not p.exists())==(item['action']=='CREATE') and
                    row['files'].get(name)==item['before'],'STALE')
            data=b64decode(item['bytesB64'],validate=True)
            require(len(data)==item['length'] and hashlib.sha256(data).hexdigest()==item['sha256']
                    and '\0' not in data.decode('utf-8'),'IDENTITY')
            plan.append((name,item,data))
    for i,(name,item,data) in enumerate(plan):
        def write(tx,key):
            root,row=inspect(tx,ws,ctx)
            require((i==0 and row['status']=='READY') or
                (i>0 and row['status']=='WRITING' and row['batch']==batch and row['next']==i),'STALE')
            p=path_in(root,name)
            require(row['files'].get(name)==item['before'],'STALE')
            tmp=p.parent/('.ew-'+key)
            with tmp.open('xb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if item['action']=='CREATE':os.rename(tmp,p)
            else:os.replace(tmp,p)
            row.update(status='WRITING',batch=batch,next=i+1)
            row['files'][name]=item['sha256']
            require(row['files']==inventory(root),'STALE')
            if i==len(plan)-1:
                files={n:h for n,h in row['files'].items() if not n.startswith('.git/')}
                row.update(status='CANDIDATE',head=_commit(root,files,row['head']))
                row['files']=inventory(root)
            tx.put('lease',ws['lease'],row)
            return dict(head=row['head'],proposal=ref('PatchProposal',obj),ticket=key)
        result=effect(office,ctx,'WRITE',digest([ws,assignment,batch,name,item]),write)
    return result

