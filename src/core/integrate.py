"""I23 isolated, receipt-bound integration followed by independent normal-entry checks."""
import hashlib,os
from core.store import require,digest
from core.decode import canonical,validate_typed
from core.prejoin import validateJoinInput
from core.evidence import checked
from adapters.isolation import inspect,effect,ref,path_in,inventory,_git,_commit

def verifyJoin(baseInput,extraProof,*,office,ctx,workspace,positions,consumers,run,resolve,
               actor,edition='C',verify=None):
    """run(root,head,subject,consumer) is the pinned I18 normal-entry executor.
    It supplies a Check with command, output, independent oracle and effect proofs.
    Source workspaces and the integration workspace are exclusive controller leases.
    """
    base=validateJoinInput(baseInput,extraProof,edition=edition,verify=verify)
    require(set(consumers)==set(base['checksRequired']) and
            len(positions)==len(base['deliveries']) and len(set(map(tuple,positions)))==len(positions),'MISSING')
    require(all(value['contract'] in base['contracts'] and value['entry'] and value['oracle']
                for value in consumers.values()),'SCOPE')
    require({digest(v['contract']) for v in consumers.values()}==set(map(digest,base['contracts'])),'MISSING')
    target=digest([base,extraProof,workspace,positions,consumers,actor])
    def sources(tx):
        rows=[]
        for k,r in zip(positions,base['deliveries'],strict=True):
            live=tx.get('attempt',k[:2])
            require(k[0]==ctx['run'] and live==dict(number=k[2],status='REVIEWED'),'STALE')
            d=tx.get('delivery',k);dispatch=tx.get('dispatch',k)
            require(d and ref('Delivery',d['value'])==r and d['value']['grade']=='REVIEWED'
                    and dispatch['intent']['epoch']==tx.epoch and
                    d['subject']['author']!=actor and dispatch['assignment']['worker']!=actor,'IDENTITY')
            src,lease=inspect(tx,dispatch['intent']['workspace'])
            require(lease['head']==d['value']['commit'] and lease['base']==base['baseline']
                    and lease['status']=='CANDIDATE','STALE')
            rows.append((src,lease,d['value']))
        return rows
    def merge(tx,key):
        root,row=inspect(tx,workspace,ctx)
        require(row['status']=='READY' and row['base']==base['baseline'],'STALE')
        candidates=sources(tx)
        seen=set();plans=[];heads=[]
        for src,lease,d in candidates:
            require(row['initial']==lease['initial'],'STALE')
            for f in d['files']:
                name=f['path']
                require(name.upper() not in seen and row['files'].get(name)==f['startDigest'],'CONFLICT')
                seen.add(name.upper())
                data=path_in(src,name).read_bytes()
                require(hashlib.sha256(data).hexdigest()==f['digest'],'IDENTITY')
                plans.append((path_in(root,name),data))
        for src,lease,d in candidates:
            files={n:h for n,h in lease['files'].items() if not n.startswith('.git/')}
            h=_commit(root,files,row['initial'],origin=src)
            require(h==d['commit'],'IDENTITY')
            heads.append(h)
        head=heads[0]
        for right in heads[1:]:
            tree=_git(root,'merge-tree','--write-tree',head,right)
            head=_git(root,'commit-tree',tree,'-p',head,'-p',right,'-m','approved join')
        _git(root,'read-tree',head)
        for dst,data in plans:
            tmp=dst.parent/('.join-'+key)
            with tmp.open('xb') as f:f.write(data)
            os.replace(tmp,dst)
        _git(root,'update-ref','HEAD',head,row['initial'])
        for h in heads:_git(root,'merge-base','--is-ancestor',h,head)
        for dst,data in plans:
            name=dst.relative_to(root).as_posix()
            require(_git(root,'hash-object','--no-filters','--stdin',data=dst.read_bytes())
                    ==_git(root,'rev-parse',head+':'+name),'IDENTITY')
        row.update(head=head,files=inventory(root),status='VERIFYING')
        tx.put('lease',workspace['lease'],row)
        return dict(head=head,tree=_git(root,'rev-parse',head+'^{tree}'),root=str(root))
    merged=effect(office,ctx,'INTEGRATE',target,merge)
    h=digest([target,merged])
    checked_items=[]
    for name,c in consumers.items():
        # run takes an independent TEST ticket at process launch, outside the join lock.
        check=run(merged['root'],merged['head'],h,name,c)
        require(check['key']==name and check['sourceRef']==c['entry']
                and check['expected']==c['oracle'],'SCOPE')
        checked(check,resolve,h,actor)
        trace=resolve(check['rawRef'])
        require(trace['consumer']==name and trace['normalEntry'] is True and trace['stub'] is False
                and trace['forbidden']==[] and trace['contract']==c['contract']
                and trace['head']==merged['head'] and trace['effectProof'] and
                resolve(trace['effectProof']) is not None and
                digest(resolve(trace['effectProof']))==trace['effectProof']['digest'],'EVIDENCE')
        checked_items.append(check)
    def finish(tx,key):
        sources(tx)
        root,row=inspect(tx,workspace,ctx)
        require(row['status']=='VERIFYING' and row['head']==merged['head'],'STALE')
        result=validate_typed(canonical(dict(deliveries=base['deliveries'],head=row['head'],
                    checks=checked_items,grade='CONTROLLED')),'Join')
        row['status']='JOINED'
        tx.put('lease',workspace['lease'],row)
        tx.once('join',ref('Join',result),result)
        return result
    return effect(office,ctx,'VERIFY',digest([h,checked_items]),finish)

