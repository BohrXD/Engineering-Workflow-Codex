"""I40. Local investigation before public research. No history becomes an approval."""
from datetime import datetime,timezone
from core.decode import canonical,validate_typed
from core.store import digest,require
from adapters.isolation import ref
from core.incidents import _evidence
from core.snapshot import safe_relative
from core.trace import file_id

def active(tx,incident):
    origin=tx.get('evidence',incident['origin'])
    current=tx.get('incident',incident['id'])
    require(current==incident and origin and origin['project']==tx.project
            and ref('Origin',origin)==incident['origin'] and
            incident['state'] not in ('STOPPED','RESOLVED') and
            incident['id'] in tx.get('scope',['incident',origin['run']],{}),'STALE')
    return origin

def findPrecedent(store,incident,baseline,*,sources,normal,pattern,versions,conditions,
                  lookup,permit,common=False):
    """sources and normal are references to attested local trace locations.
    lookup(tx,domain,pattern) is a controller-owned scoped *index* reader, not full text.
    """
    require(type(pattern) is str and pattern.strip(),"SCOPE")
    target=digest([incident,digest(baseline),sources,normal,pattern,versions,conditions,common])
    with store._tx() as tx:
        require(permit(tx,'LOOKUP',target) is True,'REVOKED')
        origin=active(tx,incident)
        require(origin['snapshotRef']['digest']==digest(baseline) and
                incident['state'] in ('CAPTURED','INVESTIGATING'),'STALE')
        require(sources and normal and versions,'MISSING')
        by_path={f['path']:f for f in baseline['files']}
        for group,items in [('local',sources),('normal',normal)]:
            for link in items:
                rec=tx.get('evidence',link)
                require(rec and link==ref('Evidence',rec) and rec['project']==tx.project
                        and rec['snapshot']==origin['snapshotRef'] and rec['role']==group,'IDENTITY')
                name=safe_relative(rec['path'])
                require(rec['symbol'] and rec['version'] and rec['entry'] and
                        rec['node']==file_id(name) and rec['version'] in versions,'MISSING')
                if name not in by_path:
                    proof=rec['absence']
                    require(tx.get('evidence',proof)==dict(missing=name,baseline=digest(baseline))
                            and proof==ref('Evidence',tx.get('evidence',proof)),'EVIDENCE')
                else:
                    require(by_path[name]['identityRef']==rec['identityRef'] and
                            by_path[name]['digest']==rec['digest'],'IDENTITY')
        prior=[];excluded=[];searched=[]
        for domain in [('project',tx.project)]+([('common',None)] if common else []):
            if permit(tx,'LOOKUP',digest([target,list(domain)])) is not True:continue
            searched.append(domain[0])
            for meta in lookup(tx,domain,pattern):
                require((meta['domain'],meta['owner'])==domain,'SCOPE')
                if meta['pattern']!=pattern:continue
                if not meta['visible'] or meta['revoked']:continue
                reason=None
                if datetime.fromisoformat(meta['expires'])<=datetime.now(timezone.utc):reason='EXPIRED'
                elif not set(meta['versions']) or not set(meta['versions'])<=set(versions):reason='VERSION'
                elif not set(meta['preconditions'])<=set(conditions) or set(meta['exclusions'])&set(conditions):reason='CONDITION'
                elif meta['verified'] is not True:reason='UNVERIFIED'
                elif meta['conflict']:reason='CONFLICT'
                if reason:
                    excluded.append(_evidence(tx,'Evidence',dict(reason=reason,revision=meta['revision'],domain=domain[0])))
                else:
                    prior.append(_evidence(tx,'Evidence',dict(candidate=meta['artifact'],basis=origin['snapshotRef'],
                              revision=meta['revision'],domain=domain[0],mustReproduce=True)))
        ir=_evidence(tx,'Incident',incident)
        result=validate_typed(canonical(dict(incident=ir,local=sources,normal=normal,
                             prior=prior,excluded=excluded)),'PriorArt')
        r=_evidence(tx,'PriorArt',result)
        op=digest(['recall',target,r,searched])
        body=dict(report=r,domains=searched,pattern=pattern,hits=len(prior))
        if not tx.previous(op,body):
            tx.put('incident',incident['id'],{**incident,'state':'INVESTIGATING'})
            tx.put('references',['prior',incident['id']],r)
            tx.record(op,body,tx.seq)
        return result

