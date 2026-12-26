"""I10. Index approved interaction contracts and every real consumer."""
import re
from core.store import require,digest
from core.decode import validate_typed,canonical


def indexContracts(baseline,trace,versions,consumers,resolve,*,previous=None):
    validate_typed(canonical(baseline),'Baseline')
    validate_typed(canonical(trace),'Trace')
    result=dict(versions=versions,consumers=consumers,changes=[])
    validate_typed(canonical(result),'Contracts')
    require(not trace['orphans'],'MISSING')
    kinds={n['key']:n['kind'] for n in trace['nodes']}
    links={(e['from'],e['to']) for e in trace['edges']}
    active={}
    def get(ref,kind,fields):
        require(ref['kind']==kind,'IDENTITY')
        value=resolve(ref)
        require(isinstance(value,dict) and digest(value)==ref['digest'],'EVIDENCE')
        require(all(key in value and value[key] is not None and value[key]!='' for key in fields),'MISSING')
        return value

    for v in versions:
        k=v['key']
        require(re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)',v['version']),'INCOMPATIBLE')
        require(k not in active)
        require(kinds.get(k)=='interface' and kinds.get(v['owner'])=='module'
                and (v['owner'],k) in links,'IDENTITY')
        get(v['schemaRef'],'Schema',('input','output'))
        effect=get(v['effectRef'],'Effect',('permission','commit','recheck'))
        require(effect['recheck'] in ('before-commit','before-read','before-effect'),'REVOKED')
        get(v['failureRef'],'Failure',('reject','recovery'))
        active[k]=v
    require(active and set(active)=={k for k,v in kinds.items() if v=='interface'},'MISSING')
    expected={(k,c) for k,c in links if k in active and kinds.get(c)=='consumer'}
    require({k for k,_ in expected}==set(active),'MISSING')
    seen=set()
    for c in consumers:
        r=c['contractRef'];k=r['key'];entry=c['entry']
        require((k,entry) in expected and (k,entry) not in seen)
        v=get(r,'Contract',('key','version'))
        # ref.version identifies the ew/1 record format (1.0.0). Contract
        # revisions live inside the digest-bound Version, never in that tag.
        require(v==active[k] and v['version'] in c['acceptedVersions'],'INCOMPATIBLE')
        sample=get(c['sampleRef'],'Sample',('consumer','contract','request','expected','rejected'))
        require(sample['consumer']==entry and sample['contract']==r['digest'],'IDENTITY')
        seen.add((k,entry))
    require(seen==expected,'MISSING')
    if previous is not None:
        old={v['key']:v for v in previous['versions']}
        def pair(rows,key):
            return sorted(digest(c) for c in rows if c['contractRef']['key']==key)
        for k in sorted(old.keys()|active.keys()):
            if k in old and k in active and old[k]['version']==active[k]['version']:
                require(old[k]==active[k],'CONFLICT')
            if old.get(k)!=active.get(k) or pair(previous['consumers'],k)!=pair(consumers,k):
                result['changes'].append(k)
    return result

