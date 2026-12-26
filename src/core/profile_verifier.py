"""I24 core composition. Never discover, import or fall back to an extension in C."""
from pathlib import Path
import hashlib
from core.store import require,digest
from core.tickets import _live
from core.decode import validate_typed,canonical
from core.decode import strict_loads

BASE=Path(__file__).resolve().parents[1]
def profileVerifier(edition='C',*,extra=None,attest=None):
    if edition=='C':
        require(extra is None,'UNAVAILABLE')
        return {'edition':'C','schema':'ew/1','prejoin':None}
    # Only the independent, external host trust adapter may attest an extension.
    # No extension import, file access, discovery or subprocess before this boundary.
    require(edition=='F' and callable(attest) and type(extra) is dict and
            set(extra)=={'abi','candidate','core','platformLock','manifest','entry'},'UNAVAILABLE')
    from core.snapshot import safe_relative
    require(extra['abi']=='PreJoinV1' and safe_relative(extra['entry']),'INCOMPATIBLE')
    record=attest(digest(extra))
    require(record and record['subject']==digest(extra) and record['issuer'] and
        record['candidate']==extra['candidate'] and record['core']==extra['core']
        and record['platformLock']==extra['platformLock'] and record['manifest']==extra['manifest']
        and _live(record['expires']) and _live(record['freshUntil'])
        and all(record.get(k) is True for k in ('issuerTrusted','notRevoked','abiVerified','integrity',
            'platformVerified','ownerApproved','independent','noRollback','isolated','corePassed')),'REVOKED')
    return {'edition':'F','schema':'ew/1','prejoin':digest(extra)}

def composeJoin(base,profile,core,*,bridge=None,recheck=None):
    if profile['edition']=='C':return core(None,None),None
    require(bridge and callable(recheck) and recheck()==profile,'UNAVAILABLE')
    payload=validate_typed(canonical(base),'PreJoinV1')
    proof=validate_typed(bridge('precheck',canonical(payload)),'ExtraProof')
    def verify(b,p):
        return (recheck()==profile and p==proof and b==payload and p['candidate']==digest(b)
                and p['baseline']==b['baseline'] and p['result']=='PASS' and bool(p['evidence'])
                and set(b['checksRequired'])<={c['key'] for c in p['checks']})
    require(verify(payload,proof),'EVIDENCE')
    joined=core(proof,verify)
    require(recheck()==profile,'REVOKED')
    summary=strict_loads(bridge('summarize',canonical(dict(base=payload,join=joined,extra=proof))))
    require(set(summary)=={'core','joins','checks','result'} and summary['result']=='PASS'
            and summary['core']==payload['coreRef'] and any(r['kind']=='Join' and
            r['digest']==digest(joined) for r in summary['joins']) and summary['checks'],'EVIDENCE')
    for item in summary['checks']:
        validate_typed(canonical(item),'Check')
        require(item['result']=='PASS','EVIDENCE')
    return joined,summary

def pinnedPolicies(pins):
    require(set(pins)=={'dispatch','egress'},'SCOPE')
    result={}
    for name in pins:
        rel='policy/'+name+'.rego'
        p=BASE/rel
        require(p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==pins[name],'IDENTITY')
        result[name]=dict(path=rel,digest=pins[name])
    return result

def opa_pin():
    lock=strict_loads((BASE/'release/core.lock.json').read_bytes())
    return next(x['digest'] for x in lock['artifacts'] if x['name']=='opa')

