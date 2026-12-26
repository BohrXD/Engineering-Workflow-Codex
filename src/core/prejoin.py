"""Frozen PreJoinV1 extension point. Core never discovers or imports plugins."""
from core.decode import canonical,validate_typed
from core.store import require,digest

def validateJoinInput(baseInput,extraProof,*,edition='C',verify=None):
    base=validate_typed(canonical(baseInput),'PreJoinV1')
    require(base['contracts'] and base['deliveries'] and base['checksRequired'],'MISSING')
    if edition=='C':
        require(extraProof is None,'SCOPE')
    else:
        require(edition=='F' and extraProof is not None and callable(verify),'UNAVAILABLE')
        proof=validate_typed(canonical(extraProof),'ExtraProof')
        require(proof['candidate']==digest(base) and proof['baseline']==base['baseline']
                and proof['result']=='PASS' and proof['checks'] and proof['evidence']
                and verify(base,proof) is True,'EVIDENCE')
    return base

