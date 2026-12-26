"""I16 Independent evidence sealing. No part of a review grants execution rights."""
from core.decode import canonical, validate_typed
from core.store import require,ident,digest

def _resolve(ref,resolve):
    value=resolve(ref)
    require(value is not None and digest(value)==ref['digest'],'EVIDENCE')
    return value

def sealReview(candidate,scope,*,required,report_refs,resolve,authority,grant_ref,context,
               origins,aggregate='total'):
    """All inputs except raw authored proposals originate at the trusted controller.
    origins(thread, reportRef) is a host lookup independent of proposed report text.
    required maps each required independent lens to the exact keys to verify.
    """
    authority.resolve(grant_ref,**context,action='REVIEW')
    require(scope['kind']=='ReviewScope','SCOPE')
    boundary=_resolve(scope,resolve)
    require(boundary['candidate']==candidate and boundary['stage'] and boundary['action'],'STALE')
    required_keys=set(boundary['objects'])
    excluded=set(boundary['excluded'])
    require(required_keys and not required_keys&excluded and required and aggregate not in required,'SCOPE')
    require(all(set(v) and set(v)<=required_keys for v in required.values()),'SCOPE')
    require(set().union(*map(set,required.values()))==required_keys,'MISSING')
    expected={**required,aggregate:required_keys}
    authors=set(boundary['authors'])
    require(authors,'IDENTITY')
    actors=set();threads=set();reports={}
    for ref in report_refs:
        require(ref['kind']=='Review','SCOPE')
        r=_resolve(ref,resolve)
        validate_typed(canonical(r),'Review')
        lens=r['lens']
        require(lens in expected and lens not in reports,'CONFLICT')
        require(r['scope']==scope and r['candidate']==candidate,'STALE')
        actor=ident(r['actor'])
        meta=origins(actor,ref)
        require(meta and meta['actor']==actor and meta['reportRef']==ref and
                meta['candidate']==candidate and meta['scope']==scope and
                meta['freshContext'] is True and meta['contributed'] is False,'IDENTITY')
        thread=ident(meta['thread'])
        require(thread not in authors|threads and actor not in authors|actors,'IDENTITY')
        require(isinstance(meta['inputs'],list) and isinstance(boundary['requiredInputs'],list) and set(meta['inputs'])>=set(boundary['requiredInputs']) and
                boundary['requiredInputs'],'EVIDENCE')
        require(r['result']=='PASS' and type(meta.get('openBlockers')) is list and meta['openBlockers']==[],'EVIDENCE')
        covered=set()
        for finding in r['findings']:
            key=finding['key']
            require(key not in covered and key in expected[lens],'SCOPE')
            require(finding['actor']==actor and finding['scope']==scope and
                    finding['result']=='PASS','EVIDENCE')
            raw=_resolve(finding['rawRef'],resolve)
            require(raw['candidate']==candidate and raw['thread']==thread and raw['key']==key
                    and raw['lens']==lens and raw['scope']==scope and raw['verdict']=='PASS','EVIDENCE')
            for field in ('sourceRef','expected','actual'):
                require(raw[field]==finding[field],'EVIDENCE')
                _resolve(finding[field],resolve)
            covered.add(key)
        require(covered==set(expected[lens]),'MISSING')
        actors.add(actor);threads.add(thread)
        reports[lens]=(r,ref,meta)
    require(set(reports)==set(expected),'MISSING')
    result,_,host=reports[aggregate]
    require(sorted(host['reviewed'],key=digest)==sorted(
        [reports[k][1] for k in required],key=digest),'EVIDENCE')
    authority.resolve(grant_ref,**context,action='REVIEW')
    return result

