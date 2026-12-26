"""I42. One approved, falsifiable and independently normalized procedure per trial."""
from core.decode import canonical,validate_typed
from core.store import require,digest,natural
from core.incidents import _evidence
from core.recall import active
from core.tickets import _live
from adapters.isolation import ref

def history(tx,lineage):
    return tx.get('experiment',['history',lineage],dict(failed=[],trials=[],pending=None,locked=False))

def evaluateRoute(office,ctx,incident,route,*,assess,start,collect):
    """assess(tx,route) is controller-only semantic comparison of the approved registry.
    Nonblocking start(spec) holds the launch boundary; collect(handle) returns host facts.
    """
    store=office.store
    route=validate_typed(canonical(route),'Route')
    purpose=route['purpose']
    require(purpose in ('OBSERVE','REPAIR','VERIFY','BATCH'),'SCOPE')
    with store._tx() as tx:
        origin=active(tx,incident)
        require(tx.epoch==ctx['epoch'] and origin['run']==ctx['run'] and origin['card']==ctx['card']
                and tx.get('references',['research',incident['id']]),'STALE')
        lineage=origin['lineage']
        hist=history(tx,lineage)
        spec=assess(tx,route)
        require(spec['approved'] is True and spec['purpose']==purpose and
                spec['route']==digest(route) and spec['equivalenceVerified'] is True,'SCOPE')
        def original(r):
            v=tx.get('evidence',r)
            require(v is not None and digest(v)==r['digest'],'EVIDENCE')
            return v
        hypothesis=validate_typed(canonical(original(route['hypothesisRef'])),'Hypothesis')
        require(hypothesis['basisRefs'] and hypothesis['competingRefs'] and
            all(hypothesis[x].strip() for x in ('cause','predict','falsify')) and
            hypothesis['predict']!=hypothesis['falsify'] and hypothesis['oracleRef']==route['oracleRef'],'MISSING')
        for r in hypothesis['basisRefs']+hypothesis['competingRefs']+route['priorRouteRefs']:original(r)
        for name in ('procedureRef','rollbackRef','oracleRef','samplePlanRef','budgetRef'):
            require(original(route[name]),'MISSING')
        control=original(route['controlRef']);variant=original(route['variantRef'])
        require(set(control)==set(variant) and
            [k for k in control if canonical(control[k])!=canonical(variant[k])]==[route['factor']],'CONFLICT')
        budget=original(route['budgetRef'])
        require(natural(spec['samples'])>0 and spec['samples']==original(route['samplePlanRef'])['count'],'BUDGET')
        require(spec['pool']==budget['pool'] and natural(spec['unitCost'])>0 and
                spec['pool']==hist.get('pool',spec['pool']),'BUDGET')
        if purpose=='VERIFY':require(spec.get('independentPlan') or spec.get('commit'),'EVIDENCE')
        semantic=digest([spec['mechanism'],spec['variable'],spec['treatment'],spec['criterion']])
        facts=sorted({digest(original(f)['verifiedFact']) for f in route['newFactRefs']})
        fact=digest([spec['context'],facts])
        key=[lineage,semantic,fact,purpose]
        previous=tx.get('experiment',key)
        if previous:
            require(previous.get('result') is not None,'RECONCILE')
            return previous['result']
        require(not hist['pending'] and incident['state'] in ('INVESTIGATING','EXPERIMENTING','DECIDED'),'RECONCILE')
        if hist['locked'] or tx.get('evidence',incident['first'])['severity']=='S1':
            require(hist.get('approvedNext')==digest(route) and spec.get('architectureVerified') is True,'ARCH_REVIEW')
        matches=[t for t in hist['trials'] if t['route']==semantic and t['purpose']==purpose]
        if matches:
            seen={v for t in matches for v in t['facts']}
            require(set(facts)-seen and spec['changesPrediction'] is True and
                    all(spec['prediction']!=t['prediction'] for t in matches),'DUPLICATE')
        require(spec['prediction']==hypothesis['predict'] and spec['independentOracle'] is True,'EVIDENCE')
        cost=spec['unitCost']*spec['samples']
        trial=dict(route=semantic,fact=fact,purpose=purpose,facts=facts,prediction=spec['prediction'])
        intent=dict(route=route,spec=spec,identity=key,incident=incident['id'],cost=cost)
        target=digest(intent)
        seq=tx.seq
    def register(tx,t):
        active(tx,incident)
        require(hist==history(tx,lineage) and tx.get('experiment',key) is None,'STALE')
        hist.update(pending=t['ticketId'],pool=spec['pool'])
        hist.pop('approvedNext',None)
        tx.once('experiment',key,dict(incident=incident['id'],ticket=t['ticketId'],intent=intent))
        tx.put('experiment',['history',lineage],hist)
        tx.put('incident',incident['id'],{**incident,'state':'EXPERIMENTING'})
    t,_=office.reserve(ctx['run'],ctx['card'],ctx['attempt'],'TRIAL',target,ctx['grantRef'],
        ctx['epoch'],seq,pool=spec['pool'],cost=cost,resources=spec['resources'],payload=intent,apply=register)
    require(t,'USED')
    tid=t['ticketId']
    office.consume(t,'TRIAL',target)
    with store._tx() as tx:
        ticket=tx.get('ticket',tid)
        office._check(tx,ticket)
        require(_live(ticket['expires']) and ticket['state']=='USED' and
                tx.get('outbox',tid)['status']=='PENDING' and history(tx,lineage)['pending']==tid,'STALE')
        require(tx.get('incident',incident['id'])=={**incident,'state':'EXPERIMENTING'},'STALE')
        handle=start(spec)
        tx.record(digest(['started',tid]),trial,tx.seq)
    # Unobservable effects leave the ledger PENDING and block retries.
    obs,actual=collect(handle)
    require(natural(actual)<=cost,'BUDGET')
    observation=validate_typed(canonical(dict(**obs,routeDigest=semantic,factDigest=fact)),'Observation')
    verdict=observation['result']
    with store._tx() as tx:
        require(history(tx,lineage)['pending']==tid,'STALE')
        record=tx.get('experiment',key)
        for name in ('commandRef','signalRef','effectDiffRef','cleanupRef','costRef'):
            proof=observation[name]
            value=tx.get('evidence',proof)
            require(value is not None and digest(value)==proof['digest'],'EVIDENCE')
        result=validate_typed(canonical(dict(incident=_evidence(tx,'Incident',incident),
            hypothesis=route['hypothesisRef'],route=semantic,change=_evidence(tx,'Evidence',trial),
            budget=route['budgetRef'],observation=_evidence(tx,'Observation',observation),
            verdict=verdict)),'Experiment')
        r=_evidence(tx,'Experiment',result)
        tx.put('experiment',key,{**record,'result':result})
        hist['pending']=None
        hist['trials'].append({**trial,'result':r,'verdict':verdict})
        if purpose=='REPAIR' and verdict=='REFUTE':
            hist['failed']=sorted(set(hist['failed']+[semantic]))
            if len(hist['failed'])>=2:hist['locked']=True
        tx.put('experiment',['history',lineage],hist)
        live=tx.get('incident',incident['id'])
        if tx.epoch==ctx['epoch'] and live['state']=='EXPERIMENTING':
            tx.put('incident',incident['id'],{**live,'state':'ARCH_REVIEW' if hist['locked'] else 'INVESTIGATING'})
        tx.record(digest(['observed',tid]),result,tx.seq)
    office.settle(tid,actual,'confirmed')
    require(store.epoch()==ctx['epoch'],'REVOKED')
    return result

