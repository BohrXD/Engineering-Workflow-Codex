"""I43 aggregate closed specialist turns. User contact belongs exclusively to I45."""
from datetime import datetime
from core.store import digest,require
from core.decode import canonical,validate_typed
from core.experiments import history
from core.incidents import _evidence
from core.recall import active
from core.tickets import _live
from adapters.isolation import ref

def coordinateExperts(store,incident,*,experts,alternatives,basis,reason,action,expires,verify,next_route=None):
    """verify(tx,target) binds I04/I17 + independent I16 evidence to this exact decision.
    experts contains I19 positions; never ingest model-declared roles or scores.
    """
    with store._tx() as tx:
        origin=active(tx,incident)
        require(incident['state'] in ('INVESTIGATING','ESCALATED','ARCH_REVIEW','CAPTURED','VERIFYING','DECIDED'),'STALE')
        hist=history(tx,origin['lineage'])
        require(not hist['pending'],'RECONCILE')
        ir=_evidence(tx,'Incident',incident)
        target=digest([ir,experts,alternatives,basis,reason,action,expires,next_route,hist])
        auth=verify(tx,target)
        require(auth['allowed'] is True and auth['target']==target and auth['epoch']==tx.epoch and
              _live(expires) and datetime.fromisoformat(expires)<=datetime.fromisoformat(auth['expires']),'REVOKED')
        def get(r):
            value=tx.get('evidence',r)
            require(value is not None and digest(value)==r['digest'],'EVIDENCE')
            return value
        require(basis and incident['first'] in basis,'EVIDENCE')
        for link in basis:get(link)
        reenter=incident['state'] in ('VERIFYING','DECIDED')
        if reenter:
            old=tx.get('references',['decision',incident['id']])
            require(old and auth.get('supersedes')==old and auth.get('freshEvidence') in basis
                    and auth['freshEvidence'] not in get(old)['basis'],'STALE')
            if incident['state']=='VERIFYING':
                require(action in ('INVESTIGATE','REDESIGN') and auth.get('missingConsumer') is True,'SCOPE')
            else:
                require(get(old)['action']=='TRY' and auth.get('replacementAuthorized') is True,'SCOPE')
            hist.pop('approvedNext',None)
        if hist['trials']:require(hist['trials'][-1]['result'] in basis,'STALE')
        else:require(auth['noTrialProof'] in basis,'MISSING')
        if not alternatives:require(auth['noAlternativeProof'] in basis,'MISSING')
        if not experts:require(auth['noExpertProof'] in basis,'MISSING')
        for r in alternatives:
            alt=get(r)
            require(r['kind']=='Alternative' and all(alt.get(k) for k in
                 ('mechanism','risk','cost','feasibility','nextOrRejection')),'MISSING')
        proof=[];threads=set();architects=set()
        original=tx.get('dispatch',[origin['run'],origin['card'],origin['attempt']])
        if original and original.get('host'):threads.add(original['host']['thread'])
        for k in experts:
            row=tx.get('dispatch',k)
            recovery=tx.get('recovery',k)
            require(k[0]==origin['run'] and k[1]!=origin['card'] and row and row['state']=='CLOSED'
                 and recovery and recovery['terminal'] and recovery['recovery']['next']=='VERIFY'
                 and tx.get('attempt',k[:2])=={'number':k[2],'status':'SUBMITTED'},'STALE')
            intent=row['intent'];host=row['host'];thread=host['thread']
            evidence=tx.get('evidence',host['ack'])
            require(intent['incident']==ir and intent['epoch']==tx.epoch and
                    intent['role'] in ('architect','expert','researcher','reviewer') and
                    ref('Assignment',row['assignment'])==host['assignment']==recovery['recovery']['assignment']
                    and evidence['host']==host and ref('Ack',evidence['event'])==host['ack']
                    and evidence['event']==tx.get('hostEvent',[thread,intent['turn']]),'IDENTITY')
            note=evidence['proposal']
            require(note['kind']=='WorkNote' and note['type'] in ('FINDING','PROBE','REVIEW')
                    and note['assignmentRef']==host['assignment'] and note['incidentRef']==ir
                    and thread not in threads and thread in auth['independentThreads'],'IDENTITY')
            threads.add(thread)
            if intent['role']=='architect' and note['type'] in ('FINDING','REVIEW'):architects.add(thread)
            proof.append(_evidence(tx,'Evidence',dict(assignment=row['assignment'],role=intent['role'],
                  thread=thread,input=evidence['event']['input'],ack=host['ack'],incident=ir)))
        first=get(incident['first'])
        locked=hist['locked'] or first['severity']=='S1' or auth['invariantBreach'] is True
        if action in ('LOCAL','REPAIR'):
            require(auth['supported'] is True and not auth['compatibilityOnly'],'EVIDENCE')
        if locked:
            hist['locked']=True
            if action not in ('HALT','INVESTIGATE'):
                review=auth['architecture']
                require(review and review['actor'] in architects and review['target']==target
                     and review['independent'] is True and review['result']=='PASS'
                     and review['choice'] in ('CONTINUE','REPLACE','SIMPLIFY','STOP')
                     and review['evidence'] in basis and not auth['compatibilityOnly'],'ARCH_REVIEW')
                if review['choice']=='STOP':require(action in ('REQUEST','EXHAUSTED'),'ARCH_REVIEW')
                if action in ('LOCAL','REPAIR'):
                    require(hist['trials'] and hist['trials'][-1]['verdict']=='SUPPORT' and
                           auth['approvedChange'] is True,'ARCH_REVIEW')
            if action=='TRY':
                require(next_route and auth['newPrediction'] is True and auth['approvedChange'] is True,'ARCH_REVIEW')
                hist['approvedNext']=digest(validate_typed(canonical(next_route),'Route'))
        if action=='REDESIGN':require(auth['impactReopened'] is True,'STALE')
        decision=validate_typed(canonical(dict(incident=ir,reason=reason,experts=proof,
            alternatives=alternatives,action=action,basis=basis,expires=expires)),'Decision')
        r=_evidence(tx,'Decision',decision)
        tx.once('decision',['technical',incident['id'],r],dict(target=target,epoch=tx.epoch,origin=incident['origin']))
        tx.put('references',['decision',incident['id']],r)
        tx.put('experiment',['history',origin['lineage']],hist)
        state={'INVESTIGATE':'ESCALATED','HALT':'STOPPED','REDESIGN':'ARCH_REVIEW'}.get(action,'DECIDED')
        if incident['state']=='VERIFYING' and action=='INVESTIGATE':state='VERIFYING'
        tx.put('incident',incident['id'],{**incident,'state':state})
        tx.record(digest(['technical',r]),dict(decision=r,target=target),tx.seq)
        return decision

