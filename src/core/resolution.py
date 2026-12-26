"""I44. Reply, demonstrated consumption and independently checked close are separate operations."""
from core.store import digest,require
from core.decode import canonical,validate_typed
from core.graph import ready
from core.tickets import _live
from adapters.isolation import effect,ref
from core.recall import active
from core.incidents import _evidence,held_cards,release_hold

def restoreWork(office,ctx,decision,phase,*,message,verify,step=None,join=None,replacement=None):
    """message contains only the controller-approved full prompt digest.
    verify(tx,phase,target) rechecks host traces, I15 inheritance and I16 review receipts.
    """
    store=office.store
    require(phase in ('REPLY','CONSUME','CLOSE'),'SCOPE')
    require((phase=='CONSUME')==(step is not None) and (phase=='CLOSE')==(join is not None),'SCOPE')
    dr=ref('Decision',decision)
    ir=decision['incident']
    k=[ctx['run'],ctx['card'],ctx['attempt']]
    require(type(ctx['attempt']) is int and k[2]>1,'STALE')
    stamp=[store.project,k[0],ir,dr,k[1],k[2]]
    target=digest([stamp,phase,message,step,join,replacement,ctx['epoch'],ctx['grantRef']])
    with store._tx() as tx:
        old=tx.get('consumption',[*stamp,phase])
        if old:
            require(old['target']==target and verify(tx,'READ',target)['allowed'] is True,'SCOPE')
            return old['value']
    def apply(tx,ticket):
        auth=verify(tx,phase,target)
        require(auth['allowed'] is True and auth['target']==target and tx.epoch==ctx['epoch'],'REVOKED')
        snap=tx.get('evidence',ir)
        require(snap and ref('Incident',snap)==ir,'IDENTITY')
        incident=tx.get('incident',snap['id'])
        origin=active(tx,incident)
        require(origin['run']==k[0] and origin['card']==k[1] and origin['attempt']<k[2]
                and incident['first']==snap['first'] and incident['origin']==snap['origin'],'IDENTITY')
        linked=tx.get('decision',['technical',incident['id'],dr])
        require(linked and linked['epoch']==tx.epoch and linked['origin']==incident['origin']
               and tx.get('references',['decision',incident['id']])==dr and tx.get('evidence',dr)==decision
               and decision['action'] in ('REPAIR','LOCAL') and _live(decision['expires']),'STALE')
        prev=[*k[:2],k[2]-1]
        previous=tx.get('recovery',prev)
        require(previous and previous['terminal'] and previous['recovery']['observed']=='EXITED'
                and auth['noConcurrentWriter'] is True and auth['baselineVerified'] is True,'RECONCILE')
        attempt=tx.get('attempt',k[:2])
        if phase=='REPLY':
            require(incident['state']=='DECIDED' and attempt['number']==prev[2]
                    and attempt['status'] in ('REWORK','SUBMITTED'),'STALE')
            if replacement is not None:
                require(auth['replacement']==replacement and auth['exitVerified'] is True,'IDENTITY')
            reservation=_evidence(tx,'AssignmentReservation',dict(position=k,prompt=message,decision=dr,
                    prior=previous['recovery']['assignment'],ticket=ticket))
            handoff=validate_typed(canonical(dict(incidentRef=ir,decisionRef=dr,targetAssignmentRef=reservation,
                priorAttempt=prev[2],nextAttempt=k[2],inputDigest=message,messageId=digest(stamp),
                consumptionRef=None,replacementRef=replacement)),'Handoff')
            tx.once('handoff',stamp,handoff)
            tx.put('attempt',k[:2],dict(number=prev[2],status='REWORK'))
            tx.put('incident',incident['id'],{**incident,'state':'HANDOFF'})
            value=tx.record(digest([stamp,phase]),handoff,tx.seq)
        else:
            h=tx.get('handoff',stamp)
            row=tx.get('dispatch',k)
            rec=tx.get('recovery',k)
            require(h and h['inputDigest']==message and h['replacementRef']==replacement and
                    attempt['number']==k[2] and row and row['state']=='CLOSED' and
                    rec and rec['terminal'] and rec['recovery']['observed']=='EXITED' and (rec['recovery']['next']=='VERIFY'
                     or (phase=='CONSUME' and rec['recovery']['next']=='REWORK')),'STALE')
            host=row['host'];intent=row['intent'];assignment=row['assignment']
            evidence=tx.get('evidence',host['ack'])
            require(intent['prompt']==message and intent['incident']==ir and intent['role']=='author'
                 and intent['epoch']==tx.epoch and intent['grant']==ctx['grantRef']
                 and host['assignment']==ref('Assignment',assignment)==rec['recovery']['assignment']
                 and evidence['host']==host and host['ack']==ref('Ack',evidence['event'])
                 and evidence['event']==tx.get('hostEvent',[host['thread'],intent['turn']]),'IDENTITY')
            require((assignment['worker']==incident['owner'] and replacement is None) or
                    (replacement is not None and auth['replacement']==replacement and auth['exitVerified'] is True),'SCOPE')
            if phase=='CONSUME':
                require(incident['state']=='HANDOFF' and auth['stepVerified'] is True,'EVIDENCE')
                actual=tx.get('evidence',step)
                require(isinstance(actual,dict) and {'ack','decision','message','assignment','input','applied','type'}<=set(actual)
                   and ref('Evidence',actual)==step and actual['ack']==host['ack']
                   and actual['decision']==dr and actual['message']==h['messageId']
                   and actual['assignment']==host['assignment'] and actual['input']==evidence['event']['input']
                   and actual['applied'] is True and actual['type'] in ('COMMAND','PATCH','EXPERIMENT'),'EVIDENCE')
                consumption=_evidence(tx,'Evidence',actual)
                confirmed=validate_typed(canonical({**h,'targetAssignmentRef':host['assignment'],
                    'consumptionRef':consumption}),'Handoff')
                tx.once('handoff',[*stamp,'consumed'],confirmed)
                failed=rec['recovery']['next']=='REWORK' or attempt['status']=='REWORK'
                if failed:
                    tx.once('evidence',['failed-consumption',*k],dict(step=step,decision=dr,recovery=rec))
                tx.put('incident',incident['id'],{**incident,'state':'INVESTIGATING' if failed else 'VERIFYING'})
                value=tx.record(digest([stamp,phase]),confirmed,tx.seq)
            else:
                require(incident['state']=='VERIFYING' and attempt['status']=='REVIEWED','STALE')
                consumed=tx.get('handoff',[*stamp,'consumed'])
                require(consumed and consumed['targetAssignmentRef']==host['assignment'],'MISSING')
                delivery=tx.get('delivery',k)['value'];link=ref('Delivery',delivery)
                actual=tx.get('join',join)
                require(actual and ref('Join',actual)==join and link in actual['deliveries'] and
                   actual['grade'] in ('CONTROLLED','BUSINESS') and actual['checks'] and
                   delivery['grade']=='REVIEWED' and delivery['assignment']==host['assignment']
                   and auth['independentReview']==delivery['review'] and auth['independentVerified'] is True
                   and auth['consumersVerified'] is True and auth['linkedClosed'] is True,'EVIDENCE')
                release_hold(tx,k[0],incident['id'])
                remaining=set(held_cards(tx,k[0]))|set(auth['otherHolds'])
                unlocked=ready(auth['schedule'],set(auth['verified'])|{k[1]},held=remaining,busy=auth['busy'])
                value=validate_typed(canonical(dict(incident=ir,decision=dr,
                    consumed=consumed['consumptionRef'],delivery=link,join=join,
                    independent=delivery['review'],released=sorted(set(unlocked)&set(incident['held'])))),'Resolution')
                tx.put('incident',incident['id'],{**incident,'state':'RESOLVED'})
                tx.put('attempt',k[:2],dict(number=k[2],status='VERIFIED'))
                _evidence(tx,'Resolution',value)
        tx.once('consumption',[*stamp,phase],dict(target=target,value=value))
        return value
    return effect(office,ctx,phase,target,apply)

def reopenRejected(store,ctx,incident,*,permit):
    """I22 can reject an already consumed repair. Never send the same decision again."""
    k=[ctx['run'],ctx['card'],ctx['attempt']]
    with store._tx() as tx:
        origin=active(tx,incident)
        reject=tx.get('evidence',['rework',*k])
        d=tx.get('references',['decision',incident['id']])
        require(d and reject and origin['run']==k[0] and origin['card']==k[1]
                and tx.epoch==ctx['epoch'] and incident['state']=='VERIFYING'
                and tx.get('attempt',k[:2])==dict(number=k[2],status='REWORK'),'STALE')
        ir=tx.get('evidence',d)['incident']
        stamp=[tx.project,k[0],ir,d,k[1],k[2]]
        require(tx.get('consumption',[*stamp,'CONSUME']) and
                not tx.get('consumption',[*stamp,'CLOSE']),'STALE')
        target=digest([stamp,reject])
        require(permit(tx,'DIAGNOSE',target) is True,'REVOKED')
        tx.put('incident',incident['id'],{**incident,'state':'INVESTIGATING'})
        return tx.record(digest(['reopen',target]),dict(rejected=reject,decision=d),tx.seq)

