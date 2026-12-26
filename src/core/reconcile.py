"""I21 reconciliation of a single host attempt. Never launches a process.
observe is the isolated host monitor's nonblocking, locked read of current facts.
"""
from core.store import require,digest,natural,ident
from core.dispatch import position
from adapters.isolation import ref
from core.decode import canonical,validate_typed

def reconcileRun(office,ctx,assignment,observe,*,monitor,expected_seq):
    store=office.store
    k=position(ctx);a=ref('Assignment',assignment)
    ident(monitor)
    with store._tx() as tx:
        row=tx.get('dispatch',k)
        require(row and row['assignment']==assignment and row['intent']['epoch']==ctx['epoch']
                and row['intent']['grant']==ctx['grantRef'],'IDENTITY')
        previous=tx.get('recovery',k)
        if previous and previous['terminal']:
            done=previous
        else:
            require(tx.seq==expected_seq,'STALE')
            ticket=tx.get('ticket',row['ticket'])
            lease=tx.get('lease',row['intent']['workspace']['lease'])
            require(ticket and ticket['targetDigest']==row['target'] and ticket['project']==tx.project
                    and lease['ws']==row['intent']['workspace'],'IDENTITY')
            gen=row.get('generation',1)
            origin=row.get('origin')
            host=row.get('host')
            obs=observe(tx,row)
            identity=bool(origin and obs.get('origin')==origin and origin['generation']==gen
                          and origin['assignment']==a and obs.get('base')==lease['base']
                          and obs.get('rawVerified') is True and obs.get('unique') is True)
            stopped=tx.epoch!=ctx['epoch'] or row['state']=='STOPPED'
            observed,nxt='UNKNOWN','RECONCILE'
            settlement=None
            terminal=False
            if stopped:
                observed,nxt='STOPPED','HOLD'
                row['state']='STOPPED'
            if not stopped and identity and obs['state']=='LIVE' and row['state']=='SENT':
                office._check(tx,ticket)
                if obs.get('processVerified') is True and obs.get('exclusiveMonitor')==monitor:
                    observed,nxt='LIVE','ATTACH'
            elif identity and host and obs['state']=='EXITED' and obs.get('exitVerified') is True:
                proof=tx.get('evidence',host['ack'])
                event=tx.get('hostEvent',[host['thread'],origin['turn']])
                if (proof and proof['event']==event and proof['host']==host and
                    obs.get('ack')==host['ack']==ref('Ack',event) and
                    all(event.get(field)==value for field,value in origin.items()) and
                    obs.get('artifactsVerified') is True):
                    if not stopped:office._check(tx,ticket)
                    settlement=natural(obs['actual'])
                    require(settlement<=row['intent']['cost'],'BUDGET')
                    terminal=True  # only the host run, never the product card
                    if not stopped:
                        observed='EXITED'
                        nxt='REWORK' if obs.get('failed') is True else 'VERIFY'
                        row['state']='CLOSED'
                        tx.put('attempt',k[:2],dict(number=k[2],status='REWORK' if nxt=='REWORK' else 'SUBMITTED'))
            elif (not stopped and identity and not host and obs['state']=='NOT_ACCEPTED' and
                  row['state'] in ('SENT','RECONCILE') and gen<3 and
                  all(obs.get(x) is True for x in ('senderFenced','deduplicated','noEffect',
                      'negativeVerified','stillWithinBudget','backoffElapsed','transient'))):
                office._check(tx,ticket)
                require(obs.get('business')==row['ticket'] and obs.get('generation')==gen,'STALE')
                observed,nxt='NOT_ACCEPTED','RETRY'
                row.update(state='RETRY',generation=gen+1,negativeProof=ref('Evidence',obs))
                row.pop('origin',None)
            # An unknown observation holds dependants. Do not mutate SENT, since
            # a matching I20 completion may still arrive on its original pipe.
            cp=ref('Checkpoint',dict(obs=obs,monitor=monitor,attempt=k,seq=tx.seq+1))
            recovery=validate_typed(canonical(dict(assignment=a,observed=observed,next=nxt,
                checkpoint=cp)),'Recovery')
            done=dict(recovery=recovery,terminal=terminal,settlement=settlement,monitor=monitor)
            tx.once('evidence',cp,obs)
            tx.put('dispatch',k,row)
            tx.put('recovery',k,done)
            if nxt in ('HOLD','RECONCILE','REWORK') and not tx.get('first',['reconcile',*k]):
                tx.once('first',['reconcile',*k],cp)
            tx.record(digest(['reconcile',a,cp]),done,tx.seq)
    if done['settlement'] is not None:
        # Idempotent even when the controller died between these two commits.
        office.settle(row['ticket'],done['settlement'],'confirmed')
    return done['recovery']

