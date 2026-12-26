"""I19. Controller supplies a fresh scheduling view under the I03 lock.
The outbox reserves a slot until I21 reconciles the actual execution.
"""
import re
from adapters.discovery import _GPT
from adapters.isolation import inspect,ref
from core.graph import ready
from core.store import digest,ident,natural,require,Conflict
from core.decode import canonical,validate_typed

READ=frozenset({'FINDING','PROBE','REVIEW','HELP'})
AUTHOR=READ|{'FAILURE','CONSUMED','PatchProposal'}
def position(ctx):
    return [ctx['run'],ctx['card'],ctx['attempt']]

def reserveAndDispatch(office,ctx,ws,view,*,role,types,prompt_digest,turn=1,incident=None,
                       pool=None,cost=0):
    """view(tx,target) reads only trusted state. Models ordered by measured capability then cost."""
    c=ctx['card']
    key=position(ctx)
    requested=sorted(set(types))
    require(role in ('author','expert','reviewer','researcher','architect'),'SCOPE')
    require(requested and set(requested)<=(AUTHOR if role=='author' else READ)
            and ('PatchProposal' not in requested or len(requested)==1),'SCOPE')
    require(natural(turn)>0 and natural(ctx['attempt'])>0 and
            re.fullmatch('[0-9a-f]{64}',prompt_digest),'SCOPE')
    intent=dict(workspace=ws,role=role,types=requested,turn=turn,incident=incident,
                prompt=prompt_digest,position=key,pool=pool,cost=cost,
                epoch=ctx['epoch'],grant=ctx['grantRef'])
    store=office.store
    target=digest(intent)
    def choose(tx):
        data=view(tx,target)
        require(c in ready(data['schedule'],data['verified'],held=data['held'],busy=data['busy']),'STALE')
        require({'tool-list','write-boundary','independent-trace'}<=set(data['inventory']['surfaces']),'UNAVAILABLE')
        require(data['approval'] and data['scope']==target and data['phase']=='implement','SCOPE')
        if incident is not None:
            require(incident['kind']=='Incident' and data.get('incident')==incident
                    and not data.get('nested',True),'SCOPE')
        for model,effort in data['ranked']:
            if (_GPT.fullmatch(model) and
                model in data['inventory']['models'] and effort in ('low','medium','high','xhigh')
                and effort in data['supported'].get(model,())):
                break
        else:raise Conflict('UNAVAILABLE')
        for slot in data['slots']:
            if not tx._db.execute('SELECT 1 FROM resource WHERE k=?',('slot.'+ident(slot),)).fetchone():
                return slot,model,effort,data['approval'],sorted(set(data['resources']))
        raise Conflict('CAPACITY')
    with store._tx() as tx:
        old=tx.get('dispatch',key)
        if old:
            require(old['target']==target and old['state']!='RESERVING','CONFLICT')
            return old['assignment']
        slot,model,effort,approval,resources=choose(tx)
        seq=tx.seq
    def reserve(tx,ticket):
        _,lease=inspect(tx,ws,ctx)
        require(lease['status']=='READY','IDENTITY')
        require(choose(tx)==(slot,model,effort,approval,resources),'STALE')
        before=tx.get('attempt',key[:2],{'number':0,'status':'REWORK'})
        require(before['number']+1==key[2] and before['status']=='REWORK','STALE')
        tx.once('approval',['dispatch',approval],dict(target=target))
        assignment=validate_typed(canonical(dict(card=c,attempt=key[2],worker=slot,model=model,
            effort=effort,ticket=ref('Ticket',ticket['ticketId']))),'Assignment')
        tx.once('dispatch',key,dict(intent=intent,assignment=assignment,state='RESERVING',
                target=target,ticket=ticket['ticketId'],approval=approval))
        tx.put('attempt',key[:2],dict(number=key[2],status='RESERVED'))
    # Slot and resources are claimed before the callback. Recheck the evidence
    # against the identical seq, excluding only this transaction's own slot.
    def locked(tx,ticket):
        tx.release(['slot.'+slot],ticket['ticketId'])
        reserve(tx,ticket)
        tx.claim(['slot.'+slot],ticket['ticketId'])
    t,_=office.reserve(*key,'DISPATCH',target,ctx['grantRef'],ctx['epoch'],seq,
        pool=pool,cost=cost,resources=['slot.'+slot,*resources],payload=intent,apply=locked)
    require(t is not None,'CONFLICT')
    def consume(tx,ticket):
        row=tx.get('dispatch',key)
        require(row['state']=='RESERVING' and row['ticket']==ticket['ticketId'],'IDENTITY')
        tx.put('dispatch',key,{**row,'state':'QUEUED'})
    office.consume(t,'DISPATCH',target,apply=consume)
    return store.get('dispatch',key)['assignment']

