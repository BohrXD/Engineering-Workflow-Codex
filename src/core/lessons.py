"""I46. The project owns provenance. The separate public store receives a closed scalar projection."""
import re,secrets
from core.decode import canonical,validate_typed
from core.incidents import _evidence
from core.store import require,digest,operation
from core.tickets import _live
from adapters.isolation import effect,ref

def _project(lesson):
    require(lesson['versions'] and _live(lesson['expires']) and lesson['revocationRef'] is None,'STALE')
    for s in [lesson['pattern'],lesson['cause'],lesson['solution'],*lesson['preconditions'],*lesson['exclusions']]:
        require(s.strip() and not re.search(r'[\r\n]|[A-Za-z]:[\\/]|sk-|Bearer |PRIVATE KEY|password=',s,re.I),'SCOPE')

def _public(lesson,proof):
    require(not lesson['supersedesRef'] and proof['privacyReviewed'] is True
            and proof['syntheticReplay'] is True and proof['separateApproval'] is True,'SCOPE')
    # Never export a project ref, digest, nested content, free text from logs or timeline.
    data={k:lesson[k] for k in ('pattern','versions','preconditions','exclusions','cause','solution','expires')}
    data.update(sample=proof['sample'],verification=proof['verification'],review=proof['publicReview'])
    for k,v in data.items():
        for value in (v if type(v) is list else [v]):
            require(type(value) is str and value.strip() and len(value)<=512 and
                 value in proof['publicLiterals'] and not re.search(
                 r'[\\/\r\n@]|[0-9a-f]{32}|[A-Za-z0-9+_-]{40}|password|token=|Bearer |sk-',value,re.I),'SCOPE')
    return data

def visible(tx,domain,pattern,fresh):
    """I40 scoped index. fresh rechecks revocation, conflicts and all referencing consumers."""
    shared=tx.project=='general'
    require(domain==(('common',None) if shared else ('project',tx.project)),'SCOPE')
    for key in tx.get('knowledge',['index',pattern],[]):
        row=tx.get('knowledge',key)
        if not row or row['state']!='VALID':continue
        require(row['scope']==('GENERAL' if shared else 'PROJECT'),'IDENTITY')
        v=row['data']
        if not _live(v['expires']) or fresh(key,row) is not True:continue
        yield dict(domain=domain[0],owner=domain[1],pattern=pattern,versions=v['versions'],
            preconditions=v['preconditions'],exclusions=v['exclusions'],visible=True,revoked=False,
            expires=v['expires'],revision=key,verified=True,conflict=False,artifact=ref('Artifact',v))

def _candidate(tx,key,data):
    row=tx.get('knowledge',key)
    if row:
        require(row['data']==data and row['state'] in ('CANDIDATE','VALID'),'STALE')
        return
    tx.once('knowledge',key,dict(state='CANDIDATE',data=data,revocation=0,scope='GENERAL' if tx.project=='general' else 'PROJECT'))
    idx=['index',data['pattern']]
    tx.put('knowledge',idx,tx.get('knowledge',idx,[])+[key])

def _change(tx,key,state):
    row=tx.get('knowledge',key)
    require(row and row['state'] not in ('STALE','REVOKED'),'STALE')
    if row['state']==state:return
    require(state in ('VALID','STALE','REVOKED'),'SCOPE')
    tx.put('knowledge',key,{**row,'state':state,'revocation':int(state!='VALID')})
    if state!='VALID':tx.put('references',['notify',key],dict(state=state))

def curateLesson(office,ctx,resolution,lesson,*,verify,common=None,phase='STAGE'):
    """STAGE then CONFIRM. Reconcile a lost confirmation by public ID, never publish twice."""
    store=office.store
    require(store.project!='general','SCOPE')
    value=validate_typed(canonical(lesson),'Lesson')
    shared=value['scope']=='GENERAL'
    action='PROMOTE' if shared else 'KNOWLEDGE_WRITE'
    require(phase in ('STAGE','CONFIRM','STALE','REVOKED'),'SCOPE')
    require(not shared or (common and common.path.resolve()!=store.path.resolve() and
                            common.project=='general'),'SCOPE')
    intent=digest([resolution,value])
    target=digest([phase,intent])
    def act(tx,ticket,*,reconcile=False):
        auth=verify(tx,action,target)
        require(auth['target']==target and auth['allowed'] is True,'REVOKED')
        row=tx.get('references',['lesson',intent])
        if phase in ('STAGE','CONFIRM'):
            result=tx.get('evidence',resolution)
            require(result and ref('Resolution',result)==resolution and
                    auth['independent'] is True and auth['verifiedCause'] is True
                    and auth['reusable'] is True and auth['redacted'] is True
                    and auth['reproduced'] is True and auth['review']==value['reviewRef'],'EVIDENCE')
            _project(value)
            data=_public(value,auth) if shared else value
        if phase=='STAGE':
            require(not row,'USED')
            key=secrets.token_hex(16) if shared else digest([value['pattern'],value['revision']])
            row=dict(key=key,private=resolution,owner=tx.project,scope=value['scope'],
                     data=data,state='CANDIDATE',ticket=ticket)
            tx.once('references',['lesson',intent],row)
            if not shared:_candidate(tx,key,data)
        else:
            require(row and row['state'] not in ('STALE','REVOKED'),'STALE')
            key=row['key']
            state='VALID' if phase=='CONFIRM' else phase
            if phase=='CONFIRM':
                require(row['data']==data and auth['revocationFresh'] is True,'STALE')
            if reconcile:
                prior=common.get('knowledge',key)
                require(prior and prior['state']==state and
                        (state!='VALID' or prior['data']==data),'RECONCILE')
            elif shared:
                with common._tx() as public:
                    prior=public.get('knowledge',key)
                    if prior is None:
                        if phase=='CONFIRM':_candidate(public,key,data)
                        else:public.once('knowledge',key,dict(state='CANDIDATE',data={},revocation=0))
                    elif phase=='CONFIRM':require(prior['data']==data,'IDENTITY')
                    _change(public,key,state)
                    if public.changes:public.record(digest([key,state]),dict(key=key,state=state),public.seq)
            else:_change(tx,key,state)
            row.update(state=state)
            tx.put('references',['lesson',intent],row)
        receipt=validate_typed(canonical(dict(resolution=resolution,scope=value['scope'],
            eligibility=auth['eligibility'],artifact=ref('Artifact',row['data']),
            review=value['reviewRef'],status=row['state'])),'LessonRecord')
        _evidence(tx,'LessonRecord',receipt)
        return receipt
    op=operation(ctx['run'],ctx['card'],ctx['attempt'],action,target)
    tid=digest([store.project,op])
    def record(tx,ticket,*,reconcile=False):
        result=act(tx,ticket,reconcile=reconcile)
        tx.once('references',['knowledge-result',target],result)
        return result
    recovered=None
    with store._tx() as tx:
        ticket=tx.get('ticket',tid)
        if not ticket and phase in ('STAGE','CONFIRM'):
            auth=verify(tx,action,target)
            require(auth['target']==target and auth['allowed'] is True and tx.epoch==ctx['epoch'],'REVOKED')
            if auth['reusable'] is False or (shared and auth['separateApproval'] is False):
                reason='NOT_REUSABLE' if not auth['reusable'] else 'PROJECT_ONLY'
                skip=digest(['skip',target,reason])
                body=dict(status='SKIP',reason=reason)
                return tx.previous(skip,body) or tx.record(skip,body,tx.seq)
        if ticket:
            require(ticket['grantRef']==ctx['grantRef'] and ticket['epoch']==tx.epoch==ctx['epoch']
                    and ticket['state']=='USED','STALE')
            auth=verify(tx,action,target)
            require(auth['allowed'] is True and auth['target']==target,'REVOKED')
            prior=tx.get('references',['knowledge-result',target])
            row=tx.get('references',['lesson',intent])
            require(row and row['scope']==value['scope'],'RECONCILE')
            if prior:
                require(prior['status']==row['state'],'STALE')
                if phase=='CONFIRM':
                    require(_live(value['expires']) and auth['revocationFresh'] is True,'STALE')
                    if shared:require(common.get('knowledge',row['key'])['state']=='VALID','STALE')
                recovered=prior
            else:
                require(shared and phase!='STAGE' and
                        tx.get('outbox',tid)['status']=='PENDING','RECONCILE')
                # A confirmed public result is sufficient to repair only our private
                # projection. No repeat of the public mutation or issue of a new ID.
                recovered=record(tx,tid,reconcile=True)
                tx.record(digest(['reconcile-lesson',tid]),recovered,tx.seq)
    if recovered is not None:
        office.settle(tid,0,'confirmed')
        return recovered
    return effect(office,ctx,action,target,record)

