"""I41: closed public catalog, no arbitrary query construction or redirects."""
import http.client,re
from datetime import datetime,timezone
from adapters.isolation import ref
from core.recall import active
from core.incidents import _evidence
from core.decode import canonical,validate_typed
from core.store import digest,require,ident

def now():return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')

def _public(office,ctx,incident,request,entry,authorize):
    # Entry is a separately reviewed, public-only catalog item held by the controller.
    require(set(request)=={'tokens','destination','purpose'} and
            canonical(request)==canonical({k:entry[k] for k in request}),'SCOPE')
    dest=entry['destination']
    tokens=entry['tokens']
    require(dest in ('pypi.org','registry.npmjs.org','api.github.com','loopback')
            and type(tokens) is list and tokens and
            all(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,80}',w) for w in tokens),'SCOPE')
    path=entry['path']
    require(re.fullmatch('/[A-Za-z0-9._/-]+',path) and all(
        x not in ('','.','..') for x in path.split('/')[1:]),'SCOPE')
    ident(entry['purpose'])
    q=dict(**request,mode='PUBLIC',offline=False,reviewed=True,redirects=False,path=path,
           approved={**request,'path':path})
    target=digest([incident['id'],q,entry['policyRef']])
    def recheck(tx):
        active(tx,incident)
        decision=authorize(tx,'PUBLIC_QUERY',target,q)
        require(decision['allowed'] is True and decision['action']=='PUBLIC_QUERY'
                and decision['epoch']==tx.epoch and 'PUBLIC_QUERY' in decision['scope'],'REVOKED')
        return decision
    store=office.store
    with store._tx() as tx:
        recheck(tx)
        seq=tx.seq
    ticket,_=office.reserve(ctx['run'],ctx['card'],ctx['attempt'],'PUBLIC_QUERY',target,
        ctx['grantRef'],ctx['epoch'],seq,payload=dict(destination=dest,publicQuery=ref('Evidence',q)))
    require(ticket is not None,'USED')
    key=ticket['ticketId']
    office.consume(ticket,'PUBLIC_QUERY',target)
    def send(tx,conn):
        from core.tickets import _live
        current=tx.get('ticket',key)
        require(current=={**ticket,'state':'USED'} and _live(current['expires'])
                and tx.get('outbox',key)['status']=='PENDING','STALE')
        office._check(tx,current)
        decision=recheck(tx)
        record=validate_typed(canonical(dict(publicTokens=tokens,destination=dest,purpose=request['purpose'],
            policyRef=entry['policyRef'],grantRef=ctx['grantRef'],decisionRef=ref('Permit',decision),
            sentAt=now())),'Query')
        _evidence(tx,'Permit',decision)
        qr=_evidence(tx,'Query',record)
        conn.request('GET',path,headers={'User-Agent':'EngineeringWorkflow/1','Accept':'application/json'})
        tx.record(digest(['sent',key]),qr,tx.seq)
        return qr
    if dest=='loopback':conn=http.client.HTTPConnection('127.0.0.1',entry['port'],timeout=3)
    else:conn=http.client.HTTPSConnection(dest,timeout=3)
    try:
        conn.connect()  # DNS and handshake outside the control transaction.
        conn.auto_open=0
        with store._tx() as tx:
            qr=send(tx,conn)
        response=conn.getresponse()
        office.settle(key,0,'confirmed')
        lengths=response.headers.get_all('Content-Length',[])
        if response.status!=200 or len(lengths)>1:return qr,None
        if lengths and (not lengths[0].isdigit() or int(lengths[0])>524288
                        or response.headers.get('Transfer-Encoding')):return qr,None
        try:raw=response.read(524289)
        except http.client.IncompleteRead:return qr,None
        if lengths and len(raw)!=int(lengths[0]):return qr,None
        return qr,raw if len(raw)<=524288 else None
    finally:conn.close()

def collectSources(office,ctx,incident,*,mode,applicable,local,authorize,catalog=None,request=None,extract=None):
    """Only trusted extractors emit normalized facts; the response body never becomes instructions.
    Local entries are previously authenticated facts. No remote source supplies evidence refs or authority.
    """
    store=office.store
    require(mode in ('LOCAL','OFFLINE','RESTRICTED','PUBLIC') and applicable,'SCOPE')
    target=digest([incident,mode,applicable,local])
    def check(tx):
        origin=active(tx,incident)
        require(ctx['epoch']==tx.epoch and origin['run']==ctx['run'] and
            incident['state']=='INVESTIGATING' and tx.get('references',['prior',incident['id']]),'STALE')
        require(authorize(tx,'LOOKUP',target,None)['allowed'] is True,'REVOKED')
    with store._tx() as tx:check(tx)
    queries=[];facts=[(v,None) for v in local]
    denied=False
    if request is not None:
        if mode!='PUBLIC' or not catalog:denied=True
        else:
            key=digest(request)
            entry=catalog.get(key)
            if entry is None:denied=True
            else:
                qr,raw=_public(office,ctx,incident,request,entry,authorize)
                queries.append(qr)
                if raw is not None:
                    for v in extract(entry,raw):
                        require(v['publisher']==entry['publisher'] and
                                v['locator']==entry['destination']+entry['path'],'IDENTITY')
                        facts.append((v,qr))
                else:denied=True
    with store._tx() as tx:
        check(tx)
        sources=[];conflicts=[];classes=set()
        distinct={v['claim'] for v,q in facts}
        for item,query in facts:
            require(item['class'] in applicable and item['claim'] and item['revision'],'SCOPE')
            classes.add(item['class'])
            degree='LOW' if (len(distinct)>1 or item['class'] not in ('OFFICIAL','SOURCE','RELEASE','PAPER')
                                or item['applicability']!='CURRENT') else 'MEDIUM'
            value=validate_typed(canonical(dict(**item,queryRef=query,confidence=degree,
                             counterRefs=[],accessed=now())),'Source')
            r=_evidence(tx,'Source',value)
            if r not in sources:sources.append(r)
        if len(distinct)>1:
            conflicts.append(_evidence(tx,'Evidence',dict(sources=sources,decision='REPRODUCE_LOCALLY')))
        coverage=_evidence(tx,'Coverage',dict(categories={k:('CHECKED' if k in classes else
            ('RESTRICTED' if mode in ('OFFLINE','RESTRICTED') or denied else 'NOT_FOUND')) for k in applicable},
            denied=denied,reason='SCOPE_OR_RESPONSE' if denied else None,next='LOCAL_TEST',
            gaps=sorted(set(applicable)-classes)))
        result=validate_typed(canonical(dict(incident=_evidence(tx,'Incident',incident),
            mode=mode,queryRefs=queries,sources=sources,conflicts=conflicts,coverage=coverage)),'Research')
        link=_evidence(tx,'Research',result)
        tx.put('references',['research',incident['id']],link)
        tx.record(digest(['research',target,link,tx.seq]),link,tx.seq)
        return result

