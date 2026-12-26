"""I22. Bind proposed bytes, the writer's commit and the current attempt to cold evidence."""
from adapters.isolation import inspect,ref,path_in,_git
from core.store import digest,require
from core.decode import canonical,validate_typed
from core.dispatch import position
from core.snapshot import _identity

def current(tx,ctx,assignment):
    k=position(ctx)
    row=tx.get('dispatch',k)
    require(tx.epoch==ctx['epoch'] and row and row['assignment']==assignment and
            row['state']=='CLOSED' and row['intent']['grant']==ctx['grantRef'] and
            row['intent']['role']=='author','STALE')
    recovered=tx.get('recovery',k)
    require(recovered and recovered['terminal'] and recovered['recovery']['next']=='VERIFY'
            and recovered['recovery']['assignment']==ref('Assignment',assignment),'EVIDENCE')
    require(tx.get('attempt',k[:2])['number']==ctx['attempt'],'STALE')
    return row

def inspectDelivery(tx,ctx,assignment,allowed,contract):
    row=current(tx,ctx,assignment)
    root,lease=inspect(tx,row['intent']['workspace'],ctx)
    require(lease['status']=='CANDIDATE' and lease['base']==contract['base'],'STALE')
    host=row['host']
    material=tx.get('evidence',host['ack'])
    proposal=material['proposal']
    require(material['host']==host and material['event']['output']==lease['batch']
            and proposal['assignmentRef']==host['assignment']==ref('Assignment',assignment),'IDENTITY')
    require(_git(root,'rev-parse','HEAD')==lease['head'] and
            _git(root,'rev-parse','HEAD^')==lease['initial'],'STALE')
    changed=set(_git(root,'diff','--no-renames','--name-only','-z',lease['initial'],lease['head']).split('\0'))-{''}
    require(changed=={x['path'] for x in proposal['files']} and changed<=set(allowed)
            and changed<=set(contract['writes']),'SCOPE')
    files=[]
    for f in proposal['files']:
        name=f['path']
        require(lease['files'][name]==f['sha256'],'IDENTITY')
        stat=path_in(root,name).stat()
        fact=dict(path=name,identity=[str(x) for x in _identity(stat)])
        files.append(dict(path=name,digest=f['sha256'],bytes=f['length'],identityRef=ref('Identity',fact),
                          purpose='output',startDigest=f['before']))
    return dict(assignment=host['assignment'],commit=lease['head'],files=files,
                author=host['thread'],contract=digest(contract),ack=host['ack'])

def checked(check,resolve,subject,actor):
    def item(r):
        v=resolve(r)
        require(v is not None and digest(v)==r['digest'],'EVIDENCE')
        return v
    record=item(check['rawRef'])
    require(check['result']=='PASS' and check['actor']==actor and
            record['subject']==subject and record['actor']==actor and type(record['exit']) is int and record['exit']==0
            and record['key']==check['key'] and record['scope']==check['scope'] and
            record['commandRef']==check['sourceRef'] and record['actual']==check['actual'] and
            record['expected']==check['expected'] and record['executed'] is True,'EVIDENCE')
    item(check['sourceRef'])
    require(canonical(item(check['expected']))==canonical(item(check['actual'])),'EVIDENCE')

def acceptDelivery(store,ctx,assignment,*,allowed,contract,tests,review,seal,resolve,permit,
                   counterexample=None):
    """seal returns an I16 aggregate only after validating host provenance, no self-approval."""
    k=position(ctx)
    with store._tx() as tx:
        subject=inspectDelivery(tx,ctx,assignment,allowed,contract)
        h=digest(subject)
        require(permit(tx,'VERIFY',h) is True,'REVOKED')
        require(tx.get('attempt',k[:2])['status']=='SUBMITTED','STALE')
        if counterexample is not None:
            evidence=resolve(counterexample)
            require(digest(evidence)==counterexample['digest'] and evidence['candidate']==h
                    and evidence['actor']!=subject['author'] and evidence['result']=='FAIL','EVIDENCE')
            tx.once('evidence',['rework',*k],counterexample)
            tx.put('attempt',k[:2],dict(number=k[2],status='REWORK'))
            tx.record(digest(['return',k,h]),counterexample,tx.seq)
            return None
        by_key={t['key']:t for t in tests}
        require(len(by_key)==len(tests) and set(by_key)==set(contract['tests']) and tests,'MISSING')
        for name,test in by_key.items():
            require(test['sourceRef']==contract['tests'][name],'SCOPE')
            checked(test,resolve,h,subject['author'])
        report=seal(review,h)
        require(report and ref('Review',report)==review and report['result']=='PASS'
                and report['candidate']==h and report['actor']!=subject['author']
                and report['actor']!=assignment['worker'],'IDENTITY')
        findings={x['key']:x for x in report['findings']}
        require(set(contract['holdouts']) and set(contract['holdouts'])<=set(findings),'MISSING')
        for name in contract['holdouts']:
            checked(findings[name],resolve,h,report['actor'])
        previous=[tx.get('evidence',['rework',*k[:2],n]) for n in range(1,k[2])]
        unresolved=[r for r in previous if r is not None]
        if unresolved:
            require('regression' in by_key,'MISSING')
            verified=resolve(by_key['regression']['rawRef'])['reproduces']
            require((verified if type(verified) is list else [verified])==unresolved,'EVIDENCE')
        delivery=validate_typed(canonical(dict(assignment=subject['assignment'],commit=subject['commit'],
            files=subject['files'],tests=tests,review=review,grade='REVIEWED')),'Delivery')
        tx.once('delivery',k,dict(value=delivery,subject=subject))
        tx.put('attempt',k[:2],dict(number=k[2],status='REVIEWED'))
        tx.record(digest(['delivery',k,h]),delivery,tx.seq)
        return delivery

