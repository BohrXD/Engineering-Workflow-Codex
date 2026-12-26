"""I15 delta projection and fail-closed revocation at change boundaries."""
from core.store import require,digest,ident
from core.decode import canonical,validate_typed
from core.tickets import TicketOffice

def invalidate(before,after,*,store,run,change_id,expected_seq,authorize,review_reuse,disputes=()):
    """Inputs are immutable snapshots {contracts,schedule,cards,bindings}.
    bindings maps each card to the exact digest of all other upstream facts.
    Unavailable facts force full review. Even identical contracts cannot carry
    authorization across a version boundary. Reuse requires a fresh review."""
    ident(change_id)
    old=digest(before);new=digest(after)
    require(callable(authorize) and callable(review_reuse),'SCOPE')
    require(old!=new or disputes,'STALE')
    touched=set(disputes)
    all_keys=set()
    propagation={}
    unknown=False
    versions=[]
    for snap in (before,after):
        groups={};binding=snap.get('bindings',{})
        for key,kind in [('contracts','Contracts'),('cards','Cards'),('schedule','Schedule')]:
            validate_typed(canonical(snap[key]),kind)
        cards={x['key']:x for x in snap['cards']['cards']}
        require(len(cards)==len(snap['cards']['cards']))
        all_keys.update(cards)
        if not cards or snap['cards']['missing'] or set(binding)!=set(cards):unknown=True
        imports={}
        for e in snap['schedule']['edges']:
            u,v=e['from'],e['to']
            if u not in cards or v not in cards:unknown=True
            propagation.setdefault(u,set()).add(v)
            imports.setdefault(v,[]).append(digest(e))
        if {k for b in snap['schedule']['batches'] for k in b['cards']}!=set(cards):unknown=True
        defs={x['key']:x for x in snap['contracts']['versions']}
        if len(defs)!=len(snap['contracts']['versions']):unknown=True
        uses=set();table={}
        for k,c in cards.items():
            local=binding.get(k)
            if not isinstance(local,str) or len(local)!=64 or set(local)-set('0123456789abcdef'):unknown=True
            for parent in c['depends']:
                if k not in propagation.get(parent,set()):unknown=True
                propagation.setdefault(parent,set()).add(k)
            for entry in c['resources']:groups.setdefault('R:'+entry,set()).add(k)

            pairs=[]
            for r in c['contractRefs']:
                uses.add(r['key'])
                v=defs.get(r['key'])
                consumers=[p for p in snap['contracts']['consumers'] if p['contractRef']['key']==r['key']]
                if not v or r['digest']!=digest(v) or not consumers:unknown=True
                pairs.append((v,consumers))
                if r['key'] in snap['contracts']['changes'] and snap is after:touched.add(k)
            if not pairs:unknown=True
            table[k]=digest([c,[list(x) for x in pairs],local,sorted(imports.get(k,[]))])
        for conflict in snap['schedule']['conflicts']:
            left,right=conflict['left'],conflict['right']
            if left not in cards or right not in cards:unknown=True
            propagation.setdefault(left,set()).add(right)
            propagation.setdefault(right,set()).add(left)
        if set(defs)!=uses:unknown=True
        for group in groups.values():
            for k in group:propagation.setdefault(k,set()).update(group)
        versions.append(table)
    if touched-all_keys:unknown=True
    a,b=versions
    touched.update(k for k in all_keys if a.get(k)!=b.get(k))
    if unknown or not touched:touched=set(all_keys)
    def close():
        pending=list(touched)
        while pending:
            more=propagation.get(pending.pop(),set())-touched
            pending.extend(more);touched.update(more)
    close()
    for k in sorted(all_keys-touched):
        if review_reuse(k,old,new,a[k]) is not True:touched.add(k)
    close()
    result=dict(before=old,after=new,affected=sorted(touched&all_keys),reusable=sorted(all_keys-touched))
    validate_typed(canonical(result),'ChangeSet')
    def freeze(tx):
        TicketOffice.revoke_in(tx,'baseline-changed')
        for card in result['affected']:
            tx.put('scope',['reopen',card],{'baseline':new,'active':True})
        tx.put('knowledge',['stale',old],result['affected'])
        tx.put('control','design-review',dict(state='REQUIRED',baseline=new))
    store.append(run,'PLAN',0,'INVALIDATE',digest([change_id]),dict(change=change_id,scope=sorted(disputes),result=result),expected_seq,
                 apply=freeze,authorize=authorize)
    return result

