"""I07 pure projection. Answers are validated host observations, never grants."""
from graphlib import TopologicalSorter
from core.store import digest,ident,require

def _ref(kind,value):
    h=digest(value)
    return dict(kind=kind,key=h,digest=h,version='1.0.0')

def question_key(project,key,dependencies):
    return digest([ident(project),ident(key),{k:digest(v) for k,v in dependencies.items()}])

def answer(project,key,value,dependencies=None,*,revision=1):
    require(type(revision) is int and revision>0,'SCOPE')
    return dict(project=project,question=question_key(project,key,dependencies or {}),
                value=value,revision=revision)

def resolveDecisions(intent,project,fields,history,*,method='ordinary',confirmed=None,
                     prior=None,record=None):
    """Return one frontier; history contains trusted answers including revisions.
    confirmed is a trusted human confirmation bound to the exact specDelta digest.
    record stores immutable referenced evidence in the authorized controller only.
    """
    ident(project)
    if method=='grill-me':method='grilling'
    require(method in ('ordinary','grilling','deep-interview','speckit-clarify','office-hours','bmad'),'MODE')
    definitions={}
    for f in fields:
        require('.' not in ident(f['requirement']) and '.' not in ident(f['field']),'IDENTITY')
        k=ident(ident(f['requirement'])+'.'+ident(f['field']))
        require(k!='confirm' and definitions.get(k,f)==f)
        definitions[k]=f
    edges={k:set(f.get('when',{}))|set(f.get('depends',[])) for k,f in definitions.items()}
    require(all(ds<=definitions.keys() for ds in edges.values()),'MISSING')
    conflicts={};items={};values={};pending=[];artifacts=[]
    for key in TopologicalSorter({k:sorted(v) for k,v in edges.items()}).static_order():
        f=definitions[key];ds=sorted(edges[key])
        if any(items[x]['status']=='NA' for x in ds):
            status='NA'
        elif not all(x in values for x in ds):
            status='BLOCKED'
        elif any(values[k]['value']!=v for k,v in f.get('when',{}).items()):
            status='NA'
        else:
            parents={k:values[k] for k in ds}
            q=question_key(project,key,parents)
            matches=[a for a in history if a['project']==project and a['question']==q]
            current=max((a['revision'] for a in matches),default=0)
            latest={digest(a):a for a in matches if a['revision']==current}
            response=next(iter(latest.values())) if len(latest)==1 else None
            status='BLOCKED'
            if len(latest)>1 or ('fact' in f and response is not None and response['value']!=f['fact']):
                sources=[latest[h] for h in sorted(latest)]
                if 'fact' in f:sources.append(answer(project,key,f['fact'],parents))
                conflicts[key]=[_ref('Answer',v) for v in sources]
                artifacts.extend(zip(conflicts[key],sources))
                response=None
            elif 'fact' in f:
                response=answer(project,key,f['fact'],parents)
                status='FACT'
            elif response:status='ANSWERED'
            elif not matches and f.get('reversible') is True and not f.get('critical',True) and 'assume' in f:
                response=answer(project,key,f['assume'],parents)
                status='ASSUMED'
            if (response is None or not isinstance(response['value'],str) or
                not response['value'].strip() or response['value'] not in f.get('choices',[response['value']])):
                status='BLOCKED';pending.append(key)
            else:values[key]=response
        ref=None
        if key in values:
            ref=_ref('Answer',values[key]);artifacts.append((ref,values[key]))
        items[key]=dict(key=key,requirement=f['requirement'],field=f['field'],depends=ds,
                        status=status,impact=sorted({ident(x) for x in f.get('impact',[])}),answerRef=ref)
    ordered=list(items.values())
    previous={x['key']:x for x in (prior or {}).get('items',[])}
    changed=sorted(k for k in (previous.keys()|items.keys()) if previous.get(k)!=items.get(k))
    delta=dict(project=project,conflicts=conflicts,goal=intent['goal'],items=ordered,changed=changed,
               impact=sorted({v for k in changed for src in (previous,items) for v in src.get(k,{}).get('impact',[])}))
    ref=_ref('SpecDelta',delta)
    if record:
        written=set()
        for link,value in artifacts+[(ref,delta)]:
            if link['digest'] not in written:record(link,value)
            written.add(link['digest'])
    pending.sort(key=list(definitions).index)
    if not pending and method in ('grilling','deep-interview') and confirmed!=ref['digest']:
        pending.append('confirm')
    if method=='deep-interview':pending=pending[:1]
    elif method=='speckit-clarify':pending=pending[:5]
    return dict(items=ordered,unresolved=pending,specDelta=ref)

