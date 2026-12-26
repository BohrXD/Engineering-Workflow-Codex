"""I14: validate declared business dependencies against observed imports and write sets."""
from graphlib import TopologicalSorter, CycleError
from itertools import combinations
from core.decode import canonical, validate_typed
from core.store import require, Conflict
from core.snapshot import safe_relative
from core.trace import file_id


def _order(graph):
    try:return tuple(TopologicalSorter({k:sorted(graph[k]) for k in sorted(graph)}).static_order())
    except CycleError as exc:raise Conflict('CONFLICT') from exc


def affected(schedule,changed):
    held=set(changed)
    for batch in schedule['batches']:
        for card in batch['cards']:
            if any(e['to']==card and e['from'] in held for e in schedule['edges']):
                held.add(card)
    return sorted(held)


def ready(schedule,verified,*,held=(),busy=()):
    """The controller supplies freshly verified completions, never model claims."""
    blocked=set(affected(schedule,held))|set(busy)
    approved=set(verified)-blocked
    return [k for batch in schedule['batches'] for k in batch['cards']
            if k not in blocked|approved and all(e['from'] in approved
                 for e in schedule['edges'] if e['to']==k)]


def buildSchedule(cards,js,py,*,business,baseline,verify_edge,manual=None):
    """verify_edge(edge) must check actual producer, consumer and immutable proof.
    manual(finding) authorizes only an explicitly reconciled exception.
    """
    for value,kind in [(cards,'Cards'),(js,'JsEdges'),(py,'PyEdges'),(baseline,'Baseline')]:
        validate_typed(canonical(value),kind)
    require(cards['cards'] and not cards['missing'],'MISSING')
    items={c['key']:c for c in cards['cards']}
    require(len(items)==len(cards['cards']))
    graph={k:set(c['depends']) for k,c in items.items()}
    require(all(ps<=items.keys() for ps in graph.values()),'MISSING')
    order=_order(graph)
    upstream={}
    for k in order:
        upstream[k]=set(graph[k])
        for source in graph[k]:upstream[k].update(upstream[source])
    pairs={(p,k) for k in items for p in graph[k]}
    evidence={}
    for edge in business:
        key=edge['from'],edge['to']
        require(key in pairs and edge['consumer']==key[1] and key not in evidence)
        require(edge['kind'] in ('BUSINESS','RESOURCE','DATA','CONTRACT','MESSAGE'),'INCOMPATIBLE')
        require(verify_edge(edge) is True,'EVIDENCE')
        evidence[key]=edge
    require(pairs==set(evidence),'MISSING')
    def exception(finding):
        require(manual is not None and manual(finding) is True,'EVIDENCE')
    files={file_id(x['path']):x for x in baseline['files']}
    writers={};reads={};writes={}
    for k,c in items.items():
        reads[k]={safe_relative(p).upper() for p in c['reads']}
        writes[k]={safe_relative(p).upper() for p in c['writes']}
        for name in writes[k]:writers.setdefault(name,set()).add(k)
    def resource(a,b):
        return a==b or a.startswith(b+'/') or b.startswith(a+'/')
    conflicts=[]
    for a,b in combinations(sorted(items),2):
        paths={p for x,y in ((a,b),(b,a)) for p in writes[x]
               if any(resource(p,q) for q in writes[y]|reads[y])}
        locks=set(items[a]['resources'])&set(items[b]['resources'])
        if paths or locks:
            require(a in upstream[b] or b in upstream[a],'CONFLICT')
            chain=[a,b] if a in upstream[b] else [b,a]
            for key in sorted(paths|{'resource:'+r for r in locks}):
                conflicts.append(dict(left=a,right=b,key=file_id_key(key),resolution='SERIAL',order=chain))
    for k,c in items.items():
        for p in c['reads']:
            earlier=writers.get(p.upper(),set()) & upstream[k]
            if not earlier and file_id(p) not in files:exception({'missing':p,'card':k})
    result_edges=list(evidence.values())
    for scan,label in ((js,'js'),(py,'py')):
        require(scan['coverage'] in ('NA','PARTIAL','COMPLETE'),'INCOMPATIBLE')
        if scan['coverage']=='NA':
            require(not scan['edges'] and not scan['unresolved'])
            extensions=('.py',) if label=='py' else ('.js','.ts','.cjs','.mjs','.jsx','.tsx','.cts','.mts')
            require(not any(f['path'].lower().endswith(extensions) for f in files.values()),'MISSING')
        if scan['coverage']=='PARTIAL' or scan['unresolved']:
            exception(dict(language=label,unresolved=scan['unresolved'],baseline=baseline['dirty']))
        for edge in scan['edges']:
            u,v=edge['from'],edge['to']
            require(u in files and v in files and edge['consumer']==v and edge['kind']=='STATIC'
                    and edge['evidenceRef']==files[v]['identityRef'],'IDENTITY')
            sources=writers.get(files[u]['path'].upper(),set())
            targets=writers.get(files[v]['path'].upper(),set())
            if not sources or not targets:exception(edge)
            for a in sorted(sources):
                for b in sorted(targets-{a}):
                    require(a in upstream[b],'MISSING')
                    result_edges.append({**edge,'from':a,'to':b,'consumer':b})
    batches=[]; costs={};chains={}
    ts=TopologicalSorter({k:sorted(graph[k]) for k in sorted(items)})
    ts.prepare()
    while ts.is_active():
        keys=sorted(ts.get_ready())
        for k in keys:
            best=max(sorted(graph[k]),key=costs.get,default=None)
            chains[k]=chains.get(best,[])+[k]
            costs[k]=costs.get(best,0)+items[k]['duration']
        locks=sorted({r for k in keys for r in items[k]['resources']})
        batches.append(dict(index=len(batches),cards=keys,resources=locks))
        ts.done(*keys)
    response=dict(edges=result_edges,batches=batches,critical=chains[max(sorted(costs),key=costs.get)],conflicts=conflicts)
    return validate_typed(canonical(response),'Schedule')


def file_id_key(resource):
    from core.store import digest
    return 'lock.'+digest(resource)

