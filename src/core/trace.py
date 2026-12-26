"""I09. Explicit typed relations, never fuzzy title matches."""
from collections import defaultdict
from hashlib import sha256
from core.store import ident,require,digest
from core.snapshot import safe_relative

def file_id(path):
    return 'f.'+sha256(safe_relative(path).encode()).hexdigest()

def traceRequirements(baseline,decisions,nodes,edges,*,resolve):
    """resolve(reference) looks up the trusted immutable object in this scope.
    A file node's actual identity must appear in the accepted snapshot.
    """
    from core.decode import canonical, validate_typed
    validate_typed(canonical(dict(nodes=nodes,edges=edges,orphans=[])),'Trace')
    require(baseline["answers"]==digest(decisions),"STALE")
    paths={file_id(f['path']):f for f in baseline['files']}
    known={}
    for n in nodes:
        key=ident(n['key'])
        require(key not in known,'CONFLICT')
        require(n['kind'] in ('requirement','workflow','module','interface','task','file','test','consumer','acceptance'),'SCOPE')
        source=resolve(n['sourceRef'])
        require(source is not None,'EVIDENCE')
        require((key in paths)==(n['kind']=='file'),'IDENTITY')
        if n['kind']=='file':
            require(key in paths and n['sourceRef']==paths[key]['identityRef'],'IDENTITY')
        else:
            require(source.get('key')==key and source.get('kind')==n['kind'],'IDENTITY')
        known[key]=n['kind']
    graph=defaultdict(set)
    reverse=defaultdict(set)
    seen=set()
    for link in edges:
        a,b=link['from'],link['to']
        require(a!=b and a in known and b in known,'MISSING')
        require(link['consumer']==b,'IDENTITY')
        proof=resolve(link['evidenceRef'])
        require(proof and all(proof.get(k)==link[k] for k in ('from','to','kind','condition')),'EVIDENCE')
        key=(a,b,link['kind'],link['condition'])
        require(key not in seen)
        seen.add(key)
        graph[a].add(b);reverse[b].add(a)
    def reach(start,g,skip_tests):
        visited=set();todo=list(start)
        while todo:
            k=todo.pop()
            if k in visited or (skip_tests and known[k]=='test'):continue
            visited.add(k)
            todo.extend(g[k]-visited)
        return visited
    requirements={k for k in known if known[k]=='requirement'}
    consumers={k for k in known if known[k]=='consumer'}
    errors={n['requirement'] for n in decisions['items'] if n['requirement'] not in requirements}
    errors.update(set(paths)-set(known))
    errors.update(set(known)-reach(requirements,graph,False))
    # A route which reaches runtime only through a test is never production.
    production=reach(requirements,graph,True)
    errors.update(k for k,kind in known.items() if kind not in ('test','acceptance') and k not in production)
    upstream=reach(consumers,reverse,True)
    for k,kind in known.items():
        if kind in ('requirement','workflow','module','interface','task','file') and k not in upstream:
            errors.add(k)
    if not requirements:errors.add('missing.requirement')
    if not consumers:errors.add('missing.consumer')
    return dict(nodes=nodes,edges=edges,orphans=sorted(errors))

def connected(trace,key,*,reverse=False):
    graph=defaultdict(set)
    for e in trace['edges']:
        a,b=e['from'],e['to']
        if reverse:a,b=b,a
        graph[a].add(b)
    visited={key};todo=[key]
    while todo:
        fresh=graph[todo.pop()]-visited
        visited.update(fresh);todo.extend(fresh)
    return sorted(visited-{key})

