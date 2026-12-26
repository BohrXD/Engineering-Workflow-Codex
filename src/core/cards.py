"""I13. Convert engineering decisions to version-specific, executable cards."""
import re
from core.decode import canonical,validate_typed
from core.snapshot import safe_relative
from core.store import require,digest
from core.trace import connected

def _plan(x):
    require(isinstance(x,str) and x.strip() and not re.search(
        r'(?i)\b(?:TODO|FIXME|TBD|placeholder)\b|待定|稍后补|<[^<>]+>|\$\{[^{}]*\}|\{\{.*?\}\}|%[A-Z_]+%|\.\.\.',x),'MISSING')

def compileCards(trace,contracts,cards,resolve):
    """resolve verifies the immutable artifact within the approved input scope.
    Test argv is a reviewable intent, never a shell command to be executed here.
    """
    validate_typed(canonical(trace),'Trace')
    validate_typed(canonical(contracts),'Contracts')
    validate_typed(canonical({'cards':cards,'missing':[]}),'Cards')
    require(not trace['orphans'] and cards,'MISSING')
    nodes={n['key']:n for n in trace['nodes']}
    versions={v['key']:v for v in contracts['versions']}
    consumers={(c['contractRef']['digest'],c['entry']) for c in contracts['consumers']}
    production={'edges':[e for e in trace['edges'] if all(nodes[e[k]]['kind']!='test' for k in ('from','to'))]}
    keys={c['key'] for c in cards}
    require(len(keys)==len(cards),'CONFLICT')
    covered=set()
    for c in cards:
        name=c['key']
        require(nodes.get(name,{}).get('kind')=='task','IDENTITY')
        require(c['requirementRefs'] and c['contractRefs'] and c['writes'],'MISSING')
        require(name not in c['depends'] and set(c['depends'])<=keys,'MISSING')
        require(len({safe_relative(p).upper() for p in c['writes']})==len(c['writes']),'CONFLICT')
        for p in c['reads']:safe_relative(p)
        for p in (name,c['owner'],c['target'],c['entry'],*c['writes'],*c['reads']):_plan(p)
        for r in c['requirementRefs']:
            n=nodes.get(r['key'])
            require(n and n['kind']=='requirement' and r==n['sourceRef'] and
                    name in connected(production,n['key']),'IDENTITY')
            covered.add(r['key'])
        require(c['target'] in connected(production,name) and nodes[c['target']]['kind']=='consumer','MISSING')
        for r in c['contractRefs']:
            v=versions.get(r['key'])
            require(v and r['kind']=='Contract' and r['digest']==digest(v)
                    and (r['digest'],c['target']) in consumers,'INCOMPATIBLE')
        for key,kind in [('acceptRef','Acceptance'),('rollbackRef','Rollback')]:
            r=c[key]; plan=resolve(r)
            require(r['kind']==kind and digest(plan)==r['digest'] and plan.get('card')==name,'EVIDENCE')
            if key=='acceptRef':
                require(plan.get('entry')==c['entry'] and plan.get('target')==c['target'],'IDENTITY')
                for group in ('positive','negative','integration','argv'):
                    items=plan.get(group)
                    require(type(items) is list and items,'MISSING')
                    for x in items:_plan(x)
            else:_plan(plan.get('procedure'))
    require(covered=={k for k,n in nodes.items() if n['kind']=='requirement'},'MISSING')
    require(keys=={k for k,n in nodes.items() if n['kind']=='task'},'MISSING')
    return dict(cards=cards,missing=[])

