"""I17. No ticket issuance here. Call with controller observations only."""
import hashlib,os,subprocess
from pathlib import Path
from core.decode import canonical,strict_loads,validate_typed
from core.store import Conflict,require,ident,natural


class EngineError(RuntimeError):
    """Map to ERROR, never to a permissive fallback."""


def _file(p,expected):
    p=Path(p)
    if not p.is_absolute() or p.is_symlink() or p.is_junction() or not p.is_file():
        raise EngineError('UNAVAILABLE')
    if hashlib.sha256(p.read_bytes()).hexdigest()!=expected:
        raise EngineError('INCOMPATIBLE')
    return p


def evaluatePermit(facts,*,opa,opa_digest,base,profile):
    """Return an I17 value. Only trusted, immutable program roots are admissible.
    The policy adapter consumes normalized facts, not raw workflow envelopes.
    PUBLIC_QUERY additionally requires both pinned rule files and a sanitized
    query in facts['query']. No extra executable, path or flag comes from it.
    """
    action=ident(facts['action'])
    natural(facts['epoch'])
    required=facts.get('required')
    require(type(required) is list and all(ident(k) for k in required) and
            len(required)==len(set(required)) and isinstance(facts.get('proofs'),dict),'EVIDENCE')
    require(isinstance(facts.get('scope'),list) and all(ident(k) for k in facts['scope']),'SCOPE')
    root=Path(base)
    files=['dispatch']+(['egress'] if action=='PUBLIC_QUERY' else [])
    try:
        cmd=[str(_file(opa,opa_digest)),'eval','--format=json','--stdin-input']
        for name in files:
            row=profile[name]
            if row['path']!='policy/'+name+'.rego':raise EngineError('IDENTITY')
            _file(root/row['path'],row['digest'])
            cmd+=['--data',row['path']]
        cmd+=['data.ew.decision']
        env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP') if k in os.environ}
        raw=canonical(facts)
        if len(raw)>4194304:raise EngineError('SCOPE')
        out=subprocess.run(cmd,input=raw,cwd=root,env=env,capture_output=True,timeout=5,shell=False)
        if out.returncode or out.stderr:raise EngineError('UNAVAILABLE')
        decoded=strict_loads(out.stdout)
        if type(decoded) is not dict or set(decoded)!={'result'}:raise EngineError('INCOMPATIBLE')
        results=decoded['result']
        if type(results) is not list or len(results)!=1:raise EngineError('INCOMPATIBLE')
        if type(results[0]) is not dict or set(results[0])!={'expressions'}:raise EngineError('INCOMPATIBLE')
        expressions=results[0]['expressions']
        if type(expressions) is not list or len(expressions)!=1:raise EngineError('INCOMPATIBLE')
        expr=expressions[0]
        if type(expr) is not dict or set(expr)-{'value','text','location'}:raise EngineError('INCOMPATIBLE')
        if expr.get('text','data.ew.decision')!='data.ew.decision':raise EngineError('INCOMPATIBLE')
        if 'location' in expr:
            loc=expr['location']
            if type(loc) is not dict or set(loc)!={'row','col'} or any(type(v) is not int or v<1 for v in loc.values()):
                raise EngineError('INCOMPATIBLE')
        value=expr['value']
        if value is False:
            return dict(action=action,epoch=facts['epoch'],scope=facts['scope'],allowed=False,reason=['POLICY'])
        if not isinstance(value,dict):raise EngineError('INCOMPATIBLE')
        value=validate_typed(canonical(value),'Permit')
        if (value['action']!=action or value['epoch']!=facts['epoch'] or value['scope']!=facts['scope']
            or value['allowed']!= (value['reason']==[])):raise EngineError('INCOMPATIBLE')
        return value
    except subprocess.TimeoutExpired as exc:raise EngineError('TIMEOUT') from exc
    except (IndexError,KeyError,ValueError,TypeError,OSError) as exc:
        raise EngineError('UNAVAILABLE') from exc

