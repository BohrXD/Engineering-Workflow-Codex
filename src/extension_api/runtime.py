"""Fixed, reviewed EW.Ext/1.0 handlers. A bounded child is fault isolation for L2 code."""
import builtins
import hashlib
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
from time import monotonic_ns
from types import MappingProxyType

from core.decode import MAX_BYTES, canonical, read_raw, strict_loads
from core.store import digest, natural, require
from extension_api.catalog import SAFE_BUILTINS, resolve, validate_index
from extension_api.events import FactSource, TOPICS, Journal, _config, check_event, project_facts, record_source


def _freeze(obj):
    if type(obj) is dict:
        return MappingProxyType({k:_freeze(v) for k,v in obj.items()})
    if type(obj) is list:
        return tuple(map(_freeze,obj))
    return obj


def _check_result(obj):
    if type(obj) is list:
        for item in obj:
            _check_result(item)
    if type(obj) is dict:
        for key,value in obj.items():
            require(key.casefold() not in {'approve','approved','approval','grant','dispatch',
                                           'execute','command','veto','authorize'}, 'SCOPE')
            _check_result(value)


def serve():
    """One request only. No parent authority, environment plugins, paths or callbacks."""
    stream = sys.stdin.buffer
    request = strict_loads(stream.readline(MAX_BYTES+1))
    code = read_raw(stream)
    namespace = {'__builtins__':{k:getattr(builtins,k) for k in SAFE_BUILTINS}}
    exec(compile(code.decode('utf-8'),'<handler>','exec',dont_inherit=True),namespace)
    result = namespace['run'](_freeze(request))
    require(type(result) is dict,'SCOPE')
    _check_result(result)
    raw = canonical(result)
    require(len(raw) <= MAX_BYTES-4096,'SCOPE')
    sys.stdout.buffer.write(raw)


def _run(code, request, timeout_ms):
    # The source bytes come from the validated catalog, never from module input.
    package = str(Path(__file__).resolve().parents[1])
    child = ('import sys; sys.path.insert(0,sys.argv[1]); '
             'from extension_api.runtime import serve; serve()')
    try:
        proc = subprocess.run([sys.executable,'-I','-B','-c',child,package],
                              env={k:os.environ[k] for k in ('SystemRoot',) if k in os.environ},
                              input=canonical(request)+code, capture_output=True,
                              timeout=timeout_ms/1000, check=False, shell=False)
        if proc.returncode or proc.stderr:
            return None,'HANDLER'
        return strict_loads(proc.stdout),None
    except subprocess.TimeoutExpired:
        return None,'TIMEOUT'
    except (OSError,ValueError):
        return None,'UNAVAILABLE'


def _items(values):
    require(type(values) in (list,tuple,set,frozenset)
            and all(type(x) is str for x in values),'SCOPE')
    return set(values)


def _request_data(module, data, event, allowed, published):
    perms = module['permissions']
    if 'context.read' in perms:
        return project_facts(data,allowed,event if 'events.read' in perms else None)
    if published:
        return dict(event=dict(type=event['type'],source=event['source']))
    if 'reply.read' in perms:
        require(set(data)=={'original','candidate','required'}
                and type(data['original']) is str and type(data['candidate']) is str
                and type(data['required']) is list and all(type(x) is str for x in data['required']),
                'SCOPE')
    else:
        require(data.keys().isdisjoint({'original','candidate','required','facts','current'}),
                'SCOPE')
    return data


def _denied(exc, mid, version):
    # Controller callbacks can raise arbitrary exceptions containing private data.
    reason = exc.args[0] if isinstance(exc,ValueError) and exc.args else None
    if type(reason) is not str or reason not in {
            'SCOPE','REVOKED','CONFLICT','GAP','IDENTITY','DISABLED','STALE',
            'UNAVAILABLE','EVIDENCE','MISSING','INCOMPATIBLE'}:
        reason = 'UNAVAILABLE'
    return dict(module=mid,version=version,status='DENY',result=None,
                evidence=dict(error=reason,impact=mid))


class Runtime:
    def __init__(self, root, index, observation_dir, *, authorize, config=None,
                 external=None, timeout_ms=2000, max_attempts=2, expected=None):
        self._root = Path(root).absolute()
        self._index = validate_index(self._root, index, expected=expected)
        self._expected = expected
        self._identity = digest(self._index)
        self._directory = Path(observation_dir)
        self._authorize = authorize
        self._external = external
        self._config = strict_loads(canonical({} if config is None else config))
        require(type(self._config) is dict and self._config.keys() <= self._index['modules'].keys(),
                'SCOPE')
        require(0 < natural(timeout_ms) <= 120000 and 0 < natural(max_attempts) <= 10,'SCOPE')
        self._timeout = timeout_ms
        self._attempts = max_attempts
        self._disabled = set()
        self._stopped = False
        self._health = {}

    def stop(self):
        """Close admission immediately. Never wait for a handler to stop the caller."""
        self._stopped = True

    def unload(self, alias):
        self._disabled.add(resolve(self._index,alias)['id'])

    def health(self, alias):
        module = resolve(self._index,alias)
        mid = module['id']
        try:
            self._settings(module)
            self._code(mid)
            status = self._health.get(mid,'READY')
        except Exception:
            status = 'DISABLED'
        return dict(module=mid,version=module['version'],status=status)

    def _settings(self, module):
        mid = module['id']
        require(not self._stopped and mid not in self._disabled,'DISABLED')
        config = _config(module, self._config.get(mid, {}))
        require(config['enabled'],'DISABLED')
        if 'external' in module:
            ext = module['external']
            require(self._external and self._external(ext['name'],ext['sha256']) is True,'UNAVAILABLE')
        for dependency in module['requires']:
            self._settings(self._index['modules'][dependency])
        return config

    def _code(self, mid):
        if self._expected is not None:
            validate_index(self._root, self._index, expected=self._expected)
        relative = 'modules/'+mid+'/handler.py'
        path = self._root / relative
        for p in (path,*path.parents):
            s = p.lstat()
            require(not stat.S_ISLNK(s.st_mode) and not (
                getattr(s,'st_file_attributes',0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),'IDENTITY')
        info = path.stat()
        require(info.st_nlink==1 and stat.S_ISREG(info.st_mode),'IDENTITY')
        with path.open('rb') as f:
            require(os.path.samestat(info,os.fstat(f.fileno())),'IDENTITY')
            raw = read_raw(f)
        require(hashlib.sha256(raw).hexdigest()==self._index['files'][relative],'STALE')
        return raw

    def _permission(self, event, module):
        require(not self._stopped,'DISABLED')
        raw = self._authorize(strict_loads(canonical(event)),module['id'] if module else None)
        grant = strict_loads(canonical(raw))
        require(type(grant) is dict and grant.get('active') is True and grant.get('quota') is True
                and all(grant[k]==event[k] for k in ('project','run','task'))
                and type(grant['account']) is str and re.fullmatch('[0-9a-f]{64}',grant['account'])
                and natural(grant['epoch']) >= 0
                and not self._stopped, 'REVOKED')
        if self._expected is not None:
            require(_items(grant.get('permissions', [])) <= {'context.read', 'reply.read', 'events.read'}
                    and _items(grant.get('topics', [])) <= TOPICS, 'SCOPE')
        if module:
            require(set(module['permissions']) <= _items(grant['permissions']),'REVOKED')
        return grant

    def observe(self, alias, operation, event, data, *, topics=None):
        return self._invoke(alias,operation,event,data,topics,None)

    def publish(self, event, data, *, topics=None):
        """Only a subscribed observer can receive publish. Never auto-invoke a skill."""
        try:
            event = check_event(event)
        except Exception:
            return {}
        if event['type']=='user.stop':
            self.stop()
            return {}
        modules = self._index['modules']
        recipients = [mid for mid in self._index['subscriptions'].get(event['type'],[])
                      if modules[mid]['kind'] != 'skill']
        try:
            source = self._permission(event,None)
            if self._expected is not None:
                validate_index(self._root, self._index, expected=self._expected)
            previous = record_source(self._directory,event,recipients,digest(source),
                                     lambda:digest(self._permission(event,None)) == digest(source),
                                     index_digest=self._identity, installed=self._expected is not None)
        except Exception as exc:
            return {mid:_denied(exc,mid,modules[mid]['version']) for mid in recipients}
        return {mid:self._invoke(mid,modules[mid]['provides'][0],event,data,topics,previous[mid],source)
                for mid in recipients}

    def _invoke(self, alias, operation, event, data, topics, previous_seq, source=None):
        published = previous_seq is not None
        mid = version = None
        try:
            event = check_event(event)
            if event['type'] == 'user.stop':
                self.stop()
            module = resolve(self._index,alias)
            mid,version = module['id'],module['version']
            require(operation in module['provides'],'SCOPE')
            if self._expected is not None and 'reply.read' in module['permissions'] and not published:
                require(event['type'] == 'reply.prepare' and event['source'] != 'unavailable', 'SCOPE')
            config = self._settings(module)
            grant = self._permission(event,module)
            if module['kind'] == 'skill' and config['auto']:
                require(grant.get('auto') is True,'REVOKED')
            if published:
                require(all(grant[k] == source[k] for k in ('account','epoch')),'REVOKED')
            code = self._code(mid)
            selected = TOPICS if topics is None else _items(topics)
            require(selected <= TOPICS,'SCOPE')
            allowed = _items(grant['topics']) & selected
            context = 'context.read' in module['permissions']
            if context:
                require(allowed,'SCOPE')

            def recheck():
                return (self._settings(module) == config
                        and digest(self._permission(event,module)) == digest(grant)
                        and (not published or digest(self._permission(event,None)) == digest(source))
                        and self._code(mid) == code
                        and not self._stopped and mid not in self._disabled)

            # Callback readers are trusted, versioned adapters, not module-supplied code.
            lazy = callable(data) or isinstance(data,FactSource)
            if not lazy:
                data = strict_loads(canonical(data))
            binding = digest([event,operation,digest(source),config,digest(grant),sorted(selected),
                              self._index['files']['modules/'+mid+'/handler.py'],
                              None if lazy else digest(data)])
            if published:
                require(recheck(),'REVOKED')
            log = Journal(self._directory, event, module, binding, self._attempts, previous_seq,
                          index_digest=self._identity, installed=self._expected is not None)
            if log.cached is not None:
                require(recheck(),'REVOKED')
                self._health[mid] = log.cached['status']
                return log.cached
            if lazy:
                require(recheck(),'REVOKED')
                if published and not context:
                    data = {}
                elif isinstance(data,FactSource):
                    require(context,'SCOPE')
                    data = data.read(strict_loads(canonical(event)),frozenset(allowed))
                else:
                    data = data()
                data = strict_loads(canonical(data))
            require(type(data) is dict,'SCOPE')
            payload = _request_data(module,data,event,allowed,published)
            if context and topics is not None and selected - allowed:
                payload['restricted'] = True
            request = dict(operation=operation,config=config,data=payload)
            require(len(canonical(request))<=MAX_BYTES,'SCOPE')
            require(recheck(),'REVOKED')
            start = monotonic_ns()
            result,error = _run(code,request,self._timeout)
            elapsed = (monotonic_ns()-start)//1000000
            evidence = dict(api=module['api'],source=event['source'],original=event['digest'],
                            operation=log.key,input=digest(request),output=digest(result),
                            attempt=log.attempt,elapsedMs=elapsed,error=error,impact=mid)
            response = dict(module=mid,version=version,status='ERROR' if error else 'OK',
                            result=result,evidence=evidence)
            log.save(response,recheck)
            require(recheck(),'REVOKED')
            self._health[mid] = response['status']
            return response
        except Exception as exc:
            return _denied(exc,mid,version)

