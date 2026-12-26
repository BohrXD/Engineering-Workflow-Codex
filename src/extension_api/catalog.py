"""EW.Ext/1.0 静态开发索引和 EW.Ext/2.0 受审运行投影。"""
import ast
from graphlib import TopologicalSorter
import hashlib
import os
from pathlib import Path
import re
import stat
import symtable
import subprocess
import sys

from core.decode import MAX_BYTES, canonical, read_raw, strict_loads
from core.snapshot import safe_relative
from core.store import digest

API = 'EW.Ext/1.0'
RUNTIME_API = 'EW.Ext/2.0'
SAFE_BUILTINS = tuple("""
    abs all any bool dict enumerate filter int isinstance len list map max min
    next range reversed round set sorted str sum tuple zip ValueError TypeError
    KeyError IndexError
""".split())
_METHODS = set("""
    get items keys values copy append extend update add discard remove pop
    setdefault count index sort reverse union intersection difference issubset
    startswith endswith strip lstrip rstrip lower upper casefold isdigit isalpha
    isalnum isspace split rsplit splitlines join replace find rfind partition
    removeprefix removesuffix
""".split())
_EVENTS = set("""
    session.start session.resume goal.add goal.change decision.correct reply.prepare
    delivery.final context.before context.after grant.approved grant.revoked
    baseline.created baseline.changed plan.frozen approval.completed approval.invalidated
    task.created task.dispatched task.claimed task.returned task.accepted task.blocked
    task.repair incident.open incident.closed integration.completed candidate.created
    test.completed review.completed quota.low account.changed user.stop
""".split())
_ID = r'[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+'
_ALIAS = r'[$/]?[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*'
_NUM = r'(?:0|[1-9][0-9]*)'
_PRE = rf'(?:{_NUM}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
_VERSION = rf'{_NUM}\.{_NUM}\.{_NUM}(?:-{_PRE}(?:\.{_PRE})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
_FIXED = dict(entry='handler.py:run', runtime='python', docs='README.md', test='test_module.py')
_ARTIFACTS = ('handler.py', 'README.md', 'test_module.py')
_REQUIRED = set('id version api kind name summary provides source license'.split())
_LISTS = ('requires', 'optional', 'conflicts', 'aliases', 'events', 'permissions')
_FIELDS = _REQUIRED | _FIXED.keys() | set(_LISTS) | {'artifacts', 'config', 'stateVersion', 'external'}


def _check(condition, code='INCOMPATIBLE'):
    if not condition:
        raise ValueError(code)


def _strings(values, pattern):
    _check(type(values) is list and all(type(v) is str and re.fullmatch(pattern, v) for v in values))
    _check(len(values) == len(set(values)), 'CONFLICT')


def _manifest(raw, mid):
    m = strict_loads(raw)
    _check(type(m) is dict and _REQUIRED <= m.keys())
    _check(all(k.startswith('x-') for k in m.keys() - _FIELDS))
    _check(all(type(m[k]) is str and m[k].strip() for k in _REQUIRED - {'provides'}))
    _check(m['id'] == mid and m['api'] == API and re.fullmatch(_VERSION, m['version']))
    _check(m['kind'] in ('tool', 'observer', 'skill'))
    for key, value in _FIXED.items():
        _check(m.setdefault(key, value) == value)
    artifacts = m.setdefault('artifacts', list(_ARTIFACTS))
    _strings(artifacts, r'[A-Za-z_.]+')
    _check(set(artifacts) == set(_ARTIFACTS))
    for key in (*_LISTS, 'provides'):
        _strings(m.setdefault(key, []), _ALIAS if key == 'aliases' else _ID)
    _check(m['provides'] and set(m['events']) <= _EVENTS)
    _check(set(m['permissions']) <= {'events.read', 'context.read', 'reply.read'}, 'SCOPE')
    _check(not m['events'] or 'events.read' in m['permissions'], 'SCOPE')
    _check(not set(m['requires']).intersection(m['optional'] + m['conflicts']))
    _check(not set(m['optional']).intersection(m['conflicts']))
    _check(type(m.setdefault('stateVersion', 1)) is int and m['stateVersion'] > 0)
    config = m.setdefault('config', {})
    _check(type(config) is dict and type(config.setdefault('enabled', True)) is bool)
    _check(all(re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]*', k) and type(v) in (str, bool, int)
               for k, v in config.items()))
    if m['kind'] == 'skill':
        _check(config.setdefault('auto', False) is False)
    if 'external' in m:
        ext = m['external']
        _check(m['kind'] == 'skill' and type(ext) is dict and set(ext) == {'name', 'sha256'})
        _check(type(ext['name']) is str and re.fullmatch('[a-z][a-z0-9_-]*', ext['name']))
        safe_relative(ext['name'])
        _check(type(ext['sha256']) is str and re.fullmatch('[0-9a-f]{64}', ext['sha256']))
    return m


def _source(raw, tests=False):
    """Enforce the reviewed subset. This is a build check, not a Python sandbox."""
    text = raw.decode('utf-8')
    for line in text.split('\n', 2)[:2]:
        _check(not re.match(r'^[ \t\f]*#.*?coding[:=]', line))
    tree = ast.parse(text)
    compile(tree, '<module>', 'exec', dont_inherit=True)
    definitions = {}
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and type(node.value.value) is str:
            continue
        _check(isinstance(node, ast.FunctionDef) and node.name not in definitions)
        args = node.args
        _check(not (node.decorator_list or node.returns or node.type_params or args.defaults
                    or args.posonlyargs or args.vararg or args.kwonlyargs or args.kwarg))
        _check(not any(a.annotation for a in args.args))
        definitions[node.name] = [a.arg for a in args.args]
    if tests:
        _check(any(name.startswith('test_') and params == ['run'] for name, params in definitions.items()))
    else:
        _check(definitions.get('run') == ['request'])
    permitted = set(SAFE_BUILTINS) | definitions.keys()
    scopes = [symtable.symtable(text, '<module>', 'exec')]
    while scopes:
        scope = scopes.pop()
        scopes.extend(scope.get_children())
        for symbol in scope.get_symbols():
            if symbol.is_global():
                _check(symbol.get_name() in permitted, 'SCOPE')
    method_calls = set()
    for node in ast.walk(tree):
        _check(not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                                    ast.ClassDef, ast.AsyncFunctionDef, ast.With, ast.TypeAlias,
                                    ast.Yield, ast.YieldFrom, ast.Lambda)), 'SCOPE')
        if isinstance(node, ast.FunctionDef):
            _check(node in tree.body, 'SCOPE')
        if isinstance(node, ast.Call):
            _check(isinstance(node.func, (ast.Name, ast.Attribute)), 'SCOPE')
            method_calls.add(node.func)
        if isinstance(node, ast.Attribute):
            _check(node in method_calls and node.attr in _METHODS, 'SCOPE')


def _probe(path, directory):
    info = path.lstat()
    _check(not (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT), 'SCOPE')
    if directory:
        _check(stat.S_ISDIR(info.st_mode), 'SCOPE')
    else:
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'SCOPE')
    return info


def _read(path):
    before = _probe(path, False)
    with path.open('rb') as stream:
        _check(os.path.samestat(before, os.fstat(stream.fileno())), 'STALE')
        raw = read_raw(stream)
    after = _probe(path, False)
    _check(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
           and before.st_size == after.st_size == len(raw), 'STALE')
    return raw


def _material(root, installed):
    directory = root / 'modules'
    for p in (*reversed(root.parents), root, directory):
        _probe(p, True)
    modules, files = {}, {}
    artifacts = _ARTIFACTS[:-1] if installed else _ARTIFACTS
    raw_index = None
    for folder in sorted(directory.iterdir(), key=lambda p: p.name):
        mid = folder.name
        if mid == 'index.json':
            if installed:
                raw_index = _read(folder)
            else:
                _probe(folder, False)  # output only, never a discovery input
            continue
        _check(re.fullmatch(_ID, safe_relative(mid)) and mid not in modules, 'CONFLICT')
        _probe(folder, True)
        _check({p.name for p in folder.iterdir()} == {'module.json', *artifacts}, 'SCOPE')
        data = {}
        for name in ('module.json', *artifacts):
            path = folder / name
            data[name] = _read(path)
            files[path.relative_to(root).as_posix()] = hashlib.sha256(data[name]).hexdigest()
        modules[mid] = _manifest(data['module.json'], mid)
        _check(data['README.md'].decode('utf-8').strip())
        _source(data['handler.py'])
        if installed:
            modules[mid] = _runtime_row(modules[mid])
        else:
            _source(data['test_module.py'], tests=True)
    return modules, files, raw_index


def _compile(root, installed=False):
    """Return a deterministic I02 object. The builder owns writing the derived index."""
    try:
        root = Path(root)
        _check('..' not in root.parts, 'SCOPE')
        modules, files, raw_index = _material(root.absolute(), installed)
    except (SyntaxError, UnicodeError, RecursionError, OverflowError, OSError, ValueError) as exc:
        code = exc.args[0] if exc.args else None
        raise ValueError(code if code in ('SCOPE', 'CONFLICT', 'STALE') else 'INCOMPATIBLE') from None
    aliases, capabilities, subscriptions, dependencies = {}, {}, {}, {}
    for mid, m in modules.items():
        for name in m['aliases']:
            _check(name not in aliases and name not in modules, 'CONFLICT')
            aliases[name] = mid
        for name in m['provides']:
            _check(name not in capabilities, 'CONFLICT')
            capabilities[name] = mid
        for name in m['events']:
            subscriptions.setdefault(name, []).append(mid)
        _check(not (modules.keys() & set(m['conflicts'])), 'CONFLICT')
        _check(modules.keys() >= set(m['requires']), 'MISSING')
        dependencies[mid] = sorted(set(m['requires']) | (modules.keys() & set(m['optional'])))
    order = list(TopologicalSorter(dependencies).static_order())
    index = dict(api=API, modules=modules, files=files, aliases=aliases, capabilities=capabilities,
                 subscriptions=subscriptions, dependencies=dependencies, order=order)
    if installed:
        _check(raw_index is not None, 'MISSING')
        actual = strict_loads(raw_index)
        _check(type(actual) is dict and 'development' in actual, 'STALE')
        index.update(api=RUNTIME_API, development=actual['development'])
        _check(canonical(index) == raw_index, 'STALE')
    _check(len(canonical(index)) <= MAX_BYTES, 'SCOPE')
    return index


def _runtime_row(module):
    row = module.copy()
    row.pop('test')
    row['artifacts'] = [name for name in module['artifacts'] if name != _FIXED['test']]
    return row


def _product(index):
    # 只在新组合核 I07。原开发入口仍可独立检查尚未登记的模块。
    from bridge.providers import recovery_catalogue, release_lock
    registered = recovery_catalogue()['modules']
    modules = index['modules']
    _check(registered.keys() <= modules.keys(), 'MISSING')
    _check(release_lock()['routes'].keys().isdisjoint(modules.keys() | index['aliases'].keys()), 'CONFLICT')
    for mid, row in registered.items():
        _check(index['files'].get(row['path']) == row['sha256'], 'STALE')
    for mid in modules.keys() - registered.keys():
        _check('external' not in modules[mid], 'SCOPE')


def _exercise():
    """隔离构建进程只消费已核实的源码字节，不按模块名查找文件。"""
    import builtins
    from extension_api.runtime import _freeze, _check_result

    def load(raw):
        env = {'__builtins__': {name: getattr(builtins, name) for name in SAFE_BUILTINS}}
        exec(compile(raw.decode('utf-8'), '<reviewed>', 'exec', dont_inherit=True, optimize=0), env)
        return env

    stream = sys.stdin.buffer
    handler = load(stream.read(int(sys.argv[2])))['run']
    tests = load(read_raw(stream))
    counters = {}

    def exercise(request):
        result = handler(_freeze(strict_loads(canonical(request))))
        _check(type(result) is dict, 'SCOPE')
        _check_result(result)
        counters[name] += 1
        return strict_loads(canonical(result))

    for name in sorted(tests):
        if name.startswith('test_'):
            counters[name] = 0
            _check(tests[name](exercise) is None and counters[name] > 0, 'EVIDENCE')
    _check(counters, 'EVIDENCE')
    sys.stdout.buffer.write(canonical(counters))


def _test_module(root, mid, files):
    def source(name):
        relative = f'modules/{mid}/{name}'
        raw = _read(root / relative)
        _check(hashlib.sha256(raw).hexdigest() == files[relative], 'STALE')
        return raw

    code, cases = source('handler.py'), source('test_module.py')
    for case in ast.parse(cases).body:
        if isinstance(case, ast.FunctionDef) and case.name.startswith('test_'):
            _check(any(isinstance(node, ast.Assert) for node in ast.walk(case)), 'EVIDENCE')
    package = str(Path(__file__).resolve().parents[1])
    child = ('import sys; sys.path.insert(0,sys.argv[1]); '
             'from extension_api.catalog import _exercise; _exercise()')
    try:
        proc = subprocess.run([sys.executable, '-I', '-B', '-c', child, package, str(len(code))],
                              env={k: os.environ[k] for k in ('SystemRoot',) if k in os.environ},
                              input=code + cases, capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError('UNAVAILABLE') from None
    _check(not proc.returncode and not proc.stderr, 'EVIDENCE')
    return strict_loads(proc.stdout)


def _project(dev, proof):
    modules = {mid: _runtime_row(row) for mid, row in dev['modules'].items()}
    files = {path: h for path, h in dev['files'].items() if not path.endswith('/' + _FIXED['test'])}
    return dict(dev, api=RUNTIME_API, modules=modules, files=files, development=digest(proof))


def compile_catalog(root, *, runtime=False, expected=None):
    """默认静态编译开发索引。显式运行构建须给独立已审开发摘要，返回索引及包外证明。"""
    dev = _compile(root)
    if runtime is False:
        _check(expected is None, 'SCOPE')
        return dev
    _check(runtime is True and type(expected) is str and expected == digest(dev), 'STALE')
    _product(dev)
    tests = {mid: _test_module(Path(root).absolute(), mid, dev['files']) for mid in dev['order']}
    _check(canonical(dev) == canonical(_compile(root)), 'STALE')
    proof = dict(index=dev, tests=tests)
    _check(len(canonical(proof)) <= MAX_BYTES, 'SCOPE')
    # 返回独立副本。安装器处理运行对象时不能联动修改包外证明。
    return strict_loads(canonical(_project(dev, proof))), proof


def _pin(index, expected):
    _check(type(index) is dict and index.get('api') == RUNTIME_API
           and type(expected) is str and digest(index) == expected, 'STALE')
    _check(type(index.get('development')) is str
           and re.fullmatch('[0-9a-f]{64}', index['development']), 'EVIDENCE')


def verify_proof(index, proof, *, expected):
    """安装端由受信运行 pin 校验包外证明，不回开发根，不再执行测试。"""
    _pin(index, expected)
    _check(type(proof) is dict and proof.keys() == {'index', 'tests'}
           and digest(proof) == index['development'], 'EVIDENCE')
    dev, tests = proof['index'], proof['tests']
    _check(type(dev) is dict and dev.get('api') == API and type(tests) is dict
           and type(dev.get('modules')) is dict and tests.keys() == dev['modules'].keys(), 'EVIDENCE')
    _check(type(dev.get('files')) is dict and dev['files'].keys() ==
           {f'modules/{mid}/{name}' for mid in tests for name in ('module.json', *_ARTIFACTS)}, 'EVIDENCE')
    for mid, calls in tests.items():
        _check(type(calls) is dict and calls and all(k.startswith('test_')
               and type(n) is int and n > 0 for k, n in calls.items()), 'EVIDENCE')
        test_hash = dev['files'][f'modules/{mid}/test_module.py']
        _check(type(test_hash) is str and re.fullmatch('[0-9a-f]{64}', test_hash), 'EVIDENCE')
        _check(canonical(_manifest(canonical(dev['modules'][mid]), mid))
               == canonical(dev['modules'][mid]), 'EVIDENCE')
    _check(canonical(_project(dev, proof)) == canonical(index), 'STALE')
    _product(index)
    return strict_loads(canonical(dev))


def validate_index(root, index, *, expected=None):
    """旧入口只接受开发树。运行态精确核目录、受信摘要及实际索引原始字节。"""
    if expected is None:
        _check(type(index) is dict and index.get('api') == API)
        rebuilt = _compile(root)
    else:
        _pin(index, expected)
        rebuilt = _compile(root, installed=True)
        _product(rebuilt)
    _check(canonical(index) == canonical(rebuilt), 'STALE')
    return rebuilt


def _reference(link, kind):
    _check(type(link) is dict and link.keys() == {'kind', 'key', 'version', 'digest'}
           and link['kind'] == kind and link['version'] == '1.0.0'
           and type(link['key']) is str and re.fullmatch('[A-Za-z0-9._-]{1,128}', link['key'])
           and type(link['digest']) is str and re.fullmatch('[0-9a-f]{64}', link['digest']), 'EVIDENCE')
    return link.copy()


def module_body(root, index, mid, *, expected, core, dependencies=None, migration=None):
    """I19 纯载荷。受信桥接器先验证 I32、模块前件和迁移原件，再由 I01 核载荷并登记。"""
    from bridge.core_registry import selectedCore
    pin = selectedCore()
    _check(type(core) is dict and core.keys() == {'candidate'}, 'EVIDENCE')
    candidate = core['candidate']
    refs = dict(parent='Parent', source='Source', migration='Fact', consumers='Fact', rollback='Fact')
    _check(type(candidate) is dict and candidate.keys() == refs.keys() | {
        'channel', 'version', 'artifact', 'lock', 'api', 'dataVersion', 'result'}, 'EVIDENCE')
    for field, kind in refs.items():
        _reference(candidate[field], 'EW12.Core' + kind)
    _check(candidate['channel'] == 'RELEASE' and candidate['result'] == 'VERIFIED'
           and candidate['version'] == pin['version'] and candidate['artifact'] == pin['archive']
           and candidate['lock'] == pin['lock'] and candidate['api'] == 'ew/1'
           and type(candidate['dataVersion']) is int and candidate['dataVersion'] == 1, 'STALE')
    checked = validate_index(root, index, expected=expected)
    _check(checked['api'] == RUNTIME_API and type(mid) is str and mid in checked['modules'], 'MISSING')
    module = checked['modules'][mid]
    requires = checked['dependencies'][mid]
    dependencies = {} if dependencies is None else dependencies
    _check(type(dependencies) is dict and dependencies.keys() == set(requires), 'MISSING')
    row = dict(declaration=checked['files'][f'modules/{mid}/module.json'],
               dependencies=[_reference(dependencies[key], 'Module') for key in requires],
               runtime=expected, development=checked['development'],
               api=module['api'], stateVersion=module['stateVersion'])
    if migration is not None:
        row['migration'] = _reference(migration, 'Evidence')
    return dict(runtime=row)


def resolve(index, alias):
    """Exact ID or alias in a previously validated catalog. No path or environment lookup."""
    _check(type(alias) is str and re.fullmatch(_ALIAS, alias), 'SCOPE')
    mid = index['aliases'].get(alias, alias)
    _check(mid in index['modules'], 'MISSING')
    return strict_loads(canonical(index['modules'][mid]))
