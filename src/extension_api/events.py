"""Trusted EW.Ext/1.0 controller adapter. Neither Store nor callbacks reach a handler."""
from pathlib import Path
import re
import sqlite3

from adapters.isolation import ref
from core.decode import canonical, strict_loads
from core.store import Store, digest, ident, natural, require
from extension_api import catalog

# Keep the internal catalog vocabulary behind the package's public frozen view.
EVENTS = frozenset(catalog._EVENTS)

TOPICS = frozenset('goal constraints decisions rejected baseline pending interfaces failures '
                   'attempts approval checkpoint tasks'.split())
SOURCES = frozenset('controller host checkpoint setup simulation manual unavailable'.split())


def make_event(project, run, task, stream, seq, event_id, event_type, source, original_digest):
    """The host binds a committed source, its input revision and observed material in digest."""
    event = dict(api=catalog.API, project=project, run=run, task=task, stream=stream, seq=seq,
                 eventId=event_id, type=event_type, source=source, digest=original_digest)
    return check_event(event)


def check_event(event):
    event = strict_loads(canonical(event))
    require(type(event) is dict and set(event) == set(
        'api project run task stream seq eventId type source digest'.split()), 'SCOPE')
    require(event['api'] == catalog.API and event['source'] in SOURCES, 'INCOMPATIBLE')
    ident(event['project'])
    ident(event['run'])
    if event['task'] is not None:
        ident(event['task'])
    require(natural(event['seq']) > 0 and all(type(event[k]) is str and event[k].strip()
            for k in ('eventId','stream','type','digest')), 'SCOPE')
    require(re.fullmatch('[0-9a-f]{64}',event['digest']) and
            event['type'] in EVENTS, 'SCOPE')
    return event


class FactSource:
    """Bind an authorized host reader to a source before resolving any facts."""
    def __init__(self, reader):
        require(callable(reader),'SCOPE')
        self.read = reader


def project_facts(data, allowed, event):
    """Only the trusted adapter resolves authorized task references. No ambient history."""
    require(type(data) is dict and {'facts','current'} <= data.keys()
            and data.keys() <= {'facts','current','restricted'}, 'SCOPE')
    require(type(data['facts']) is list and type(data['current']) is dict, 'SCOPE')
    facts, ids = [], set()
    restricted = data.get('restricted',False)
    require(type(restricted) is bool,'SCOPE')
    for row in data['facts']:
        require(type(row) is dict and row.get('topic') in TOPICS, 'SCOPE')
        key = row['id']
        require(type(key) is str and key.strip() and key not in ids,'CONFLICT')
        ids.add(key)
        if row['topic'] not in allowed:
            restricted = True
            continue
        require(type(row['ref']) is str and row['ref'].strip()
                and type(row.get('verified',False)) is bool, 'SCOPE')
        facts.append(dict(id=key, topic=row['topic'], value=row['value'],
                          ref=row['ref'], verified=row.get('verified',False)))
    current = {r['id']:data['current'][r['id']] for r in facts if r['id'] in data['current']}
    payload = dict(facts=facts,current=current,restricted=restricted)
    if event is not None:
        payload['event'] = dict(type=event['type'],source=event['source'])
    return payload


def observation_store(directory, project, *, existing=False):
    """Reserve only our own database. Refuse an existing unrelated file before Store opens it."""
    directory = Path(directory)
    require(directory.is_absolute() and directory.is_dir()
            and directory.resolve(strict=True) == directory, 'SCOPE')
    path = directory / 'observations.sqlite3'
    marker = directory / 'observations.owner'
    def identity():
        s = path.lstat()
        return canonical(['EW.Ext',str(s.st_dev),str(s.st_ino)])
    if not existing and not path.exists() and not marker.exists():
        path.touch(exist_ok=False)
        with marker.open('xb') as owner:
            owner.write(identity())
    require(marker.is_file() and not marker.is_symlink() and marker.stat().st_nlink == 1
            and path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
            and marker.read_bytes() == identity(), 'IDENTITY')
    if existing:
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
        try:
            require(db.execute('SELECT 1 FROM project WHERE name=?', (project,)).fetchone(), 'MISSING')
        finally:
            db.close()
    return Store(path, project)


def _state(module, installed):
    version = module['stateVersion']
    return dict(api=catalog.RUNTIME_API, stateVersion=version) if installed else version


def _current(store, index_digest, installed=False):
    current = store.get('control', ['catalogue'])
    if current is not None:
        require(current['target'] == index_digest, 'STALE')
    elif installed:
        seq = store.seq() if isinstance(store, Store) else store.seq
        require(seq == 0, 'INCOMPATIBLE')
    return True


def _begin(tx, index_digest, installed):
    if installed and tx.seq == 0:
        tx.put('control', ['catalogue'], dict(target=index_digest))


def _config(module, overrides):
    config = module['config'].copy()
    require(type(overrides) is dict and all(
            k in config and type(v) is type(config[k]) for k, v in overrides.items()), 'SCOPE')
    config.update(overrides)
    return config


def migrate_state(directory, *, project, run, operation, root, index, proof, expected,
                  previous, config, authorize, reverse=False):
    """停派时在私有观察库原子转换状态格式。只支持同版开发索引和运行投影互转。"""
    require(type(reverse) is bool and callable(authorize), 'SCOPE')
    directory = Path(directory)
    root = Path(root)
    require(root.is_absolute() and directory.is_absolute() and not directory.is_relative_to(root)
            and not root.is_relative_to(directory), 'SCOPE')
    config = strict_loads(canonical(config))
    checked = catalog.validate_index(root, index, expected=expected)
    dev = catalog.verify_proof(checked, proof, expected=expected)
    require(digest(dev) == previous, 'STALE')
    require(type(config) is dict and config.keys() <= dev['modules'].keys(), 'SCOPE')
    for mid, overrides in config.items():
        old = _config(dev['modules'][mid], overrides)
        require(canonical(_config(checked['modules'][mid], overrides)) == canonical(old), 'STALE')
    source, target = (expected, previous) if reverse else (previous, expected)
    query = dict(project=ident(project), run=ident(run), operation=ident(operation), reverse=reverse,
                 root=str(root), directory=str(directory), source=source, target=target, config=digest(config))

    def guard():
        raw = authorize(strict_loads(canonical(query)))
        require(type(raw) is dict and raw.keys() == {'query', 'evidence'}
                and canonical(raw['query']) == canonical(query), 'REVOKED')
        return catalog._reference(raw['evidence'], 'Evidence')

    authority = guard()
    store = observation_store(directory, project, existing=True)
    start = store.verify()
    record = dict(query=query, authorization=authority)
    head = dict(operation=operation, target=target, request=digest(record))

    def apply(tx):
        _current(tx, source, reverse)
        for mid, module in checked['modules'].items():
            key = ['state', mid]
            status = tx.get('control', key)
            if status is not None:
                require(canonical(status) == canonical(_state(module, reverse)), 'INCOMPATIBLE')
                tx.put('control', key, _state(module, not reverse))
        tx.put('control', ['catalogue'], head)
        catalog.validate_index(root, checked, expected=expected)
        require(guard() == authority, 'REVOKED')

    receipt = store.append(run, 'session', 0, 'migrate', digest(operation), record, start,
                           apply=apply, authorize=lambda tx: guard() == authority)
    require(store.get('control', ['catalogue']) == head, 'STALE')
    return dict(receipt=receipt, config=config, target=target)


def record_source(directory, event, recipients, authority, authorized, *, index_digest=None, installed=False):
    """Register a committed source even if no module subscribes. No raw material here.

    Each recipient waits for its preceding *subscribed* position. Replaying an
    earlier source after process interruption reads the original predecessor map.
    """
    store = observation_store(directory,event['project'])
    stream = digest([event['project'],event['run'],event['task'],event['stream']])
    seq = event['seq']
    position = digest([stream,seq])
    body = dict(event=digest(event),recipients=recipients,authority=authority)

    def apply(tx):
        _begin(tx, index_digest, installed)
        require(tx.get('control',['source',stream],0)+1 == seq,'GAP')
        tx.put('control',['source',stream],seq)
        tx.once('control',['sourceId',stream,digest(event['eventId'])],seq)
        previous = {}
        for mid in recipients:
            tail = ['subscribed',stream,mid]
            previous[mid] = tx.get('control',tail,0)
            tx.put('control',tail,seq)
        tx.once('evidence',['predecessors',position],previous)

    store.append(event['run'],event['task'] or 'session',0,'source',position,body,store.seq(),
                 apply=apply, authorize=lambda tx: _current(tx, index_digest, installed) and authorized())
    return store.get('evidence',['predecessors',position])


class Journal:
    """I03 public append with compare-and-swap. Computation holds no database lock."""
    def __init__(self, directory, event, module, binding, max_attempts, previous_seq, *,
                 index_digest=None, installed=False):
        self.store = observation_store(directory,event['project'])
        self.seq = self.store.seq()
        self.module = module
        self.event = event
        self.binding = binding
        self.state = ['state',module['id']]
        self.index_digest = index_digest
        self.installed = installed
        _current(self.store, index_digest, installed)
        self.version = _state(module, installed)
        version = self.store.get('control', self.state, self.version)
        require(canonical(version) == canonical(self.version), 'INCOMPATIBLE')
        scope = [event['project'],event['run'],event['task'],module['id']]
        direct = previous_seq is None
        self.predecessor = event['seq']-1 if direct else previous_seq
        self.cursor = ['cursor' if direct else 'published',*scope,event['stream']]
        self.key = digest([*scope,event['eventId'],module['api'],module['version']])
        self.attempt = 1
        self.cached = None
        previous = self.store.get('control',['delivery',self.key])
        if previous:
            require(previous['binding'] == binding,'CONFLICT')
            result = self.store.get('evidence',previous['ref'])
            require(result and ref('Evidence',result) == previous['ref'],'EVIDENCE')
            self.attempt = result['evidence']['attempt']+1
            if result['status'] == 'OK' or self.attempt > max_attempts:
                self.cached = result
                return
        cursor = self.store.get('control',self.cursor,dict(seq=0,pending=None))
        require(cursor['seq'] == self.predecessor and cursor['pending'] in (None,self.key),'GAP')

    def save(self, result, authorized):
        proof = ref('Evidence',result)
        ok = result['status'] == 'OK'
        body = dict(binding=self.binding, ref=proof, source=self.event)
        def apply(tx):
            _begin(tx, self.index_digest, self.installed)
            tx.once('evidence',proof,result)
            tx.put('control',self.state,self.version)
            tx.put('control',['delivery',self.key],body)
            tx.put('control',self.cursor,dict(seq=self.event['seq'] if ok else self.predecessor,
                                              pending=None if ok else self.key))
            if not ok and self.attempt == 1:
                tx.once('first',self.key,proof)
        self.store.append(self.event['run'],self.event['task'] or 'session',self.attempt,
                          'observe',self.key,body,self.seq,apply=apply,
                          authorize=lambda tx: _current(tx, self.index_digest, self.installed) and authorized())

