"""Trusted desktop ports for EW.Ext/1.0. Only the controller opens local sources.

The App authenticates the private registry. No worker or extension chooses a
filesystem path, process, authorization, source revision or execution action.
"""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import os
import re
from pathlib import Path
import sqlite3
import subprocess
from threading import Timer

from adapters.isolation import _dir, path_in
from bridge import providers
from desktop import bridge_entry
from bridge.host import _time
from bridge.protocol import make_ref
from core.decode import MAX_BYTES, canonical, strict_loads
from core.snapshot import _read
from core.store import Transaction, digest, ident, natural, operation, require


def _bytes(path):
    return _read(path, lambda p: p == path, metadata=True)


def _json(root, name):
    return strict_loads(_bytes(path_in(root, name)))


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _now():
    return datetime.now(timezone.utc)


def _fresh(live, owner):
    require(live['source'] == 'app.get_usage_limits' and live['authorized'] is True
            and live['stopped'] is False and live['session'] == ident(owner['session'])
            and live['account'] == ident(owner['account'])
            and all(x.casefold() != 'unknown' for x in (owner['session'], owner['account']))
            and 0 <= (_now() - _time(live['observedAt'])).total_seconds() <= 600
            and _now() < _time(owner['expires']), 'REVOKED')
    require(bridge_entry.limit(live, owner.get("budgetControls")) == "CONTINUE", "REVOKED")


def method(base, name, observation, *, roots=None):
    """Select the exact verified location, without touching unrelated plugins."""
    lock = providers.release_lock()
    branch = lock['routes'][name]
    provider, entry = branch['selected'], branch['entry']
    roots = providers.local_roots() if roots is None else roots
    if provider == 'engineering-workflow':
        path = base / 'skill/SKILL.md'
    elif provider == 'superpowers':
        managed = observation['components'][provider]
        path = Path(managed['root']) / 'skills' / entry / 'SKILL.md'
        require(_sha(_bytes(path)) == managed['skills'][entry], 'STALE')
    else:
        root = roots['skills']
        if provider in ('bmad', 'spec-kit'):
            root = roots['skilling']
            if provider == 'spec-kit':
                version = next(r['version'] for r in lock['components'] if r['id'] == provider)
                root /= 'toolkits/spec-kit-' + version
            root /= '.agents/skills'
        else:
            require(provider in ('oh-my-codex', 'gstack-full'), 'MISSING')
        path = root / entry / 'SKILL.md'
        slot = getattr(roots, 'slot', None)
        if slot is not None:
            require(path == slot.file(path.relative_to(slot.root).as_posix()), 'STALE')
    require(path.is_file() and path.stat().st_size > 0, 'MISSING')
    return path


def verify_session(controller, action, name, roots, bundle):
    """Bind a new A02 identity probe and the observed generation to this action."""
    s, ctx = controller.state, controller.ctx
    lock = providers.release_lock()
    require(name in lock['routes'], 'MISSING')
    # I03 status, original-operation lookup and A11 reconciliation consume
    # only the desktop controller. They never renew an implementation proof.
    reconcile = action in ('status', 'query', 'resume')
    active = 'auto' if reconcile else name
    methods = list(dict.fromkeys(['auto', active]))
    observation, artifacts = {}, None
    if s:
        require(s['lock'] == digest(lock) and s['probeDigest'] == controller.probe_digest, 'STALE')
        previous = controller.read(s.get('lastHost',s['initialHost']))
        require(previous['session'] == controller.actor and previous['account'] == digest(ctx['account'])
                and previous['method'] == name and previous['scope'] == controller.owner['scope']
                and previous['run'] == controller.run and previous['native'] == controller.probe_digest
                and previous['expires'] == controller.owner['expires']
                and previous['lock'] == s['lock'] and previous['result'] == 'PASS', 'STALE')
        observation = providers.observe_host(methods=methods)
        prior = (digest({'codex': previous['components']['codex']}) if reconcile
                 else previous['fingerprint'])
    if not s or observation['fingerprint'] != prior or getattr(roots, 'slot', None) is not None:
        verified = {}
        artifacts = providers.verify_artifacts(roots, bundle_roots=bundle, methods=methods,
                                               deps=controller.base.parent / 'deps' if bundle else None,
                                                observation=verified)
        require(not observation or observation == verified, 'STALE')
        observation = verified
    require('codex' in observation['components']
            and observation['fingerprint'] == digest(observation['components']), 'MISSING')
    path = method(controller.base, active, observation, roots=roots)
    method_hash = _sha(_bytes(path))
    if s and active == name and lock['routes'][name]['selected'] != 'superpowers':
        require(s['methodHash'] == method_hash, 'STALE')
    controller.guard()
    body = dict(method=active, methodHash=method_hash, lock=digest(lock), action=action,
                scope=controller.owner['scope'], session=controller.actor,
                account=digest(ctx['account']), expires=controller.owner['expires'],
                originalProbe=previous['originalProbe'] if s else ctx['hostRef'],
                probe=ctx['hostRef'], native=controller.probe_digest, run=controller.run,
                observedAt=controller.live['observedAt'], result='PASS', **observation)
    ref = controller.put('Input', ctx['probe']['opId'] + '.host', body)
    ctx['compatibilityRef'] = ref
    if s and not reconcile:
        s['lastHost'] = ref  # Persist with the next normal save, never an extra business transaction.
    controller.host_observation = observation
    controller.compatibility = dict(ref=ref, result='PASS', fingerprint=body['fingerprint'],
                                    changed=bool(s and prior != body['fingerprint']))
    return artifacts, method_hash


def scans(base, root, snapshot):
    from adapters.pygraph import scanPython
    payload = dict(root=str(root), baseline=snapshot, options={})
    proc = subprocess.run([os.environ['EW_NODE'], str(base / 'adapters/jsgraph.mjs')],
        input=canonical(payload), cwd=base, capture_output=True, timeout=90,
        env={k: os.environ[k] for k in ('SystemRoot', 'EW_NODE', 'EW_DEPS')})
    require(proc.returncode == 0, 'UNKNOWN')
    return dict(js=strict_loads(proc.stdout), py=scanPython(root, snapshot))


def runtime_pin(base, installed):
    if installed:
        return bridge_entry.installation(base)[0]["index"]
    return None


def catalog(base, installed):
    from extension_api.catalog import compile_catalog, validate_index
    if installed:
        raw = _bytes(path_in(base, 'modules/index.json'))
        index = validate_index(base, strict_loads(raw), expected=runtime_pin(base, installed))
        require(canonical(index) == raw, 'STALE')
    else:
        index = compile_catalog(base)
    require(providers.release_lock()['routes'].keys().isdisjoint(
        index['aliases'].keys() | index['modules'].keys()), 'CONFLICT')
    return index


def _config(base, installed, ctl):
    directory = base.parent.parent if installed else ctl
    if directory is None or not os.path.lexists(directory / 'extensions.json'):
        return {}
    config = _json(directory, 'extensions.json')
    require(type(config) is dict, 'SCHEMA')
    return config


def _skill_rows(exe):
    """Query only skills/list. Do not open a thread or require another plugin."""
    cwd = exe.parent
    env = {k: os.environ[k] for k in ('LOCALAPPDATA','APPDATA','TEMP','TMP','USERPROFILE',
                                      'SystemRoot','WINDIR') if k in os.environ}
    env['PATH'] = str(Path(env['SystemRoot']) / 'System32')
    with subprocess.Popen([str(exe), 'app-server', '--stdio'], cwd=cwd, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        timer = Timer(12, proc.kill)
        timer.start()
        try:
            def call(key, method, params):
                proc.stdin.write(canonical(dict(id=key, method=method, params=params)))
                proc.stdin.flush()
                while True:
                    line = proc.stdout.readline(MAX_BYTES + 1)
                    require(line and len(line) <= MAX_BYTES, 'MISSING')
                    row = strict_loads(line)
                    if row.get('id') == key:
                        return row['result']
            call(1, 'initialize', dict(clientInfo=dict(name='ew_skills',version='1.1.0')))
            proc.stdin.write(canonical(dict(method='initialized')))
            rows = call(2, 'skills/list', dict(cwds=[str(cwd)], forceReload=True))['data']
            require(len(rows) == 1 and Path(rows[0]['cwd']) == cwd, 'SCOPE')
            return rows[0]['skills']
        finally:
            try:
                proc.stdin.close()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait()
            finally:
                timer.cancel()


class External:
    """One enabled inventory per controller invocation. Re-check bytes on every use."""
    def __init__(self, slot=None):
        self.slot = slot
        self.rows = None
        self.checked = {}

    def __call__(self, name, sha256):
        if self.rows is None:
            host = providers.observe_host(methods=['auto'])
            desktop = host['components']['codex']
            component = next(r for r in providers.release_lock()['components'] if r['id']=='codex')
            exe = Path(desktop['root']) / component['hostContract']['server']
            self.rows = _skill_rows(exe)
            require(host == providers.observe_host(methods=['auto']), 'STALE')
            self.fingerprint = host['fingerprint']
        matches = [row for row in self.rows if row['name'] == name]
        require(len(matches) == 1, 'MISSING')
        match = matches[0]
        if self.slot is not None:
            require(name == 'bro' and _sha(_bytes(self.slot.file('skills/bro/SKILL.md'))) == sha256, 'STALE')
        root = Path.home() / '.codex/skills'
        _dir(root)
        path = path_in(root, name + '/SKILL.md')
        require(match['scope'] == 'user' and match['enabled'] is True and not match.get('pluginId')
                and Path(match['path']) == path, 'SCOPE')
        raw = _bytes(path)
        lines = raw.decode('utf-8-sig').splitlines()
        require(_sha(raw) == sha256 and lines and lines[0] == '---' and '---' in lines[1:]
                and [s for s in lines[1:lines.index('---', 1)] if s.startswith('name:')]
                == ['name: ' + name], 'STALE')
        self.checked[name] = dict(source='app.skills/list', scope='user', skill=str(path),
                                  sha256=sha256, name=name, fingerprint=self.fingerprint)
        return True


def route(base, installed, index, name, external):
    from extension_api.catalog import resolve
    module = resolve(index, name)
    config = _config(base, installed, None)
    overrides = config.get(module['id'], {})
    require(type(overrides) is dict and overrides.get('enabled', module['config']['enabled']) is True,
            'DISABLED')
    out = dict(module=module['id'], version=module['version'], operations=module['provides'],
               api=module['api'], index=digest(index))
    if 'external' in module:
        spec = module['external']
        external(**spec)
        out.update(external.checked[spec['name']])
    return out


def routes(base, installed, methods, roots, bundle, resolve_core):
    """Share one host observation for the requested closure, retaining caller order."""
    lock = providers.release_lock()
    native = [name for name in methods if name in lock['routes']]
    index = catalog(base, installed) if len(native) < len(methods) else None
    slot = getattr(roots, 'slot', None)
    external, observation = External(slot), {}
    measured = {}
    if native:
        artifacts = providers.verify_artifacts(roots, bundle_roots=bundle, methods=native,
                                               deps=base.parent / 'deps' if bundle else None,
                                               observation=observation, measurements=measured)
    records, outputs, tools = {}, [], {}
    for name in methods:
        if name not in native:
            outputs.append(route(base, installed, index, name, external))
            continue
        ref = resolve_core(name, lambda r, v: records.update({digest(r): v}), artifacts=artifacts)
        path = method(base, name, observation, roots=roots)
        row = dict(providerRef=ref, provider=records[digest(ref)], route=lock['routes'][name],
                   skill=str(path), sha256=_sha(_bytes(path)), observation=observation)
        if slot is not None:
            slot.recheck()
            selected = row['route']['selected']
            require(measured[selected] == slot.deployment(selected), 'STALE')
            row['deployment'] = measured[selected]
            if selected in ('bmad', 'spec-kit', 'oh-my-codex', 'gstack-full'):
                if selected not in tools:
                    tools[selected] = dict(argv=slot.command(base, selected), supply=digest(slot.binding))
                    if selected == "gstack-full":
                        tools[selected].update(browse=slot.command(base, "browse"),
                                               server=slot.command(base, "browse-server"))
                row['tool'] = tools[selected]
        outputs.append(row)
    return outputs[0] if len(outputs) == 1 else {'methods': outputs}

def _database(directory, name):
    import stat
    path = path_in(directory, name)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'IDENTITY')
    return closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2))


def _require_running(tx, project):
    """A11 keeps STOP sticky in both the setup and project namespaces."""
    for namespace in (None, project):
        ref = tx.get('recovery', ['latest', namespace, tx.project])
        if ref is not None:
            row = tx.get('evidence', ref)
            require(row and digest(row) == ref['digest'] and row['run'] == tx.project, 'STALE')
            require(row['reason'] != 'STOPPED', 'STOPPED')


def _check_run(ctl, run, identity, *, required):
    if not required and not os.path.lexists(ctl / 'checkpoint.db'):
        return
    with _database(ctl, 'checkpoint.db') as db:
        db.execute('BEGIN')
        if not required and not db.execute('SELECT 1 FROM project WHERE name=?', (run,)).fetchone():
            return
        project = make_ref('Project', identity, dict(root=identity))
        _require_running(Transaction(db, run), project)


class Archive:
    """Pinned same-project read. The previous controller and its grants stay unopened
    for writes. Only the separate current App registry can authorize this query.
    """
    def __init__(self, root, project, binding, task, policy):
        self.ctl = Path(binding['control'])
        require(self.ctl.is_absolute() and not self.ctl.is_relative_to(root)
                and not root.is_relative_to(self.ctl) and not self.ctl.drive.startswith('\\\\')
                and ident(task), 'SCOPE')
        policy(root, self.ctl)
        _dir(self.ctl)
        self.project = project
        self.task = task
        owner = _json(self.ctl, 'owner.json')
        require(owner['source'] == 'app.userMessage' and owner['protected'] is False
                and owner['root'] == str(root) and digest(owner) == binding['owner'], 'IDENTITY')
        self.owner = owner
        self.run = digest([owner['session'], owner['turn']])
        self.book, self.key = self.ctl, 'desktop'
        if self.ctl.parent.name == 'runs' and self.ctl.name == self.run[:16]:
            self.book, self.key = self.ctl.parent.parent, ['desktop', self.run]
        self.revision = self.stamp()

    def stamp(self):
        require(not (self.ctl / 'STOP').exists() and _json(self.ctl, 'owner.json') == self.owner, 'REVOKED')
        with _database(self.book, 'ledger.db') as db:
            tx = Transaction(db, self.project['key'])
            state = tx.get('control', self.key)
            require(state and state['owner'] == digest(self.owner) and state['identity'] == _dir(self.ctl)
                    and 'planRef' in state and 'admissionRef' in state, 'SCOPE')
            ref = state['grant']
            grant = tx.get('grant', ref['key'])
            require(grant and grant['revoked'] is False and grant['epoch'] == tx.epoch and
                    digest(grant) == ref['digest'] and 'READ' in grant['scope'], 'REVOKED')
            revision = [tx.seq, tx.tip, tx.epoch, digest(state)]
        with _database(self.ctl, 'checkpoint.db') as db:
            cp = Transaction(db, self.run)
            _require_running(cp, self.project)
            return digest([revision, cp.seq, cp.tip, self.run, self.task])

    def read(self, topics):
        from bridge.recovery import _sealed
        facts = []
        def add(topic, value, ref, verified=True):
            if topic in topics:
                facts.append(dict(topic=topic, id='task.' + topic, value=value,
                                  ref=ref, verified=verified))
        with _database(self.book, 'ledger.db') as db:
            tx = Transaction(db, self.project['key'])
            state = tx.get('control', self.key)
            plan_ref = state['planRef']
            plan = _json(self.ctl, 'objects/' + digest(plan_ref) + '.json')
            require(digest(plan) == plan_ref['digest'] and self.task in plan['cards'], 'SCOPE')
            row = plan['cards'][self.task]
            add('goal', self.owner['goal'], digest(self.owner))
            add('baseline', state['baseline'], digest(state['baseRef']))
            add('interfaces', plan['interfaces'][row['interface']], digest(plan_ref))
            add('approval', state['approved'], digest(state['admissionRef']), False)
            card = state['cards'].get(self.task)
            if card:
                add('attempts', card['attempt'], digest(card['assignment']))
            if {'tasks','pending'} & topics:
                ref = tx.get('delivery', ['EW11.pass',digest(state['admissionRef']),self.task])
                if ref:
                    proof = _sealed(tx, self.project, ref)
                    require(card and proof['assignments'][self.task] == card['assignment'] and
                            proof['deltaRefs'][self.task] == card['delta'], 'STALE')
                add('tasks', 'accepted' if ref else 'unaccepted', digest(ref or plan_ref))
                add('pending', not bool(ref), digest(ref or plan_ref))
            if 'failures' in topics:
                snap = state['batches'].get(row['receiptBatchId'], {}).get('snapshot')
                first = tx.get('first', ['EW11.test', snap]) if snap else None
                if first and first['job']['card'] == self.task and first['job']['snapshot'] == snap:
                    add('failures', digest(first), digest(['EW11.test',snap]))
        if 'checkpoint' in topics:
            with _database(self.ctl, 'checkpoint.db') as db:
                tx = Transaction(db, self.run)
                ref = tx.get('recovery', ['latest', self.project, self.run])
                if ref:
                    value = tx.get('evidence', ref)
                    require(digest(value) == ref['digest'] and value['run'] == self.run
                            and value['reason'] != 'STOPPED', 'STALE')
                    add('checkpoint', self.task in value['pausedCards'], digest(ref))
        require(self.stamp() == self.revision, 'STALE')
        return facts


def _check_source(record, session):
    source, kind = record['source'], record['type']
    require(source in ('manual','simulation','unavailable','host','controller'), 'SCOPE')
    if source == 'host':
        host = record['host']
        require(host['thread'] == session and ident(host['id']) and ident(host['turn'])
                and _time(host['at']) <= _now(), 'SCOPE')
        if kind in ('context.before','context.after'):
            stage = 'item/started' if kind == 'context.before' else 'item/completed'
            require(host['item'] == 'contextCompaction' and host['event'] == stage, 'SCOPE')
        else:
            require(host['event'] == kind, 'SCOPE')
    elif kind in ('context.before','context.after'):
        require(source != 'controller', 'SCOPE')


class ReadSession:
    """Separate from Desktop: never admit, migrate or start an old run."""
    def __init__(self, base, installed, root, ctl, key, policy, *, restored=None):
        from extension_api.public import Runtime
        require(root.is_absolute() and ctl.is_absolute() and not root.is_relative_to(ctl)
                and not ctl.is_relative_to(root) and not any(
                    path.drive.startswith('\\\\') for path in (root,ctl)), 'SCOPE')
        self.base, self.installed, self.root, self.ctl = base, installed, root, ctl
        self.policy, self.policy_value = policy, policy(root, ctl)
        self.reverse = restored is not None
        self.entry = restored or (bridge_entry.Entry(base, root, ctl, read=True) if installed else None)
        self.identity = _dir(ctl)
        self.project = digest(_dir(root))
        self.access = access = _json(ctl,'access.json')
        self.supply = None
        if self.entry and not self.reverse and 'supply' in self.entry.item:
            from bridge import supply
            self.supply = supply.installed(base, account=access['account'])
        self.config = _config(base, installed, ctl)
        require(access['source'] == 'app.userMessage' and access['root'] == str(root)
                and ident(access['turn']) and type(access['scope']) is list
                and 'READ' in access['scope'],
                'SCOPE')
        natural(access['epoch'])
        self.run = digest([access['session'],access['turn']])
        self.binding = binding = access['records'][ident(key)]
        self.path = path_in(ctl,'reads/' + key + '.json')
        self.archive = None
        self.recheck()
        raw = _bytes(self.path)
        require(_sha(raw) == binding['sha256'], 'STALE')
        self.key = key
        self.record = strict_loads(raw)
        if self.reverse:
            self.index = restored.index()
            return
        self.index = catalog(base, installed)
        if "migrated" in self.binding:
            return
        self.external = External(self.supply)
        self.runtime = Runtime(base, self.index, ctl, expected=runtime_pin(base, installed), authorize=self.authorize,
                               config=self.config, external=self.external)

    def source(self):
        from extension_api.public import TOPICS
        record, access, binding = self.record, self.access, self.binding
        require(type(access["topics"]) is list and set(access["topics"]) <= TOPICS
                and type(access["modules"]) is dict and type(record) is dict
                and record["task"] == binding["task"] and record["eventId"] == self.key
                and type(record["data"]) is dict, "SCOPE")
        require(len(binding.keys() & {"history", "archive", "migrated"}) <= 1, "SCOPE")
        if self.reverse:
            require("migrated" in binding, "SCOPE")
        if self.entry and self.entry.trial:
            require(not binding.keys() & {"history", "archive", "migrated"}, "SCOPE")
        root, policy = self.root, self.policy
        self.historical = 'history' in binding
        source_session = access['session']
        if self.historical:
            history = binding['history']
            source_session = ident(history['session'])
            require('QUERY' in access['scope'] and source_session != access['session']
                    and record['source'] == 'host' and history['evidence'] == digest(record['host']), 'SCOPE')
        _check_source(record, source_session)
        if 'archive' in binding:
            require('QUERY' in access['scope'], 'SCOPE')
            project = make_ref('Project', self.project, dict(root=self.project))
            self.archive = Archive(root, project, binding['archive'], record['task'], policy)

    def recheck(self):
        if self.supply:
            self.supply.recheck()
        require(_dir(self.ctl) == self.identity and digest(_dir(self.root)) == self.project and
                self.policy(self.root, self.ctl) == self.policy_value and
                canonical(_json(self.ctl, 'access.json')) == canonical(self.access)
                and not (self.ctl/'STOP').exists()
                and canonical(_config(self.base, self.installed, self.ctl)) == canonical(self.config),
                'REVOKED')
        live = _json(self.ctl, 'live.json')
        _fresh(live, self.access)
        if self.entry:
            self.entry.recheck()
            require(self.entry.projection['live'] == digest(live) and bridge_entry.limit(
                live, self.entry.projection['budgetControls']) == 'CONTINUE', 'REVOKED')
        _check_run(self.ctl, self.run, self.project, required=False)
        if self.archive:
            require(self.archive.stamp() == self.archive.revision, 'STALE')

    def authorize(self, event, mid):
        self.recheck()
        path = path_in(self.ctl, 'reads/' + self.record['eventId'] + '.json')
        require(event == self.event and _sha(_bytes(path)) == self.binding['sha256'], 'STALE')
        grant = self.access['modules'][mid] if mid else {}
        require(type(grant) is dict, "SCOPE")
        if mid and 'context.read' in self.index['modules'][mid]['permissions']:
            require('QUERY' in self.access['scope'], 'SCOPE')
        permissions = grant.get('permissions', [])
        require(type(permissions) is list and set(permissions) <=
                {'events.read','reply.read','context.read'}, 'SCOPE')
        return dict(project=self.project, run=self.run, task=self.record['task'],
                    account=digest(self.access['account']), epoch=natural(self.access['epoch']),
                    active=True, quota=True, permissions=permissions, topics=self.access['topics'],
                    auto=grant.get('auto') is True, authority=self.authority)

    def facts(self, event, topics):
        body = self.record['data']
        require(set(body) == {'facts','current'} and type(body['facts']) is list, 'SCHEMA')
        rows = []
        for fact in body['facts']:
            if fact['topic'] in topics:
                rows.append(dict(fact,verified=False) if fact['topic']=='approval' else fact)
        restricted = len(rows) < len(body['facts'])
        if self.archive:
            rows.extend(self.archive.read(topics))
        return dict(facts=rows, current=body['current'], restricted=restricted)

    def run_locked(self, action, name=None, operation=None, topics=None, *, method_count=None):
        if not self.entry:
            return self.execute(action, name, operation, topics)
        request = dict(action=action, name=name, operation=operation, topics=topics,
                       record=self.key, input=self.binding["sha256"])
        migrated = "migrated" in self.binding
        with bridge_entry.preflight_read(self.entry, request, self.recheck):
            if method_count is not None:
                require(method_count == int(action == "observe"), "SCOPE")
            self.source()
            if migrated:
                previous = _migrated(self, action, name, operation, topics)
                request["history"] = previous["evidence"]
            else:
                self.plan(action, name, operation, topics)
        self.recheck()
        pin = bridge_entry.start_read(self.entry, request)
        if migrated:
            result = _migrated(self, action, name, operation, topics)
            require(previous == result, "STALE")
        else:
            result = self.execute(action, name, operation, topics)
        self.recheck()
        bridge_entry.close_read(self.entry, pin, result, self.recheck)
        return result

    def plan(self, action, name, operation, topics):
        """No callbacks into a handler or its database. Rechecked at use."""
        from extension_api.catalog import resolve
        from extension_api.events import project_facts
        from extension_api.public import TOPICS, make_event
        r = self.record
        self.authority = digest([self.access['session'], self.access['turn'], self.access['epoch'],
                                 self.access['account'], self.access['scope'], self.access['topics'],
                                 self.access['expires'], self.access['modules']])
        revision = digest([self.binding, self.archive.revision if self.archive else None])
        direct = action != 'publish'
        stream = digest([action, r['stream'], self.authority, r['eventId'] if direct else None])
        self.event = event = make_event(self.project, self.run, r['task'], stream,
            1 if direct else r['seq'], digest([action,r['eventId'],self.authority]),
            r['type'], r['source'], revision)
        if topics is not None:
            require(type(topics) is list and all(type(t) is str for t in topics)
                    and set(topics) <= TOPICS, "SCOPE")
        selected = []
        if action == 'publish':
            require(name is None and operation is None, 'SCOPE')
            for mid in self.index["subscriptions"].get(event["type"], []):
                module = self.index["modules"][mid]
                if module["kind"] != "skill":
                    selected.append((module, module["provides"][0]))
        elif action == 'reply':
            require(name is None and operation is None and topics is None and r['type']=='reply.prepare',
                    'SCOPE')
            for mid, module in self.index['modules'].items():
                config = self.config.get(mid, {})
                if (module['kind'] == 'skill' and 'reply.read' in module['permissions']
                        and type(config) is dict and config.get('auto') is True
                        and config.get('enabled',module['config']['enabled']) is True
                        and self.access['modules'].get(mid,{}).get('auto') is True):
                    selected.append((module, module["provides"][0]))
        else:
            require(action == 'observe' and name, 'SCOPE')
            module = resolve(self.index, name)
            if operation is None:
                require(len(module['provides']) == 1, 'SCOPE')
                operation = module['provides'][0]
            selected.append((module, operation))
        for module, op in selected:
            mid = module["id"]
            require(op in module["provides"] and mid in self.access["modules"], "SCOPE")
            grant = self.authorize(event, mid)
            permissions = set(module["permissions"])
            require(permissions <= set(grant["permissions"]), "SCOPE")
            config = dict(module["config"], **self.config.get(mid, {}))
            require(config["enabled"] is True and (config.get("auto") is not True or grant["auto"]), "DISABLED")
            if "context.read" in permissions:
                allowed = set(grant["topics"])
                if topics is not None:
                    allowed.intersection_update(topics)
                require(allowed and r["data"].keys() == {"facts", "current"}, "SCOPE")
                project_facts(r["data"], allowed, event)
            if "reply.read" in permissions:
                data = r["data"]
                require(r["type"] == "reply.prepare" and self.archive is None and r["source"] != "unavailable"
                        and data.keys() == {"original", "candidate", "required"}
                        and type(data["original"]) is type(data["candidate"]) is str
                        and type(data["required"]) is list
                        and all(type(t) is str for t in data["required"]), "SCOPE")
        return selected

    def execute(self, action, name=None, operation=None, topics=None):
        from extension_api.public import FactSource
        if not self.entry:
            self.source()
        selected = self.plan(action, name, operation, topics)
        if action == "publish":
            return dict(results=self.runtime.publish(self.event, FactSource(self.facts), topics=topics),
                        historical=self.historical)
        if action == "reply":
            return dict(results={m["id"]: self.observe(m, op, None) for m, op in selected})
        (module, operation), = selected
        return dict(self.observe(module, operation, topics), historical=self.historical)

    def observe(self, module, operation, topics):
        from extension_api.public import FactSource
        data = self.record['data']
        if 'reply.read' in module['permissions']:
            require(self.record['type'] == 'reply.prepare' and self.archive is None
                    and self.record['source'] != 'unavailable', 'SCOPE')
        if 'context.read' in module['permissions']:
            require('QUERY' in self.access['scope'], 'SCOPE')
            data = FactSource(self.facts)
        result = self.runtime.observe(module['id'], operation, self.event, data, topics=topics)
        if 'external' in module and result['status'] == 'OK':
            result['external'] = self.external.checked[module['external']['name']]
        return result

def _committed(controller):
    """Reconstruct subscribed source positions after a controller interruption."""
    s = controller.state
    if s:
        for seq, (key, kind, topic) in enumerate((
                ('baseRef','baseline.created','baseline'), ('planRef','plan.frozen','interfaces')), 1):
            if key in s:
                ref = s[key]
                value = controller.read(ref)
                yield 'desktop', seq, kind, 'controller', topic, ref, value, s[key + 'Seq']
    with _database(controller.ctl, 'checkpoint.db') as db:
        tx = Transaction(db, controller.run)
        for seq, payload in db.execute(
                'SELECT seq,payload FROM event WHERE project=? ORDER BY seq', (controller.run,)):
            ref = strict_loads(payload)['request']['result']
            value = tx.get('evidence', ref)
            require(digest(value) == ref['digest'] and value['run'] == controller.run, 'STALE')
            require(value['reason'] != 'STOPPED', 'STOPPED')
            kind = {'LOW_QUOTA': 'quota.low', 'RECHECKED': 'session.resume'}.get(
                value['reason'], 'context.before')
            yield 'checkpoint', seq, kind, 'checkpoint', 'checkpoint', ref, value, seq


def _automatic(controller):
    from extension_api.public import Runtime, FactSource, make_event
    ctl, base = controller.ctl, controller.base
    installed = controller.installed
    project = digest(_dir(controller.root))
    owner = controller.owner
    cfg = _config(base, installed, ctl)

    def authorize(event, mid):
        controller.guard()
        _fresh(controller.live, owner)
        if installed:
            require(bridge_entry.limit(controller.live, controller.parent["budgetControls"]) == "CONTINUE",
                    "REVOKED")
        _check_run(ctl, controller.run, project, required=True)
        require('READ' in owner['scope'] and digest(_dir(controller.root)) == project
                and _config(base, installed, ctl) == cfg, 'REVOKED')
        if controller.state:
            s = controller.state
            controller.gate.authority.resolve(s['grant'], actor=controller.actor,
                run=controller.run, baseline=s['baseline'], action='READ')
        return dict(project=project, run=controller.run, task=None, active=True, quota=True,
                    permissions=['events.read','context.read'] if mid else [], topics=[topic],
                    account=digest(owner['account']), epoch=0, owner=digest(owner))

    reports = {}
    runtime = Runtime(base, catalog(base, installed), ctl, expected=runtime_pin(base, installed),
                      authorize=authorize, config=cfg)
    for stream, seq, kind, source, topic, ref, value, position in _committed(controller):
        event = make_event(project, controller.run, None, stream, seq, digest(['commit',stream,ref]),
                           kind, source, digest([stream,position,ref]))
        def read(event, topics):
            # Only previously committed references. No source text or approvals.
            row = dict(topic=topic, id=topic, value=digest(value), verified=True, ref=digest(ref))
            return dict(facts=[row], current={})
        response = runtime.publish(event, FactSource(read), topics=[topic])
        reports[kind if stream=='desktop' else stream] = response
    return reports


def after_commit(controller, action, result):
    """Never let an observation change a commit result, stop or A11 sequence."""
    if hasattr(controller, 'compatibility'):
        result['compatibility'] = controller.compatibility
    if action not in ('start','plan','pause','resume','status') and 'checkpoint' not in result:
        return result
    try:
        if 'checkpoint' in result:
            require(result['checkpoint']['reason'] != 'STOPPED', 'STOPPED')
        controller.guard()
        _fresh(controller.live, controller.owner)
        _check_run(controller.ctl, controller.run, digest(_dir(controller.root)), required=True)
        result['observations'] = _automatic(controller)
    except Exception:
        result['observations'] = dict(status='UNAVAILABLE', impact='observations')
    return result

# Historical observations are read-only, including the authorization check.
# Never instantiate Runtime on either copy of a transferred database.
_HISTORY_HEAD = ["EW12", "history-head"]
_HISTORY_GENERATION = ["EW12", "history-generation"]


def _book_status(descriptor, expected, project):
    require(expected is not None and expected["db"] == {
        k: descriptor[k] for k in ("file", "sha256")} and
        descriptor["status"]["projects"] == {project: {
            k: expected[k] for k in ("seq", "epoch", "tip")}}, "STALE")


def _migration(copy, destination, before, after):
    project, run = copy["project"], copy["run"]
    with _database(destination, "observations.sqlite3") as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        tx = Transaction(db, project)
        row = db.execute("SELECT payload,receipt FROM event WHERE project=? AND seq=?",
                         (project, tx.seq)).fetchone()
        require(row and before["seq"] + 1 == tx.seq == after["seq"]
                and tx.epoch == before["epoch"] == after["epoch"], "STALE")
        receipt = strict_loads(row[1])
        request = strict_loads(row[0])["request"]
        query = request["query"]
        op = copy["operation"]
        require(query["project"] == project and query["run"] == run and query["operation"] == op
                and query["directory"] == str(destination)
                and query["target"] == copy["receipt"]["target"]
                and query["config"] == digest(copy["receipt"]["config"])
                and receipt == copy["receipt"]["receipt"] and receipt["prev"] == before["tip"]
                and digest(receipt) == after["tip"] and tx.previous(
                    operation(run, "session", 0, "migrate", digest(op)), request) == receipt
                and tx.get("control", ["catalogue"]) == dict(
                    operation=op, target=query["target"], request=digest(request)), "STALE")
        return query


def history_copy(copy, *, project_root, account_scope):
    """R104 supplies confirmed provenance for a genuine I19 move on an isolated copy."""
    project, run = copy["project"], ident(copy["run"])
    require(digest(_dir(project_root)) == project and re.fullmatch("[0-9a-f]{64}", account_scope), "SCOPE")
    source, dest = Path(copy["source"]), Path(copy["path"])
    require(source.is_absolute() and dest.is_absolute() and not source.is_relative_to(dest)
            and not dest.is_relative_to(source) and not dest.is_relative_to(project_root)
            and not source.is_relative_to(project_root), "SCOPE")
    for name in ("owner.json", "access.json"):
        if os.path.lexists(source / name):
            owner = bridge_entry.load(source, name)
            require(owner["source"] == "app.userMessage" and owner["root"] == str(project_root)
                    and digest(owner["account"]) == account_scope
                    and digest([owner["session"], owner["turn"]]) == run, "SCOPE")
    old = bridge_entry.book_snapshot(source, project, run)
    new = bridge_entry.book_snapshot(dest, project, run)
    _book_status(copy["before"], old, project)
    _book_status(copy["after"], new, project)
    query = _migration(copy, dest, old, new)
    require(old == bridge_entry.book_snapshot(source, project, run)
            and new == bridge_entry.book_snapshot(dest, project, run), "STALE")
    return dict(project=project, root=str(project_root), run=run, accountScope=account_scope,
                operation=copy["operation"], source=str(source), path=str(dest), before=old, after=new,
                migration=copy["receipt"], sourceIndex=query["source"], targetIndex=query["target"],
                reverse=query["reverse"])


_HISTORY_TAIL = ["EW12", "history-tail"]
_INSTALLATION = ["EW12", "installation"]


def _state_original(root, pin, registry_id):
    """Only the setup-owned, content-addressed copy of the original active image."""
    from pack.host_lock import plain_read
    if pin is None:
        return None
    require(type(pin) is str and re.fullmatch("[0-9a-f]{64}", pin), "SCHEMA")
    try:
        raw = plain_read(root.parent / "Setup" / "proofs" / pin)
    except OSError:
        raise ValueError("MISSING") from None
    require(_sha(raw) == pin, "STALE")
    state = strict_loads(raw)
    fields = {"home", "originalAbsent", "origin", "versions"}
    require(type(state) is dict and canonical(state) == raw and state.keys() in (fields, fields | {"registryId"})
            and state["home"] == _dir(bridge_entry.home()) and type(state["originalAbsent"]) is bool
            and type(state["origin"]) is dict and type(state["versions"]) is list and state["versions"], "STALE")
    versions = state["versions"]
    require(len({row["artifactDigest"] for row in versions}) == len(versions), "CONFLICT")
    for row in versions:
        require(all(type(row[k]) is str and re.fullmatch("[0-9a-f]{64}", row[k])
                    for k in ("artifactDigest", "index")), "SCHEMA")
    legacy = versions[-1]["artifactDigest"] == providers.BASE_ARCHIVE
    require(("registryId" not in state if legacy else state.get("registryId") == registry_id), "IDENTITY")
    return state


def _registration(root, registry_id, generation, request, previous):
    """Prove a transition from both full registration images, independent of source claims."""
    pins = request["registration"]
    require(type(pins) is dict and pins.keys() == {"registryId","before","after"}
            and pins["registryId"] == registry_id and (previous is None or pins["before"] == previous["after"]),
            "STALE")
    before, after = [_state_original(root, pins[side], registry_id) for side in ("before","after")]
    old = before["versions"] if before else []
    new = after["versions"] if after else []
    for state, side in ((before, "before"), (after, "after")):
        anchor = request[side]
        if state is not None and "registryId" in state:
            require(anchor and anchor["active"] == pins[side] and anchor["root"] == _dir(root), "STALE")
        else:
            require(anchor is None, "STALE")
    source = old[-1]["artifactDigest"] if old else None
    target = new[-1]["artifactDigest"] if new else None
    require(source == generation["source"] and target == generation["target"]
            and (not old or old[-1]["index"] == generation["sourceIndex"])
            and (not new or new[-1]["index"] == generation["targetIndex"]), "INCOMPATIBLE")
    if generation["reverse"]:
        require(old and "registryId" in before and (not new or canonical(new) == canonical(old[:-1])), "INCOMPATIBLE")
    else:
        require(new and "registryId" in after and canonical(old) == canonical(new[:-1]), "INCOMPATIBLE")
        image = new[-1].get("preimage", {})
        if "state" in image:
            require(image["state"] == digest(before), "STALE")
    if after is None:
        return digest(None)
    return digest(dict(active=pins["after"], registryId=registry_id, generation=digest(generation)))


def history_request(tx, request, *, generation, registry_id, before_raw, after_raw):
    """S104 calls before any mutation in the already-authorized I03 switch transaction.

    Pass original forward _change active bytes (or None), also on undo.
    The installer must have preserved each non-null image in private Setup/proofs.
    Only pins, never the local settings or the registration bodies, enter the event.
    """
    root = bridge_entry.private_root(bridge_entry.home())
    require(type(request) is dict and request.keys() == {"before","after","switch","undo"}
            and request["switch"] == generation["operation"] and type(request["undo"]) is bool
            and tx.get("control", _INSTALLATION) == request["before"], "STALE")
    pins = dict(registryId=registry_id, before=None if before_raw is None else _sha(before_raw),
                after=None if after_raw is None else _sha(after_raw))
    active = root / "active.json"
    current = _bytes(active) if os.path.lexists(active) else None
    require(current == before_raw, "STALE")
    chain = _history_chain(tx, registry_id)
    prior = chain[-1] if chain else None
    if request["undo"]:
        require(prior == generation, "STALE")
        forward = dict(request, before=request["after"], after=request["before"], undo=False, registration=pins)
        require(tx.previous(digest(["installation",forward]), forward), "STALE")
    else:
        require(generation["previous"] == (digest(prior) if prior else None), "STALE")
        if prior:
            head = tx.get("control", _HISTORY_HEAD)
            require(pins["before"] == (head["active"] if head else None), "STALE")
        _history_edges([*chain,generation], root)
        forward = dict(request, registration=pins)
    _registration(root, registry_id, generation, forward, None)
    return dict(request, registration=pins)


def _history_chain(tx, registry_id):
    """Replay the installation switches, not the set of retained evidence rows.

    A failed switch and its matching undo remain in I03 but do not become
    ancestors of a later installation. Only the selected lineage is usable.
    """
    from bridge.rootmap import registryId
    from types import SimpleNamespace

    r = bridge_entry.private_root(bridge_entry.home())
    book = Path(tx._db.execute("PRAGMA database_list").fetchone()[2])
    require(tx.project == "EW12.Roots" and book == r / "routes.db"
            and registryId(SimpleNamespace(path=book, project=tx.project)) == registry_id, "IDENTITY")
    bridge_entry.verify_projections(tx)
    pointers = [digest(k) for k in (_HISTORY_HEAD, _HISTORY_TAIL, _INSTALLATION)]
    # Empty preimage, including after a fully undone first activation.
    stack = [(None, None, digest(None), None, None)]
    seen = set()
    for raw, in tx._db.execute("SELECT payload FROM event WHERE project=? ORDER BY seq", (tx.project,)):
        event = strict_loads(raw)
        writes = [(key, value) for domain, key, value in event["changes"]
                  if domain == "control" and key in pointers]
        pins = [v for domain, key, v in event["changes"] if domain == "evidence"
                and key == digest([*_HISTORY_GENERATION, v])]
        if not writes:
            require(not pins, "STALE")
            continue
        require(len(writes) == 3 and set(dict(writes)) == set(pointers), "STALE")
        head_hash, tail_hash, anchor_hash = [dict(writes)[k] for k in pointers]
        req = event["request"]
        require(type(req) is dict and set(req) == {"before","after","switch","undo","registration"}
                and type(req["undo"]) is bool and event["op"] == digest(["installation", req])
                and req["before"] == stack[-1][3] and digest(req["after"]) == anchor_hash, "STALE")
        switch = ident(req["switch"])
        if req["undo"]:
            require(not pins and len(stack) > 1 and stack[-1][1]["operation"] == switch and
                    req["registration"] == stack[-1][4], "STALE")
            stack.pop()
            require((tail_hash, head_hash, req["after"]) ==
                    (digest(stack[-1][0]), stack[-1][2], stack[-1][3]), "STALE")
            continue
        require(len(pins) == 1 and switch not in seen, "CONFLICT")
        seen.add(switch)
        pin = pins[0]
        gen = tx.get("evidence", [*_HISTORY_GENERATION, pin])
        require(gen and digest(gen) == pin and tail_hash == digest(pin)
                and gen["schema"] == "EW12.History/1" and gen["operation"] == switch
                and gen["previous"] == stack[-1][0], "STALE")
        require(head_hash == _registration(r, registry_id, gen, req, stack[-1][4]), "STALE")
        stack.append((pin, gen, head_hash, req["after"], req["registration"]))
    pin, _, head_hash, anchor, _ = stack[-1]
    require(tx.get("control", _HISTORY_TAIL) == pin and tx.get("control", _INSTALLATION) == anchor
            and digest(tx.get("control", _HISTORY_HEAD)) == head_hash, "STALE")
    chain = [record[1] for record in stack[1:]]
    _history_edges(chain, r)
    return chain


def _history_edges(chain, root):
    """Bind package identities separately from the conversion format at uninstall."""
    first = None
    prior = None
    previous = {}
    for gen in chain:
        reverse = gen["reverse"]
        source, target = gen["source"], gen["target"]
        require(type(reverse) is bool and type(gen["copies"]) is list, "SCHEMA")
        artifact, runtime, development = ((source, gen["sourceIndex"], gen["targetIndex"]) if reverse else
                                          (target, gen["targetIndex"], gen["sourceIndex"]))
        require(all(type(k) is str and re.fullmatch("[0-9a-f]{64}", k)
                    for k in (artifact, runtime, development)) and runtime != development
                and artifact != providers.BASE_ARCHIVE, "INCOMPATIBLE")
        if first is None:
            first = (artifact, runtime, development)
        require(first == (artifact, runtime, development) and
                (target if reverse else source) in (None, providers.BASE_ARCHIVE), "INCOMPATIBLE")
        if prior is None:
            require(not reverse and (source == providers.BASE_ARCHIVE or not gen["copies"]), "INCOMPATIBLE")
        else:
            require(reverse != prior["reverse"] and source == prior["target"] and
                    gen["sourceIndex"] == prior["targetIndex"], "INCOMPATIBLE")
        current = {}
        for row in gen["copies"]:
            key = (row["project"], ident(row["run"]))
            require(key not in current and row["reverse"] is reverse and all(
                row[k] == gen[k] for k in ("sourceIndex","targetIndex")), "STALE")
            base = dict(path=row["source"], project=row["project"], run=row["run"], root=row["root"],
                        accountScope=row["accountScope"], sha256=row["before"]["db"]["sha256"])
            op = digest([gen["operation"], base, reverse])
            dest = root.parent / "Setup/history" / ident(gen["operation"]) / op[:16]
            require(re.fullmatch("[A-Za-z0-9_-]{1,128}", gen["operation"])
                    and op == row["operation"] and str(dest) == row["path"], "STALE")
            if key in previous:
                old = previous[key]
                require(row["source"] == old["path"] and row["before"] == old["after"] and
                        all(row[k] == old[k] for k in ("accountScope", "root")), "STALE")
            else:
                # With no active install there is nowhere to acquire a new
                # observation. Only the immediately preceding export can supply it.
                require(source is not None, "INCOMPATIBLE")
            current[key] = row
        require(previous.keys() <= current.keys(), "MISSING")
        previous, prior = current, gen


def _committed_generation(tx, head, anchor, *, lineage=None):
    """Keep the original R104 port and optionally return the proven ancestor list."""
    require(head and head == tx.get("control", _HISTORY_HEAD)
            and anchor == tx.get("control", _INSTALLATION), "STALE")
    root = bridge_entry.private_root(bridge_entry.home())
    require(head["active"] == digest(_json(root, "active.json")), "STALE")
    chain = _history_chain(tx, head["registryId"])
    require(chain and head["generation"] == digest(chain[-1]) and chain[-1]["target"] is not None, "STALE")
    if lineage is not None:
        lineage.extend(chain)
    return chain[-1]


def _native_observation(tx, root, row, artifact):
    """A new D01 observation must have an actual independent read or released owner."""
    project, run = row["project"], row["run"]
    folder = bridge_entry.project_folder(root, project)
    ctl = folder / "runs" / run[:16]
    require(str(ctl) == row["source"], "SCOPE")
    pin = tx.get("control", ["EW12","reads"], {}).get(project, {}).get(run)
    if pin:
        receipt = bridge_entry._closed(tx, root, project, run, pin)
        require(receipt and receipt["book"] == row["before"] and receipt["installed"] == artifact
                and receipt["path"] == row["root"] and receipt["accountScope"] == row["accountScope"]
                and receipt["trial"] is None, "STALE")
        return
    from bridge.registry import readRecord
    from bridge.rootmap import _file
    route = tx.get("control", ["EW12","roots"], {}).get(project)
    require(route and route["control"] == digest(_dir(folder)) and route["book"] == _file(folder / "ledger.db")
            and route["accountScope"] == row["accountScope"] and route["path"] == row["root"], "IDENTITY")
    owner = _json(ctl, "owner.json")
    require(owner["source"] == "app.userMessage" and digest([owner["session"], owner["turn"]]) == run
            and owner["root"] == row["root"] and digest(owner["account"]) == row["accountScope"], "SCOPE")
    with _database(folder, "ledger.db") as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        book = Transaction(db, project)
        desktop = book.get("control", ["desktop", run])
        require(desktop and desktop["identity"] == _dir(ctl) and desktop["owner"] == digest(owner), "IDENTITY")
        start = desktop["rootRef"]
        opened = readRecord(book, start, run=run, kind="Root")
        final = book.get("control", ["EW12", project, run, "Root", opened["opId"]])
        closed = readRecord(book, final, run=run, kind="Root")
        receipt = book.previous(final["key"], dict(before=start, after=final))
        require(receipt and receipt["seq"] == closed["expectedSeq"] + 1 and
                closed["body"]["anchor"] == dict(opened["body"]["anchor"], state="RELEASED")
                and closed["body"]["anchor"]["accountScope"] == row["accountScope"], "PENDING")


def _checked_books(tx, chain, root, *, account, selected=None):
    """Only cross into content for the caller's authorized project and run."""
    seen = set()
    for gen in chain:
        for row in gen["copies"]:
            project, run = row["project"], row["run"]
            if selected is not None and (selected != (project, run) or row["accountScope"] != account):
                continue
            require(row["accountScope"] == account and digest(_dir(Path(row["root"]))) == project, "SCOPE")
            if gen["reverse"] and (project, run) not in seen:
                _native_observation(tx, root, row, gen["source"])
            seen.add((project, run))
            source, dest = Path(row["source"]), Path(row["path"])
            require(bridge_entry.book_snapshot(source, project, run) == row["before"] and
                    bridge_entry.book_snapshot(dest, project, run) == row["after"], "STALE")
            move = _migration(dict(row, receipt=row["migration"]), dest, row["before"], row["after"])
            artifact = gen["source"] if gen["reverse"] else gen["target"]
            require(move["root"] == str(root / ("v-" + artifact[:24]) / "base")
                    and move["source"] == gen["sourceIndex"] and move["target"] == gen["targetIndex"]
                    and move["reverse"] is gen["reverse"], "STALE")


def retained_generation(tx, *, registry_id, account_scope, target):
    """S104 only. Caller holds the user lock and a new, independently approved stage.

    None means no committed installation ancestor. A proven uninstall returns its
    entire immutable generation (including an empty copies list). Missing, active,
    incompatible or incomplete provenance raises; never convert an error to None.
    """
    r = bridge_entry.private_root(bridge_entry.home())
    require(not any(os.path.lexists(r / name) for name in ("active.json","transaction.json","checking.json"))
            and tx.get("control", _HISTORY_HEAD) is None and tx.get("control", _INSTALLATION) is None, "SCOPE")
    chain = _history_chain(tx, registry_id)
    if not chain:
        require(not tx.get("control", ["EW12","roots"]) and not tx.get("control", ["EW12","reads"]),
                "UNKNOWN")
        return None
    exported = chain[-1]
    require(exported["reverse"] and exported["target"] is None
            and exported["source"] == target["artifactDigest"] and exported["sourceIndex"] == target["index"],
            "INCOMPATIBLE")
    _checked_books(tx, chain, r, account=account_scope)
    return exported


def _historical_delivery(body, tx, query):
    from extension_api.events import check_event
    source = check_event(body["source"])
    if source["task"] != query["task"] or source["run"] != query["sourceRun"]:
        return None
    require(source["project"] == tx.project, "SCOPE")
    ref = body["ref"]
    value = tx.get("evidence", ref)
    require(value and digest(value) == ref["digest"] == ref["key"] and ref["kind"] == "Evidence", "STALE")
    if value["module"] != "ew.context" or value["status"] != "OK":
        return None
    ev = value["evidence"]
    key = digest([tx.project, source["run"], source["task"], value["module"], source["eventId"],
                  ev["api"], value["version"]])
    if "operation" in query and key != query["operation"]:
        return None
    require(ev["operation"] == key and ev["api"] == "EW.Ext/1.0" and ev["impact"] == "ew.context"
            and ev["source"] == source["source"] and ev["original"] == source["digest"]
            and ev["output"] == digest(value["result"]) and not ev["error"]
            and tx.get("control", ["delivery", key]) == body
            and tx.previous(operation(source["run"], source["task"] or "session",
                                      natural(ev["attempt"]), "observe", key), body), "STALE")
    return value, ref


def _history_rows(entry, selector, account, reverse):
    user = bridge_entry.home()
    r = bridge_entry.private_root(user)
    require(entry.r == r and not entry.trial and not os.path.lexists(r / "transaction.json"), "SCOPE")
    now = _json(r, "active.json")
    require(now["versions"][-1] == entry.item, "STALE")
    with bridge_entry.route_view(r, entry.registry) as tx:
        head = tx.get("control", _HISTORY_HEAD)
        require(head and head["registryId"] == entry.registry and head["active"] == digest(now)
                and selector.get("generation", head["generation"]) == head["generation"], "STALE")
        anchor = tx.get("control", ["EW12", "installation"])
        require((anchor is None if reverse else anchor and anchor["active"] == digest(now)), "STALE")
        chain = []
        generation = _committed_generation(tx, head, anchor, lineage=chain)
        require(generation["reverse"] is reverse and generation["target"] == entry.item["artifactDigest"]
                and generation["targetIndex"] == entry.item["index"], "INCOMPATIBLE")
        _checked_books(tx, chain, r, account=account, selected=(entry.project, selector["sourceRun"]))
    result = []
    for row in generation["copies"]:
        if row["project"] != entry.project or row["run"] != selector["sourceRun"] or row["accountScope"] != account:
            continue
        require(row["root"] == str(entry.root), "SCOPE")
        origin, directory = Path(row["source"]), Path(row["path"])
        with _database(directory,"observations.sqlite3") as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            tx = Transaction(db, entry.project)
            cursor = db.execute("SELECT payload FROM event WHERE project=? ORDER BY seq", (entry.project,))
            for raw, in cursor:
                body = strict_loads(raw)["request"]
                if body.keys() == {"binding","source","ref"}:
                    value = _historical_delivery(body, tx, selector)
                    if value is not None:
                        result.append(value)
        require(bridge_entry.book_snapshot(directory, entry.project, row["run"]) == row["after"]
                and bridge_entry.book_snapshot(origin, entry.project, row["run"]) == row["before"], "STALE")
    require(result, "MISSING")
    require(len(result) == 1, "CONFLICT")
    return head["generation"], result[0]


def _migrated(session, action, name, requested, topics):
    from extension_api.public import TOPICS
    from extension_api.catalog import resolve
    session.recheck()
    selector = session.binding["migrated"]
    module = resolve(session.index, name)
    require(action == "observe" and requested in (None, "context.check") and module["id"] == "ew.context"
            and session.record["data"] == {} and selector["module"] == "ew.context"
            and selector.keys() <= {"module","sourceRun","task","generation","operation"}
            and selector["task"] == session.record["task"] and ident(selector["sourceRun"]) != session.run
            and session.entry and not session.entry.trial and not session.archive, "SCOPE")
    grant = session.access["modules"]["ew.context"]
    require("QUERY" in session.access["scope"] and set(grant["permissions"]) == {"context.read","events.read"}
            and session.config.get("ew.context",{}).get("enabled",module["config"]["enabled"]) is True, "SCOPE")
    allowed = set(session.access["topics"])
    if topics is not None:
        require(type(topics) is list and set(topics) <= TOPICS, "SCOPE")
        allowed.intersection_update(topics)
    require(allowed, "SCOPE")
    generation, (value, proof) = _history_rows(session.entry, selector, digest(session.access["account"]),
                                                session.reverse)
    items = []
    summary = dict.fromkeys(("MISSING","UNKNOWN","VERIFIED","CONFLICT"),0)
    for fact in value["result"]["items"]:
        if fact["topic"] not in allowed:
            continue
        status = "UNKNOWN" if fact["topic"] == "approval" else fact["status"]
        require(status in summary, "SCOPE")
        items.append(dict(topic=fact["topic"],id=fact["id"],status=status,ref=fact["ref"]))
        summary[status] += 1
    require(items, "MISSING")
    session.recheck()
    return dict(status="OK", historical=True, module="ew.context",
                result=dict(items=items,summary=summary,current="UNKNOWN"),
                evidence=dict(generation=generation,operation=value["evidence"]["operation"],ref=proof))

class _Restored(bridge_entry.Entry):
    """A verified installer may query rollback history. It cannot run a retired slot."""
    def __init__(self, root, ctl, authorize):
        self.authorize = authorize
        base = bridge_entry.private_root(bridge_entry.home()) / ("v-" + providers.BASE_ARCHIVE[:24]) / "base"
        super().__init__(base, root, ctl, read=True)

    def version(self):
        from bridge.rootmap import registryId
        from types import SimpleNamespace
        r = self.base.parent.parent
        state = _json(r, "active.json")
        item = state["versions"][-1]
        require("registryId" not in state and state["home"] == _dir(bridge_entry.home()) and
                item["artifactDigest"] == providers.BASE_ARCHIVE and not os.path.lexists(r / "transaction.json")
                and "product" not in item and self.authorize(strict_loads(canonical(state))) is True,
                "REVOKED")
        return item, registryId(SimpleNamespace(project="EW12.Roots", path=r / "routes.db"))

    def index(self):
        from extension_api.catalog import validate_index
        raw = _bytes(path_in(self.base, "modules/index.json"))
        require(_sha(raw) == self.item["index"] and self.item["index"].encode("ascii")
                == _bytes(path_in(self.base.parent,"modules.sha256")), "STALE")
        return validate_index(self.base, strict_loads(raw))

    def policy(self, root, ctl):
        self.recheck(full=True)
        value = _json(self.base.parent, "policy.json")
        require(value["schema"] == "EW/A1-policy", "SCOPE")
        for path in (root, ctl):
            require(set(n.casefold() for n in value["excludedNames"]).isdisjoint(
                n.casefold() for n in path.parts) and not any(
                    path.is_relative_to(parent) or Path(parent).is_relative_to(path)
                    for parent in value["excludedRoots"]), "SCOPE")
        return value


def rollback_observe(project_root, ctl, record_key, *, authorize, topics=None):
    """Run from the independently verified external installer, outside its maintenance lock."""
    require(callable(authorize), "REVOKED")
    entry = _Restored(project_root, ctl, authorize)
    with bridge_entry.controller_lock(entry.folder):
        entry.recheck(full=True)
        session = ReadSession(entry.base, True, project_root, ctl, record_key, entry.policy, restored=entry)
        result = session.run_locked("observe", "$ew-context", "context.check", topics)
        entry.recheck(full=True)
        return result
