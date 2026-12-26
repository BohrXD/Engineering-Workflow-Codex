"""I39. Only the controller registers Event evidence, never the worker.

permit(tx, 'DIAGNOSE', digest([event_ref, expected])) must authenticate the
actual failure and current graph, check the reference scopes, redaction and
current grant under the I03 lock. Event contains origin, failure (FirstFailure
without seq), environment, expected, category, schedule, epoch, owner and
checkpoint. A confirmed worker exit is necessary but not itself a failure.
"""
from adapters.isolation import ref
from core.decode import canonical, strict_loads, validate_typed
from core.graph import affected
from core.store import digest, ident, natural, require

_CATEGORIES = {'BUG', 'ENGINEERING', 'DEPENDENCY', 'ENV', 'COMPAT', 'PERF',
               'ALGORITHM', 'IMPLEMENTATION', 'UNKNOWN'}


def held_cards(tx, run, *, exclude=None):
    """I19/I44: one card can be held by several independent incidents."""
    holds = tx.get('scope', ['incident', ident(run)], {})
    return sorted({card for key, cards in holds.items() if key != exclude for card in cards})


def release_hold(tx, run, incident_id):
    """Only called inside the controller's authorized I44 CLOSE transaction."""
    key = ['incident', ident(run)]
    holds = tx.get('scope', key, {})
    require(ident(incident_id) in holds, 'STALE')
    del holds[incident_id]
    tx.put('scope', key, holds)


def _freeze(tx, run, incident):
    key = ['incident', run]
    holds = tx.get('scope', key, {})
    # Repeated observations do not invalidate authorized work on existing holds.
    newly_held = set(incident['held']).difference(holds.get(incident['id'], ()))
    if not newly_held:
        return
    holds[incident['id']] = incident['held']
    tx.put('scope', key, holds)
    # As in TicketOffice.revoke_in, keep reservations until reconciliation.
    rows = tx._db.execute("SELECT body FROM projection WHERE project=? AND domain='ticket'",
                          (tx.project,))
    for (raw,) in rows.fetchall():
        ticket = strict_loads(raw)
        if (ticket['state'] == 'ISSUED' and ticket['run'] == run
                and ticket['card'] in newly_held):
            tid = ticket['ticketId']
            out = tx.get('outbox', tid)
            require(out and out['status'] == 'RESERVED', 'EVIDENCE')
            tx.put('ticket', tid, {**ticket, 'state': 'VOID'})
            tx.put('outbox', tid, {**out, 'status': 'VOID'})


def _evidence(tx, kind, value):
    link = ref(kind, value)
    prior = tx.get('evidence', link)
    if prior is None:
        tx.once('evidence', link, value)
    else:
        require(canonical(prior) == canonical(value), 'IDENTITY')
    return link


def _source(tx, event):
    origin = event['origin']
    run, card, attempt = origin['run'], origin['card'], origin['attempt']
    require(origin['project'] == tx.project, 'IDENTITY')
    require(origin['trigger'] not in ('STOPPED', 'STOP', 'RECONCILE', 'ACK_UNKNOWN',
                                     'PRODUCT', 'INTERVIEW'), 'SCOPE')
    parent = origin['parentIncidentRef']
    if parent:
        prior = tx.get('evidence', parent)
        require(prior and ref('Incident', prior) == parent, 'IDENTITY')
        source = tx.get('evidence', prior['origin'])
        require(source and source['project'] == tx.project and source['run'] == run, 'IDENTITY')
    if attempt == 0:
        require(card == 'PLAN' and origin['assignmentRef'] is None
                and event['checkpoint'] is None, 'IDENTITY')
        return
    pos = [run, card, attempt]
    row = tx.get('dispatch', pos)
    done = tx.get('recovery', pos)
    require(done and done['terminal'] is True, 'RECONCILE')
    recovery = done['recovery']
    require(recovery['observed'] == 'EXITED' and recovery['next'] in ('REWORK', 'VERIFY')
            and recovery['checkpoint'] == event['checkpoint']
            and tx.get('evidence', recovery['checkpoint']) is not None, 'RECONCILE')
    require(row and row['state'] == 'CLOSED' and row['intent']['epoch'] == tx.epoch, 'STALE')
    assignment = row['assignment']
    require(assignment['card'] == card and assignment['attempt'] == attempt
            and ref('Assignment', assignment) == recovery['assignment'] == origin['assignmentRef']
            and assignment['worker'] == event['owner'], 'IDENTITY')
    lease = tx.get('lease', row['intent']['workspace']['lease'])
    require(lease and lease['base'] == origin['snapshotRef']['digest'], 'STALE')
    status = 'REWORK' if recovery['next'] == 'REWORK' else 'SUBMITTED'
    current = tx.get('attempt', pos[:2])
    require(current and current['number'] == attempt and current['status'] == status, 'STALE')


def _affected(schedule, card):
    order = {}
    for index, batch in enumerate(schedule['batches']):
        for item in batch['cards']:
            require(item not in order, 'CONFLICT')
            order[item] = index
    require(card in order or card == 'PLAN', 'SCOPE')
    for edge in schedule['edges']:
        require(edge['from'] in order and edge['to'] in order
                and order[edge['from']] < order[edge['to']], 'STALE')
    return affected(schedule, [card])


def openIncident(store, event_ref, expected, *, permit):
    event_ref, expected = strict_loads(canonical([event_ref, expected]))
    target = digest([event_ref, expected])
    with store._tx() as tx:
        require(permit(tx, 'DIAGNOSE', target) is True, 'REVOKED')
        event = tx.get('evidence', event_ref)
        require(isinstance(event, dict) and ref('Event', event) == event_ref, 'EVIDENCE')
        require(set(event) == {'origin', 'failure', 'environment', 'expected', 'category',
                               'schedule', 'epoch', 'owner', 'checkpoint'}, 'SCOPE')
        require(natural(event['epoch']) == tx.epoch, 'REVOKED')
        require(event['expected'] == expected and isinstance(event['category'], str)
                and event['category'] in _CATEGORIES, 'SCOPE')
        op = digest(['openIncident', event_ref])
        body = dict(event=event_ref, expected=expected)
        if tx.previous(op, body):
            return tx.get('evidence', tx.get('first', ['capture', event_ref])['incident'])
        failure = event['failure']
        require(isinstance(failure, dict) and 'seq' not in failure, 'CONFLICT')
        origin = validate_typed(canonical(event['origin']), 'Origin')
        _source(tx, event)
        failure = validate_typed(canonical(dict(failure, seq=tx.seq + 1)), 'FirstFailure')
        require(failure['severity'] in ('S1', 'S2', 'S3') and failure['safeSummary'].strip()
                and (failure['rawRef'] is not None or failure['missingReason'].strip()), 'EVIDENCE')
        env = validate_typed(canonical(event['environment']), 'Environment')
        schedule = validate_typed(canonical(event['schedule']), 'Schedule')
        run = origin['run']
        key = digest([tx.project, run, origin['lineage']])
        held = _affected(schedule, origin['card'])
        record = dict(origin=_evidence(tx, 'Origin', origin),
                      first=_evidence(tx, 'FirstFailure', failure),
                      environment=_evidence(tx, 'Environment', env))
        incident = tx.get('incident', key)
        if incident is None:
            tx.once('first', key, record['first'])
            incident = dict(id=key, **record, expected=expected, category=event['category'],
                            owner=event['owner'], held=held, state='CAPTURED')
        else:
            require(incident['first'] == tx.get('first', key)
                    and key in tx.get('scope', ['incident', run], {})
                    and incident['state'] not in ('STOPPED', 'RESOLVED'), 'STALE')
            # A shared failure has a single responsible origin. Observations on
            # other cards add evidence and locks, never transfer ownership.
            incident['held'] = sorted(set(incident['held']) | set(held))
        validate_typed(canonical(incident), 'Incident')
        tx.put('incident', key, incident)
        record['incident'] = _evidence(tx, 'Incident', incident)
        tx.once('first', ['capture', event_ref], record)
        _freeze(tx, run, incident)
        tx.record(op, body, tx.seq)
        return incident
