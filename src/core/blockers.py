"""I45 controller-side assessment. No ticket, transmission or unfreezing here.

verify(tx, target) authenticates I04/I17, current I07 frontier, redaction,
completeness of merged impacts and evidence applicability for the exact target.
Only that trusted callback may supply userOnly, unanswered, independentReview
(I16 seal), decision and impactVersion. Never derive them from worker text.
"""
from adapters.isolation import ref
from core.decode import canonical, strict_loads, validate_typed
from core.experiments import history
from core.incidents import _evidence
from core.recall import active
from core.store import digest, ident, natural, require
from core.tickets import _live

_CHECKS = frozenset('local environment history sources reproduction hypotheses alternatives '
                    'experts architecture rollback permission budget remaining'.split())
_USER = ('INFO', 'PRODUCT', 'AUTH', 'ACCOUNT', 'COST')
_PUBLIC = ('NEED_USER', 'EXHAUSTED')


def _read(tx, link, kind=None):
    value = tx.get('evidence', link)
    require(value is not None and ref(kind or link['kind'], value) == link, 'EVIDENCE')
    return value


def _reviewed_trials(trials, superseded):
    """I16 attests which later conclusive experiment answers each open question.

    verify supplies supersededTrials as {old Experiment digest: new Experiment ref}
    for this exact review and target. Never discard history or count a harness
    error as a failed repair. A later result alone is not a supersession.
    """
    if not isinstance(superseded, dict):
        return False
    conclusive = {}
    for trial in reversed(trials):
        result = trial['result']
        if trial['verdict'] in ('SUPPORT', 'REFUTE'):
            conclusive[result['digest']] = result
        else:
            replacement = superseded.get(result['digest'])
            if not isinstance(replacement, dict) or replacement != conclusive.get(replacement.get('digest')):
                return False
    return True


def _assess(tx, incident, checks, auth, hist):
    def read(link, kind=None):
        return _read(tx, link, kind)

    for name, value in checks.items():
        if name.endswith('Ref') and value is not None:
            read(value)
        elif name.endswith('Refs'):
            for link in value:
                read(link)
    rows = read(checks['localChecksRef'])
    require(isinstance(rows, dict) and rows.keys() <= _CHECKS, 'EVIDENCE')
    missing = _CHECKS - rows.keys()
    for key, row in rows.items():
        require(isinstance(row, dict) and row.get('status') in ('MET', 'MISSING', 'NA')
                and isinstance(row.get('proof'), dict), 'EVIDENCE')
        proof = read(row['proof'])
        if row['status'] == 'MISSING':
            missing.add(key)
        if row['status'] == 'NA':
            require(isinstance(proof, dict) and isinstance(proof.get('reason'), str)
                    and proof['reason'].strip(), 'MISSING')
    if checks['remainingRefs'] or missing.intersection(('local', 'environment', 'history', 'sources')):
        return 'CONTINUE'
    decision_ref = tx.get('references', ['decision', incident['id']])
    decision = read(decision_ref, 'Decision') if decision_ref else None
    if decision:
        seal = tx.get('decision', ['technical', incident['id'], decision_ref])
        require(seal and seal['epoch'] == tx.epoch and seal['origin'] == incident['origin']
                and _live(decision['expires']), 'STALE')
        if decision['action'] in ('TRY', 'LOCAL', 'REPAIR'):
            return 'CONTINUE'
        if (decision['action'] not in ('REQUEST', 'EXHAUSTED')
                or decision['alternatives'] != checks['alternativeRefs']
                or decision['experts'] != checks['expertRefs']):
            return 'ESCALATE'
    if any(read(alt, 'Alternative').get('feasibility') != 'REJECTED'
           for alt in checks['alternativeRefs']):
        return 'CONTINUE'
    if checks['action'] == 'CONTINUE':
        return 'CONTINUE'
    if (missing or checks['action'] not in _PUBLIC or not checks['reason'].strip()
            or not checks['impactRefs'] or auth.get('safe') is not True
            or checks['experimentRefs'] != [trial['result'] for trial in hist['trials']]):
        return 'ESCALATE'
    if hist['locked'] or read(incident['first'], 'FirstFailure')['severity'] == 'S1':
        if not decision or not checks['architectureRef'] or checks['architectureRef'] not in decision['basis']:
            return 'ESCALATE'
    need = read(checks['uniqueNeedRef'], 'Need')
    if need != {k: auth.get(k) for k in ('category', 'decision', 'impactVersion')}:
        return 'ESCALATE'
    if (checks['action'] == 'NEED_USER' and auth.get('category') in _USER
            and auth.get('userOnly') is True and auth.get('unanswered') is True
            and (not decision or decision['action'] == 'REQUEST')):
        return 'NEED_USER'
    if (checks['action'] != 'EXHAUSTED' or auth.get('category') != 'TECHNICAL'
            or not decision or decision['action'] != 'EXHAUSTED'
            or not checks['reviewRef'] or auth.get('independentReview') != checks['reviewRef']
            or any(rows[k]['status'] != 'MET' for k in ('local', 'environment', 'history', 'sources',
                                                         'permission', 'budget', 'hypotheses'))
            or not _reviewed_trials(hist['trials'], auth.get('supersededTrials', {}))):
        return 'ESCALATE'
    review = read(checks['reviewRef'], 'Review')
    research = tx.get('references', ['research', incident['id']])
    if (research and read(research, 'Research')['coverage'] == checks['sourceCoverageRef']
            and review['result'] == 'PASS' and review['actor'] != incident['owner']):
        return 'EXHAUSTED'
    return 'ESCALATE'


def assessBlocker(store, incident, checks, *, verify):
    """checks is Sufficiency with requested disposition as action. STOP needs no checks.

    localChecksRef points to {name: {status: MET|MISSING|NA, proof: ref}}.
    proofs cover empty sets and NA reasons. uniqueNeedRef identifies a normalized
    {category,decision,impactVersion}; impactRefs aggregate all matching cards.
    """
    incident, checks = strict_loads(canonical([incident, checks]))
    ir = ref('Incident', incident)
    target = digest([ir, checks])
    with store._tx() as tx:
        auth = verify(tx, target)
        require(isinstance(auth, dict) and auth.get('target') == target, 'REVOKED')
        none = dict(action='NONE')
        if auth.get('stopped') is True or auth.get('forbidden') is True:
            require(tx.get('incident', incident['id']) == incident, 'STALE')
            return dict(incident=ir, category='NONE', checks=ref('Evidence', target),
                        needed=ref('Need', none), remaining=[], disposition='STOP')
        require(auth.get('allowed') is True and auth.get('action') == 'REPORT'
                and auth.get('stopped') is False and auth.get('forbidden') is False
                and natural(auth.get('epoch')) == tx.epoch and _live(auth.get('expires')), 'REVOKED')
        origin = active(tx, incident)
        hist = history(tx, origin['lineage'])
        require(not hist['pending'], 'RECONCILE')
        checks = validate_typed(canonical(checks), 'Sufficiency')
        result = _assess(tx, incident, checks, auth, hist)
        outward = result in _PUBLIC
        report = dict(incident=ir, category=auth['category'] if outward else 'NONE',
                      checks=ref('Sufficiency', checks), remaining=checks['remainingRefs'],
                      needed=checks['uniqueNeedRef'] if result == 'NEED_USER' else ref('Need', none),
                      disposition=result)
        key = [ident(auth['decision']), ident(auth['impactVersion'])] if outward else None
        op = digest(['assessBlocker', target, report])
        if not tx.previous(op, report):
            if outward:
                require(tx.get('need', key) is None, 'DUPLICATE')
            validate_typed(canonical(report), 'BlockReport')
            _evidence(tx, 'Incident', incident)
            _evidence(tx, 'Sufficiency', checks)
            if result != 'NEED_USER':
                _evidence(tx, 'Need', none)
            link = _evidence(tx, 'BlockReport', report)
            if outward:
                tx.once('need', key, link)
            tx.record(op, report, tx.seq)
        return report
