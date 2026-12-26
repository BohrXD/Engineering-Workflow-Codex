"""Compare an authorized projection only. Values and extra current keys stay private."""


def _object(value):
    # Inputs are I02 values. Read-only object projections may be mapping proxies.
    return value is not None and not isinstance(value, (str, int, list, tuple))


def _same(a, b):
    # I02 distinguishes booleans from integers, including inside nested records.
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (list, tuple)):
        return (isinstance(b, (list, tuple)) and len(a) == len(b)
                and all(_same(x, y) for x, y in zip(a, b)))
    if a is None or isinstance(a, (str, int)):
        return a == b
    if b is None or isinstance(b, (str, int, list, tuple)):
        return False
    return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)


def _unknown(value):
    return value is None or (isinstance(value, str) and not value.strip())


def _compare(fact, current, event):
    key = fact['id']
    if event['source'] == 'unavailable':
        return 'UNKNOWN', '事件原件不可用，请先核对来源。'
    if fact['topic'] == 'approval':
        if event['type'] in ('account.changed', 'grant.revoked', 'approval.invalidated',
                             'baseline.changed', 'goal.change', 'decision.correct', 'user.stop'):
            return 'CONFLICT', '旧审批不能沿用，请从当前账号和授权范围重新核对。'
        if fact.get('verified') is not True:
            return 'UNKNOWN', '请核对当前审批的主体、范围及有效期。'
    if fact.get('verified') is not True or _unknown(fact['value']):
        return 'UNKNOWN', '请先核实原件。'
    if key not in current:
        return 'MISSING', '请按引用重读原件，再核对当前记录。'
    if _unknown(current[key]):
        return 'UNKNOWN', '当前记录的值不明，请核实后再比较。'
    if not _same(fact['value'], current[key]):
        return 'CONFLICT', '请对照原件和当前记录，核实版本与适用范围。'
    return 'VERIFIED', ''


def run(request):
    if (set(request) != {'operation', 'config', 'data'} or request['operation'] != 'context.check'
            or set(request['config']) != {'enabled'} or request['config']['enabled'] is not True):
        raise ValueError('SCOPE')
    data = request['data']
    if not _object(data) or set(data) - {'restricted'} != {'facts', 'current', 'event'}:
        raise ValueError('INCOMPATIBLE')
    event = data['event']
    restricted = data.get('restricted', False)
    if (not isinstance(data['facts'], (tuple, list)) or not isinstance(restricted, bool)
            or not _object(data['current']) or not _object(event)
            or set(event) != {'type', 'source'} or event['source'] not in (
                'controller', 'host', 'checkpoint', 'setup', 'manual', 'simulation', 'unavailable')
            or event['type'] not in (
                'session.start', 'session.resume', 'goal.add', 'goal.change', 'decision.correct',
                'reply.prepare', 'delivery.final', 'context.before', 'context.after',
                'grant.approved', 'grant.revoked', 'baseline.created', 'baseline.changed',
                'plan.frozen', 'approval.completed', 'approval.invalidated', 'task.created',
                'task.dispatched', 'task.claimed', 'task.returned', 'task.accepted',
                'task.blocked', 'task.repair', 'incident.open', 'incident.closed',
                'integration.completed', 'candidate.created', 'test.completed',
                'review.completed', 'quota.low', 'account.changed', 'user.stop')):
        raise ValueError('INCOMPATIBLE')
    summary = {'UNKNOWN': 0, 'MISSING': 0, 'CONFLICT': 0, 'VERIFIED': 0}
    seen = set()
    items = []
    for fact in data['facts']:
        if (not _object(fact) or set(fact) - {'verified'} != {'id', 'topic', 'ref', 'value'}
                or not isinstance(fact.get('verified', False), bool)
                or not all(isinstance(fact[k], str) and fact[k].strip() for k in ('id', 'ref'))
                or fact['topic'] not in ('goal', 'constraints', 'decisions', 'rejected',
                                         'baseline', 'pending', 'interfaces', 'failures',
                                         'attempts', 'approval', 'checkpoint', 'tasks')):
            raise ValueError('INCOMPATIBLE')
        if fact['id'] in seen:
            raise ValueError('CONFLICT')
        seen.add(fact['id'])
        status, suggestion = _compare(fact, data['current'], event)
        summary[status] += 1
        items.append({'id': fact['id'], 'topic': fact['topic'], 'status': status,
                      'ref': fact['ref'], 'suggestion': suggestion})
    return {'summary': summary, 'items': items, 'event': dict(event), 'restricted': restricted}
