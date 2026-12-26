def test_unknown_and_typed_comparison(run):
    facts = [
        {'id': 'a', 'topic': 'tasks', 'value': {'done': True}, 'verified': True, 'ref': 'doc/1'},
        {'id': 'b', 'topic': 'attempts', 'value': 'unverified', 'ref': 'doc/2'},
        {'id': 'c', 'topic': 'constraints', 'value': None, 'verified': True, 'ref': 'doc/3'}
    ]
    data = {'event': {'type': 'session.resume', 'source': 'manual'},
            'current': {'a': {'done': 1}, 'b': 'unverified'}, 'facts': facts}
    request = {'operation': 'context.check', 'config': {'enabled': True}, 'data': data}
    assert [i['status'] for i in run(request)['items']] == ['CONFLICT', 'UNKNOWN', 'UNKNOWN']
    data['current']['a'] = {'done': True}
    assert run(request)['items'][0]['status'] == 'VERIFIED'
    data['event']['source'] = 'unavailable'
    assert run(request)['summary']['UNKNOWN'] == 3
