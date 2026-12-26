def test_contradiction_keeps_original_even_when_required_text_survives(run):
    original = 'In summary, The upload failed. Retry after review.'
    data = {'original': original, 'candidate': 'The upload failed. Retry after review.',
            'required': ['The upload failed.']}
    request = {'operation': 'reply.shorten', 'config': {'enabled': True, 'auto': False},
               'data': data}
    assert run(request)['text'] == data['candidate']
    data['candidate'] = 'The upload failed. Now fixed.'
    assert run(request)['text'] == original
    data['candidate'] = 'The upload failed.'
    assert run(request)['text'] == original
