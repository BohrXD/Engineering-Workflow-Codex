"""Check a user-selected reply. Only demonstrably conservative edits are accepted."""


def _content(text):
    # Never discard arbitrary clauses just because they lack a known risk keyword.
    # Strip independent presentation phrases, then compare complete ordered clauses.
    intros = ('关于本轮工作，', '关于本次工作，', '具体来说，', '简单来说，',
              '总的来说，', '需要说明的是，', 'In summary, ', 'To summarize, ')
    headings = ('详细进度', '进度', '工作进展', '本轮进展', '本轮工作', '当前情况', '结果')
    body = text.strip()
    for intro in intros:
        if body.startswith(intro):
            body = body.removeprefix(intro).lstrip()
            break
    for heading in headings:
        prefix = '下面汇报' + heading
        if body.startswith((prefix + '。', prefix + ':', prefix + '：')):
            body = body[len(prefix) + 1:].lstrip()
            break
    # Repeated lines can encode counts. Preserve the body, including line breaks.
    return body


def run(request):
    config = request['config']
    if (set(request) != {'operation', 'config', 'data'} or request['operation'] != 'reply.shorten'
            or set(config) != {'enabled', 'auto'} or config['enabled'] is not True
            or not isinstance(config['auto'], bool)):
        raise ValueError('SCOPE')
    data = request['data']
    if set(data) != {'original', 'candidate', 'required'}:
        raise ValueError('INCOMPATIBLE')
    original = data['original']
    candidate = data['candidate']
    required = data['required']
    if (not isinstance(original, str) or not original.strip() or not isinstance(candidate, str)
            or not isinstance(required, (list, tuple))
            or not all(isinstance(s, str) and s.strip() and s in original for s in required)):
        raise ValueError('INCOMPATIBLE')
    if not candidate.strip() or len(candidate.strip()) >= len(original.strip()):
        reason = 'NOT_SHORTER'
    elif not all(s in candidate for s in required):
        reason = 'MISSING_REQUIRED'
    elif _content(original) != candidate.strip():
        reason = 'UNVERIFIED_CHANGE'
    else:
        return {'text': candidate, 'shortened': True, 'reason': 'PRESERVED'}
    return {'text': original, 'shortened': False, 'reason': reason}
