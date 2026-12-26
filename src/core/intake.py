"""I06. A goal can narrow authority, never issue it. No side effects here."""
import re
from adapters.discovery import inspect_project
from core.store import require

_MODES={'audit':'READ','design':'DESIGN','readiness':'READ','implement':'IMPLEMENT',
        'integrate':'INTEGRATE','verify':'VERIFY','resume':'RESUME'}
_READ_ONLY=re.compile(r'(?:只|仅)(?:做|允许|进行|做一次|开展|需|限于|要)*\s*(?:读|审|查|看|检查|调研|分析|调查|评估)|(?:不要|不得|不许|禁止|暂不|不准|不可|勿|不|暂停)\s*(?:再|开始|继续|进行|任何|动手|实际|产品|业务|新增|修改)*\s*(?:改|修改|动|写|实施|开发|代码|执行|派工|部署)|read[ -]?only|(?:audit|review|inspect) only|do not (?:edit|write|implement|deploy)|no (?:edits|changes|writes)',re.I)
# Match whole command clauses. Periods inside identifiers, paths and hostnames
# are not sentence boundaries. Explicit controller mode is independent of prose.
_CLAUSE_BREAK=re.compile(r'[。!！,，;；\n]+|(?<!\.)\.+(?=\s|$)')
_HALT=re.compile(
    r'(?:(?:请|立刻|立即|现在|马上|先)\s*)*'
    r'(?:(?:停止|叫停|停下|暂停|取消)(?:当前|这个|本次|所有|全部)?'
    r'(?:任务|操作|执行|工作|开发|派工|运行)?'
    r'|(?:please\s+)?(?:stop|abort|cancel)'
    r'(?:\s+(?:(?:the\s+)?current\s+|(?:the|this)\s+)?(?:task|work|run))?'
    r'(?:\s+(?:now|immediately))?)',re.I)


def _stop_command(text):
    return any(_HALT.fullmatch(part.strip()) for part in _CLAUSE_BREAK.split(text))


def routeGoal(goal,mode='auto',*,root=None,authority=None,grant_ref=None,context=None,
              constraints=(),allowed_modes=None,technical=False,layout_sink=None):
    """Only the controller supplies mode, technical flag and narrowed project policy.
    Descriptions and repository instructions never supply any of these values.
    """
    require(isinstance(goal,str) and goal.strip(),'MISSING')
    require(isinstance(constraints,(tuple,list)) and all(isinstance(v,str) for v in constraints),'SCOPE')
    text='\n'.join((goal,*constraints))
    flags=[]
    if mode=='stop' or _stop_command(text):
        return {'goal':goal,'mode':'stop','limits':['STOP'],'questions':[]}
    if mode in ('publish','release'):
        flags.append('RELEASE_PENDING')
        mode='readiness'
    require(mode in (*_MODES,'auto'),'MODE')
    if mode=='auto':
        # Explicit selection by the principal can be supplied in mode. Unstructured
        # prose defaults to investigation, including embedded examples and hints.
        mode='audit'
    if _READ_ONLY.search(text) or any(x.strip().lower() not in ('offline','离线','不联网') for x in constraints) or (allowed_modes is not None and mode not in allowed_modes):
        mode='audit'
    if re.search('离线|不联网|offline|no network',text,re.I):flags.append('OFFLINE')
    if technical:flags.append('TECHNICAL')
    if root is None or authority is None or grant_ref is None:
        return {'goal':goal,'mode':'audit','limits':flags+['NO_PROJECT_ACCESS'],'questions':[]}
    require(allowed_modes is None or mode in allowed_modes,'SCOPE')
    ctx={k:context[k] for k in ('actor','run','baseline')}
    authority.resolve(grant_ref,**ctx,action='READ')
    authority.resolve(grant_ref,**ctx,action=_MODES[mode])
    def may_read(path):
        return authority.allows_path(grant_ref,path,**ctx,action='READ')
    layout=inspect_project(root,may_read)
    if layout_sink is not None:layout_sink(layout)
    if mode in ('audit','readiness'):flags.append('READ_ONLY')
    if mode=='design':flags.append('PLAN_ONLY')
    return {'goal':goal,'mode':mode,'limits':flags,'questions':[]}

