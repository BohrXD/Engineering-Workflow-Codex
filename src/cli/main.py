"""I24. Single user route, with private controller bindings kept out of request JSON."""
from pathlib import Path
import argparse,hashlib,os,subprocess,sys
if __name__=='__main__':sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cli.stop import registration,stop
from core.profile_verifier import BASE,composeJoin,profileVerifier,pinnedPolicies,opa_pin
from core.decode import canonical,strict_loads,validate_typed,read_raw
from core.store import require,ident,digest,Store,Conflict
from core.authority import Authority
from core.tickets import TicketOffice
from core.intake import routeGoal
from core.clarify import resolveDecisions
from core.snapshot import captureSnapshot
from core.trace import traceRequirements,file_id
from core.contracts import indexContracts
from core.cards import compileCards
from core.graph import buildSchedule
from core.impact import invalidate
from core.review import sealReview
from core.policy import evaluatePermit,EngineError
from core.dispatch import reserveAndDispatch,position
from core.reconcile import reconcileRun
from core.evidence import acceptDelivery
from core.integrate import verifyJoin
from core.incidents import openIncident,held_cards
from core.recall import findPrecedent
from core.experiments import evaluateRoute
from core.escalation import coordinateExperts
from core.resolution import restoreWork,reopenRejected
from core.blockers import assessBlocker
from core.lessons import curateLesson
from adapters.discovery import inspect_host
from adapters.pygraph import scanPython
from adapters.isolation import prepareSandbox,inspect,retire,runApproved,ref,effect
from adapters.codex import Native,bindHostRun
from adapters.writer import applyProposal
from adapters.research import collectSources

def _hash(b):return hashlib.sha256(b).hexdigest()

def _session(mode,phase,receipts=(),blocked=()):
    return validate_typed(canonical(dict(mode=mode,phase=phase,receipts=list(receipts),
                                      blocked=sorted(set(blocked)))),'Session')

class Controller:
    """The principal provisions store, immutable plan, receipts, stop channel and observers.
    Never instantiate from a goal, repository, workspace or model completion.
    """
    def __init__(self,authority,grant,context,root,*,plan,tooling,facts,connected):
        self.authority=authority;self.store=authority.store;self.grant=grant
        self.context=dict(context);self.root=Path(root);self.plan=plan
        self.tooling=tooling;self.facts=facts;self.connected=connected
        self.epoch=self.store.epoch()
        self.office=TicketOffice(self.store,self.check)
        self.artifacts={};self.receipts=[];self.mode=None
        self.offline=True
        self.technical=False
        self.allowed=set()
        self.recheck=lambda:profileVerifier(plan.get('edition','C'),extra=plan.get('extension'),
                                      attest=tooling.get('attest'))
        self.profile=self.recheck()

    def ctx(self,card,attempt):
        return dict(run=self.context['run'],card=ident(card),attempt=attempt,
                    epoch=self.epoch,grantRef=self.grant)

    def save(self,r,value):
        require(r['digest']==digest(value),'IDENTITY')
        self.artifacts[r['digest']]=value

    def receipt(self,kind,obj):
        r=ref(kind,obj)
        self.save(r,obj)
        if r not in self.receipts:self.receipts.append(r)
        return obj

    def resolve(self,r):
        value=self.artifacts.get(r['digest'],self.plan.get('materials',{}).get(r['digest']))
        require(value is not None and digest(value)==r['digest'],'EVIDENCE')
        return value

    def scope(self,action,tx=None):
        return self.authority.resolve(self.grant,**self.context,action=action,tx=tx)

    def policy(self,tx,action,target,query=None,card='PLAN',*,rechecking=False):
        require(self.connected() is True and self.epoch==tx.epoch and (action in self.allowed or rechecking),'REVOKED')
        grant=self.scope(action,tx)
        data=self.facts(tx,action,target,card)
        require(data['target']==target and data['baseline']==self.context['baseline'],'STALE')
        holds=held_cards(tx,self.context['run'])
        restricted=card in holds and not data.get('incidentAuthorized',False)
        inputs={**data,'epoch':tx.epoch,'action':action,'scope':grant['scope'],
            'held':restricted or data['held'],'live':True}
        if action=='PUBLIC_QUERY':
            require(not self.offline and query and self.technical,'SCOPE')
            inputs['query']=query
        profile=pinnedPolicies(self.tooling['rules'])
        permit=evaluatePermit(inputs,opa=self.tooling['opa'],opa_digest=opa_pin(),base=BASE,profile=profile)
        require(permit['allowed'] is True,'SCOPE')
        return {**permit,'grantRef':self.grant,'expires':grant['expires']}

    def check(self,tx,ticket):
        require(ticket['grantRef']==self.grant and ticket['run']==self.context['run'],'SCOPE')
        action=ticket['action'];target=ticket['targetDigest']
        q=self.queries.get(target) if action=='PUBLIC_QUERY' else None
        rechecking=False
        if self.mode in ('resume','verify') and action=='DISPATCH' and ticket.get('state')=='USED':
            row=tx.get('dispatch',[ticket['run'],ticket['card'],ticket['attempt']])
            rechecking=bool(row and row['ticket']==ticket['ticketId'] and
               row['target']==target and tx.get('ticket',ticket['ticketId'])==ticket and
               tx.get('outbox',ticket['ticketId'])['status']=='PENDING')
        return self.policy(tx,action,target,q,ticket['card'],rechecking=rechecking)

    def allow(self,tx,action,target):
        return self.policy(tx,action,target)['allowed']

    def inspectGoal(self,intent):
        self.decisions=resolveDecisions(intent,self.store.project,self.plan.get('fields',[]),
            self.plan.get('answers',[]),method=self.plan.get('method','ordinary'),
            confirmed=self.plan.get('confirmed'),prior=self.plan.get('prior'),record=self.save)
        self.receipt('Decisions',self.decisions)
        if self.decisions['unresolved']:return
        def can_read(p):
            return self.authority.allows_path(self.grant,p,**self.context,action='READ')
        self.baseline=captureSnapshot(self.root,self.plan['policy'],self.decisions,can_read,record=self.save)
        self.receipt('Baseline',self.baseline)
        nodes=[dict(key=file_id(f['path']),kind='file',sourceRef=f['identityRef']) for f in self.baseline['files']]
        self.trace=traceRequirements(self.baseline,self.decisions,nodes+self.plan.get('nodes',[]),
                                    self.plan.get('edges',[]),resolve=self.resolve)
        self.receipt('Trace',self.trace)
        if self.plan.get('snapshot') is not None:
            require(self.plan['snapshot']==digest(self.baseline),'STALE')
        self.scope('READ')
        node=self.tooling['node']
        require(Path(node).is_absolute(),'SCOPE')
        env={k:os.environ[k] for k in ('SystemRoot','EW_DEPS','EW_NODE') if k in os.environ}
        raw=canonical(dict(root=str(self.root),baseline=self.baseline,options=self.plan.get('js',{})))
        result=subprocess.run([str(node),str(BASE/'adapters/jsgraph.mjs')],input=raw,env=env,
                              capture_output=True,cwd=BASE,timeout=90)
        require(result.returncode==0,'UNAVAILABLE')
        self.js=validate_typed(result.stdout,'JsEdges')
        self.scope('READ')
        self.py=scanPython(self.root,self.baseline,self.plan.get('python'))
        self.receipt('JsEdges',self.js);self.receipt('PyEdges',self.py)
        self.scope('READ')

    def design(self):
        p=self.plan
        require(not self.trace['orphans'],'MISSING')
        self.contracts=indexContracts(self.baseline,self.trace,p['versions'],p['consumers'],self.resolve,
                                      previous=p.get('previousContracts'))
        self.receipt('Contracts',self.contracts)
        self.cards=compileCards(self.trace,self.contracts,p['cards'],self.resolve)
        self.receipt('Cards',self.cards)
        self.schedule=buildSchedule(self.cards,self.js,self.py,business=p['business'],baseline=self.baseline,
            verify_edge=lambda e:digest(e) in p['verifiedEdges'],
            manual=lambda hit:digest(hit) in p.get('exceptions',[]))
        self.receipt('Schedule',self.schedule)
        return digest([self.baseline,self.trace,self.contracts,self.cards,self.schedule])

    def invalidate(self,before,after,**options):
        self.scope('DESIGN')
        require(self.mode=='design','MODE')
        return self.receipt('ChangeSet',invalidate(before,after,store=self.store,**options))

    def review(self,candidate,scope,**params):
        self.scope('REVIEW')
        return self.receipt('Review',sealReview(candidate,scope,authority=self.authority,
                         grant_ref=self.grant,context=self.context,**params))

    def prepare(self,ctx,lease,resources):
        require(self.mode in ('implement','integrate'),'MODE')
        folders=self.tooling['workspaces']
        require(self.authority.allows_path(self.grant,folders,**self.context,action='PREPARE'),'SCOPE')
        self.scope('READ')
        require(self.authority.allows_path(self.grant,self.root,**self.context,action='READ'),'SCOPE')
        ws=prepareSandbox(self.office,ctx,self.root,self.baseline,folders,lease,resources,
                          lambda p:p==self.root or self.root in p.parents)
        return self.receipt('Workspace',ws)

    def dispatch(self,ctx,ws,prompt,view,*,role,types,**options):
        require(self.mode=='implement' and self.inventory and self.connected() is True,'MODE')
        def current(tx,target):
            state=view(tx,target)
            require(state['inventory']==self.inventory and state['schedule']==self.schedule,'STALE')
            locks=held_cards(tx,self.context['run'])
            if ctx['card'] in locks:
                require(options.get('incident') is not None and state.get('limitedRepair') is True,'SCOPE')
                locks.remove(ctx['card'])
            return {**state,'held':sorted(set(locks)|set(state['held']))}
        a=reserveAndDispatch(self.office,ctx,ws,current,role=role,types=types,
                            prompt_digest=_hash(prompt),**options)
        return self.receipt('Assignment',a)

    def transmit(self,ctx,assignment,prompt,*,resolve=None):
        require(self.mode=='implement','MODE')
        host=Native(self.tooling['codex'],self.tooling['codexDigest'],self.tooling['archive'])
        return self.receipt('HostRun',bindHostRun(self.office,ctx,assignment,prompt,host,resolve=resolve))

    def reconcile(self,ctx,assignment,observe):
        require(self.mode in ('implement','resume','verify'),'MODE')
        self.scope('READ')
        recovery=reconcileRun(self.office,ctx,assignment,observe,monitor=self.context['actor'],expected_seq=self.store.seq())
        return self.receipt('Recovery',recovery)

    def write(self,ctx,assignment,allowed):
        require(self.mode=='implement','MODE')
        row=self.store.get('dispatch',position(ctx))
        require(row and row['assignment']==assignment and row['state']=='CLOSED'
                and self.store.get('recovery',position(ctx))['recovery']['next']=='VERIFY','STALE')
        report=self.store.get('evidence',row['host']['ack'])
        raw=self.tooling['loadOutput'](report['event'])
        require(_hash(raw)==report['event']['output'],'IDENTITY')
        card=next(c for c in self.cards['cards'] if c['key']==ctx['card'])
        require(set(allowed)<=set(card['writes']),'SCOPE')
        return self.receipt('Evidence',applyProposal(self.office,ctx,row['intent']['workspace'],raw,
                                      ref('Assignment',assignment),allowed))

    def deliver(self,ctx,assignment,**kw):
        require(self.mode in ('implement','verify'),'MODE')
        result=acceptDelivery(self.store,ctx,assignment,permit=self.allow,**kw)
        return self.receipt('Delivery',result) if result else None

    def join(self,base,*,ctx,**kw):
        require(self.mode in ('implement','integrate'),'MODE')
        def combine(proof,verify):
            return verifyJoin(base,proof,office=self.office,ctx=ctx,
                              edition=self.profile['edition'],verify=verify,**kw)
        result,summary=composeJoin(base,self.profile,combine,bridge=self.tooling.get('isolatedPrejoin'),
                                   recheck=self.recheck)
        if summary:self.receipt('Evidence',summary)
        return self.receipt('Join',result)

    def issue(self,operation,ctx,*args,**kwargs):
        """Technical flow. Inputs originate in controller adapters; no dynamic plugin loading."""
        require(self.mode in ('implement','verify','design','audit','integrate','resume') and self.technical,'MODE')
        self.scope('DIAGNOSE')
        if self.mode in ('resume','integrate'):
            require(operation in ('capture','lookup','research','report'),'MODE')
            if ctx['attempt']:
                fact=self.store.get('recovery',position(ctx))
                require(fact and fact['terminal'] and fact['recovery']['observed']=='EXITED','RECONCILE')
        if operation=='capture':
            return self.receipt('Incident',openIncident(self.store,*args,permit=self.allow))
        if operation=='lookup':
            return self.receipt('PriorArt',findPrecedent(self.store,*args,permit=self.allow,**kwargs))
        if operation=='research':
            def authorize(tx,action,target,q):
                permit=self.policy(tx,action,target,q,ctx['card'])
                if q is not None:self.queries[target]=q
                return {k:v for k,v in permit.items() if k not in ('grantRef','expires')}
            if self.offline:kwargs.update(mode='OFFLINE',request=None)
            return self.receipt('Research',collectSources(self.office,ctx,*args,authorize=authorize,**kwargs))
        if operation=='trial':
            return self.receipt('Experiment',evaluateRoute(self.office,ctx,*args,**kwargs))
        if operation in ('escalate','report','lesson'):
            action={'escalate':'CONSULT','report':'REPORT','lesson':'KNOWLEDGE_WRITE'}[operation]
            self.scope(action)
            if operation=='lesson':
                obj=curateLesson(self.office,ctx,*args,**kwargs)
                return self.receipt('LessonRecord' if 'status' in obj else 'Receipt',obj)
            verify=kwargs.pop('verify')
            def gated(tx,target):
                self.policy(tx,action,target,card=ctx['card'])
                return verify(tx,target)
            if operation=='escalate':
                return self.receipt('Decision',coordinateExperts(self.store,*args,verify=gated,**kwargs))
            return self.receipt('BlockReport',assessBlocker(self.store,*args,verify=gated,**kwargs))
        require(self.mode=='implement','MODE')
        if operation=='reopen':return self.receipt('Receipt',reopenRejected(self.store,ctx,*args,permit=self.allow))
        require(operation in ('REPLY','CONSUME','CLOSE'),'SCOPE')
        kind='Resolution' if operation=='CLOSE' else 'Receipt'
        return self.receipt(kind,restoreWork(self.office,ctx,*args,phase=operation,**kwargs))

def runWorkflow(raw,*,controller=None,orchestrate=None):
    """Run I24. orchestrate is the authenticated parent GPT host, never from raw JSON."""
    req=validate_typed(raw,'UserRequest')
    goal=req['goal'].strip()
    if goal.startswith('$engineering-workflow '):goal=goal[len('$engineering-workflow '):].strip()
    mode=req['mode']
    require(mode in ('audit','auto','design','readiness','implement','integrate','verify','resume','stop'),'MODE')
    limits=req.get('constraints',[])
    initial=routeGoal(goal,mode,constraints=limits)
    if controller is not None:require(controller.store.project==req['project'],'IDENTITY')
    if initial['mode']=='stop':
        receipt=controller.authority.stop('user-stop') if controller else stop(req['project'])
        return _session('stop','STOPPED',[ref('Receipt',receipt)])
    if controller is None:
        return _session('audit','ADVISORY',blocked=['NO_PROJECT_ACCESS'])
    c=controller
    require(c.store.project==req['project'] and c.mode is None,'IDENTITY')
    if mode=='auto':mode=c.plan.get('requestedMode','audit')
    if c.plan.get('goal') is not None:require(c.plan['goal']==goal,'STALE')
    intent=routeGoal(goal,mode,root=c.root,authority=c.authority,grant_ref=c.grant,context=c.context,
                     constraints=limits,technical=c.plan.get('technical',False))
    c.mode=intent['mode'];c.offline='OFFLINE' in intent['limits'] or c.plan.get('offline',True)
    c.technical='TECHNICAL' in intent['limits'];c.queries={}
    c.allowed={'READ','INSPECT','AUDIT','LOOKUP','REPORT','DIAGNOSE'}
    if c.mode in ('design','readiness','implement','integrate','verify'):
        c.allowed.update(('DESIGN','REVIEW','CONSULT','READINESS'))
    if c.mode in ('implement','integrate','verify'):c.allowed.update(('VERIFY','TEST','TRIAL','VERIFY_FIX'))
    if c.mode in ('implement','integrate'):
        c.allowed.update(('PREPARE','INTEGRATE','CLOSE'))
    if c.mode=='implement':
        c.allowed.update(('IMPLEMENT','DISPATCH','TRANSMIT','WRITE','REPAIR','CONSUME','REPLY','KNOWLEDGE_WRITE','PROMOTE'))
    if not c.offline and c.technical:c.allowed.add('PUBLIC_QUERY')
    c.receipt('UserRequest',req)
    c.receipt('Intent',intent)
    if c.mode=='resume':
        require(orchestrate is not None,'UNAVAILABLE')
        orchestrate(c)
        return _session(c.mode,'RECONCILE',c.receipts)
    if c.plan.get('light') and c.mode=='audit' and not c.technical:
        return _session(c.mode,'LIGHT',c.receipts)
    c.inventory=inspect_host(**c.tooling['discovery'])
    c.receipt('Inventory',c.inventory)
    c.inspectGoal(intent)
    if c.decisions['unresolved']:return _session(c.mode,'CLARIFY',c.receipts,c.decisions['unresolved'])
    if c.mode=='audit':
        if c.technical and orchestrate is not None:orchestrate(c)
        return _session(c.mode,'AUDITED',c.receipts,c.trace['orphans'])
    if not c.plan.get('cards'):return _session(c.mode,'PLANNING',c.receipts,['NO_CARDS'])
    candidate=c.design()
    if c.mode=='design':
        if orchestrate is not None:orchestrate(c)
        return _session(c.mode,'DESIGNED',c.receipts)
    require(c.plan.get('snapshot')==digest(c.baseline) and c.context['baseline']==candidate,'STALE')
    approval=c.tooling['reviewed'](candidate)
    require(approval and approval['candidate']==candidate and approval['result']=='PASS'
            and approval['scope']==c.plan['reviewScope'] and approval['lens']=='total','EVIDENCE')
    c.receipt('Review',approval)
    with c.store._tx() as tx:
        permit=c.policy(tx,'READINESS' if c.mode=='readiness' else c.mode.upper(),candidate)
    c.receipt('Permit',permit)
    if c.mode=='readiness':return _session(c.mode,'PREVIEW',c.receipts)
    require(orchestrate is not None,'UNAVAILABLE')
    orchestrate(c)
    # No upgrade from a successful call to a business grade without the independent acceptance record.
    return _session(c.mode,'RECORDED',c.receipts)

def _registered(project):
    reg=registration(project)
    if reg is None:return None
    directory,p=reg
    state=Store(directory/'state.db',project)
    def original(key):
        require(key.isalnum() and key==p['grant']['key'],'IDENTITY')
        file=directory/'receipts'/(key+'.json')
        require(not file.parent.is_junction() and not file.parent.is_symlink() and
                 not file.is_symlink() and file.stat().st_nlink==1,'IDENTITY')
        return file.read_bytes()
    authority=Authority(state,original)
    def fresh():
        current=registration(project)
        require(current and current[0]==directory and digest(current[1])==digest(p),'STALE')
        return (directory/'connected').is_file()
    def facts(tx,action,target,card):
        result=p['approvedTargets'][target]
        require(result['card']==card and result['action']==action,'SCOPE')
        return result
    def archive(h,raw):
        f=directory/'events'/h
        if not f.exists():
            with f.open('xb') as out:out.write(raw)
        require(_hash(f.read_bytes())==h,'IDENTITY')
    def output(event):
        from adapters.codex import decode_stream
        data=(directory/'events'/event['raw']).read_bytes()
        require(_hash(data)==event['raw'],'IDENTITY')
        return decode_stream(data)[1]
    def review(candidate):
        evidence=p['review']
        return c.review(candidate,p['plan']['reviewScope'],required=evidence['required'],
            report_refs=evidence['reports'],resolve=c.resolve,
            origins=lambda actor,r:evidence['origins'][r['digest']])
    tooling=dict(discovery=dict(trusted_roots={},models=p['models'],surfaces=p['surfaces']),
        workspaces=directory/'workspaces',node=Path(os.environ['EW_NODE']),
        opa=Path(os.environ['EW_DEPS'])/'opa/opa.exe',rules=p['rules'],reviewed=review,
        codex=p.get('codex'),codexDigest=p.get('codexDigest'),archive=archive,loadOutput=output)
    c=Controller(authority,p['grant'],p['context'],p['root'],plan=p['plan'],
                 tooling=tooling,facts=facts,connected=fresh)
    return c

def _approved_orders(c):
    """CLI supports reconciliation of the owner's registered turns.
    Other controller steps use the same I24 Python entry with the live parent host.
    """
    require(c.mode=='resume','PARENT_CONTROLLER_REQUIRED')
    orders=c.plan.get('orders',[])
    require(orders,'MISSING')
    for order in orders:
        ctx=c.ctx(order['card'],order['attempt'])
        if c.mode=='resume':
            row=c.store.get('dispatch',position(ctx))
            require(row,'MISSING')
            c.reconcile(ctx,row['assignment'],lambda tx,d:order['observation'])
            continue
def main(argv=None):
    parser=argparse.ArgumentParser(description='Engineering Workflow / ew/1')
    parser.add_argument('operation',nargs='?')
    parser.add_argument('--request',type=Path)
    parser.add_argument('--project',default='active')
    parser.add_argument('--mode',default='auto')
    parser.add_argument('--goal')
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--edition',default='C')
    args=parser.parse_args(argv)
    raw=b'';seq=0;host=None
    try:
        profileVerifier(args.edition)
        if args.request is not None:
            require(args.goal is None and args.operation and not args.offline and args.project=='active'
                and args.mode=='auto' and args.request.is_file() and not args.request.is_symlink(),'SCOPE')
            with args.request.open('rb') as f:raw=read_raw(f)
        elif args.goal is None:
            require(not args.offline and args.mode=='auto' and args.project=='active','SCOPE')
            raw=read_raw(sys.stdin.buffer)
        else:
            require(args.operation is None,'SCOPE')
            raw=canonical(dict(goal=args.goal,project=args.project,mode=args.mode,
                               constraints=['offline'] if args.offline else []))
        req=validate_typed(raw,'UserRequest')
        if args.operation:require(args.operation==req['mode'],'MODE')
        initial=routeGoal(req['goal'].removeprefix('$engineering-workflow '),req['mode'],constraints=req.get('constraints',[]))
        host=None if initial['mode']=='stop' else _registered(req['project'])
        result=runWorkflow(raw,controller=host,orchestrate=_approved_orders)
        if host:seq=host.store.seq()
        elif result['phase']=='STOPPED':seq=Store(registration(req['project'])[0]/'state.db',req['project']).seq()
        status='BLOCKED' if result['phase'] in ('CLARIFY','PLANNING','ADVISORY') else 'OK'
        reasons=result['blocked'] if status!='OK' else []
        evidence=result['receipts']
    except (ValueError,KeyError,TypeError,IndexError,StopIteration,EngineError,OSError,subprocess.SubprocessError) as exc:
        reason=str(exc) if isinstance(exc,ValueError) and str(exc).isidentifier() and str(exc).isascii() else 'UNAVAILABLE'
        status='BLOCKED' if reason in ('RECONCILE','PARENT_CONTROLLER_REQUIRED','MISSING','CAPACITY') else (
            'ERROR' if isinstance(exc,(EngineError,OSError,subprocess.SubprocessError)) or reason in ('TIMEOUT','UNAVAILABLE') else 'DENY')
        result=None;reasons=[reason];evidence=[]
    reply=dict(schema='ew/1',requestDigest=_hash(raw),status=status,result=result if status=='OK' else None,
               reasons=reasons,evidence=evidence,seq=seq)
    sys.stdout.buffer.write(canonical(reply))
    return {'OK':0,'DENY':2,'BLOCKED':3,'ERROR':4}[status]

if __name__=='__main__':raise SystemExit(main())

