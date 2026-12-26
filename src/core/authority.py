"""I04: controller grant verification. Source is supplied at trusted bootstrap,
never by an envelope, worker, project or configuration inside a project."""
import hashlib
import re
from datetime import datetime,timezone
from pathlib import Path

from core.decode import strict_loads
from core.store import ident, natural, require, digest, Conflict
from core.tickets import TicketOffice

_READ={'READ','INSPECT','AUDIT','DIAGNOSE','LOOKUP','REPORT','STOP'}
_PLAN=_READ|{'PLAN','DESIGN','REVIEW','READINESS','CONSULT'}
_BUILD=_PLAN|{'IMPLEMENT','DISPATCH','PREPARE','WRITE','TEST','REPAIR','VERIFY',
              'INTEGRATE','RESUME','TRANSMIT','TRIAL','REPLY','CONSUME','CLOSE','VERIFY_FIX',
              'KNOWLEDGE_WRITE','PROMOTE','EXPORT','INSTALL','RESTORE','PACKAGE'}
_PHASES={'audit':_READ|{'REVIEW'},'design':_PLAN,'implement':_BUILD,
         'verify':_PLAN|{'TEST','VERIFY','VERIFY_FIX','TRIAL'},'publish':{'PUBLISH','RELEASE','READ','STOP'}}
_FIELDS=set('project run user actor epoch expires phase scope baseline roots budget source receiptId'.split())


def _inside(p,root):
    return p==root or root in p.parents


class Authority:
    """read_owner(id) returns original bytes from an authenticated, owner-only
    source or None. Caller MUST enforce this separation outside this library.
    Phase determines the maximum; scope may only narrow it. Grants bind one
    run/project/actor/baseline. No grant is ever inferred from a request."""
    def __init__(self,store,read_owner):
        self.store=store
        self.read_owner=read_owner

    def _load(self,key,epoch):
        raw=self.read_owner(ident(key))
        require(type(raw) is bytes,'IDENTITY')
        r=strict_loads(raw)
        require(type(r) is dict and set(r)==_FIELDS,'INCOMPATIBLE')
        for k in ('actor','run','user','project','receiptId','source','phase'):
            ident(r[k])
        require(r['receiptId']==key and r['project']==self.store.project,'IDENTITY')
        require(r['source'] in ('owner-console','host-receipt'),'IDENTITY')
        require(type(r['baseline'])==str and re.fullmatch('[0-9a-f]{64}',r['baseline']),'SCOPE')
        require(natural(r['epoch'])==epoch,'REVOKED')
        require(type(r['expires'])==str and re.fullmatch(
            r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z',r['expires']),'SCOPE')
        require(datetime.fromisoformat(r['expires'])>datetime.now(timezone.utc),'REVOKED')
        scope=r['scope']
        require(r['phase'] in _PHASES and type(scope) is list and scope and
                all(type(s) is str for s in scope) and len(scope)==len(set(scope)),'SCOPE')
        # External research is an explicit, separately gated permission.
        require(set(scope)<=(_PHASES[r['phase']]|{'PUBLIC_QUERY'}),'SCOPE')
        budget=r['budget']
        require(type(budget) is dict and set(budget)=={'unit','limit'},'BUDGET')
        natural(budget['limit']);ident(budget['unit'])
        require(type(r['roots']) is list and len(r['roots'])>0,'SCOPE')
        for root in r['roots']:
            require(isinstance(root,str) and Path(root).is_absolute() and '..' not in Path(root).parts,'SCOPE')
        return r,dict(kind='GrantOrigin',key=key,version='1.0.0',digest=hashlib.sha256(raw).hexdigest())

    def admit(self,key,expected_seq):
        """Bind a verified immutable owner receipt. Reissue needs a new receipt ID."""
        record,origin=self._load(key,self.store.epoch())
        value={'origin':origin,'actor':record['actor'],'scope':record['scope'],
               'epoch':record['epoch'],'expires':record['expires'],'revoked':False}
        ref={'kind':'Grant','key':key,'version':'1.0.0','digest':digest(value)}
        def bind(tx):
            tx.once('evidence',['authority',key],origin)
            tx.once('grant',key,value)
        self.store.append(record['run'],'PLAN',0,'AUTHORIZE',digest(origin),ref,expected_seq,
                          apply=bind,authorize=lambda tx:self._load(key,tx.epoch)[1]==origin)
        return ref

    def _verified(self,tx,ref,actor,run,baseline,action):
        require(tx.project==self.store.project and type(ref) is dict,'SCOPE')
        key=ident(ref.get('key'))
        r,origin=self._load(key,tx.epoch)
        stored=tx.get('grant',key)
        require(stored and stored['origin']==origin and not stored['revoked'] and
                stored['epoch']==tx.epoch and tx.get('evidence',['authority',key])==origin and
                ref==dict(kind='Grant',key=key,version='1.0.0',digest=digest(stored)),'IDENTITY')
        require((r['actor'],r['run'],r['baseline'])==(actor,run,baseline),'SCOPE')
        require(action in r['scope'] and action in stored['scope'],'SCOPE')
        return stored,r

    def resolve(self,ref,*,actor,run,baseline,action,tx=None):
        if tx is not None:return self._verified(tx,ref,actor,run,baseline,action)[0]
        with self.store._tx() as current:
            return self._verified(current,ref,actor,run,baseline,action)[0]

    def allows_path(self,ref,path,*,actor,run,baseline,action,tx=None):
        # Lexical allowlist before first probe. Identity, link and handle checks
        # at use time are mandatory in the snapshot and writer adapters.
        p=Path(path)
        if not p.is_absolute() or '..' in p.parts:return False
        if tx is None:
            with self.store._tx() as current:
                return self.allows_path(ref,path,actor=actor,run=run,baseline=baseline,action=action,tx=current)
        _,r=self._verified(tx,ref,actor,run,baseline,action)
        return any(_inside(p,Path(root)) for root in r['roots'])

    def stop(self,reason):
        # Only the controller's authenticated emergency-stop endpoint calls this.
        return TicketOffice(self.store,None).revoke(reason)


def resolveGrant(authority,ref,**context):
    return authority.resolve(ref,**context)

