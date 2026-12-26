"""I03 one-shot reservations. Only the controller constructs this class.
The checker must re-resolve authority + policy from trusted state on every call.
No method takes client-supplied permission decisions.
"""
from datetime import datetime, timezone
import secrets

from core.store import Conflict, digest, ident, natural, operation, require


def _live(expires):
    try:
        return expires.endswith('Z') and datetime.fromisoformat(expires)>datetime.now(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        return False


def _available(tx,pool):
    row=tx._db.execute('SELECT cap,buffer,expires FROM pool WHERE k=?',(pool,)).fetchone()
    require(row is not None and _live(row[2]),'BUDGET')
    used=tx._db.execute('SELECT coalesce(sum(coalesce(actual,amount)),0) FROM reservation WHERE pool=?',
                       (pool,)).fetchone()[0]
    return row[0]-row[1]-used


class TicketOffice:
    def __init__(self,store,checker,*,read_check=None):
        self.store=store
        self._checker=checker
        self._read_check=read_check

    def open_pool(self,pool,unit,cap,buffer,expires):
        require(natural(cap)>=natural(buffer) and _live(expires),'BUDGET')
        spec=(ident(pool),ident(unit),cap,buffer,expires)
        with self.store._tx() as tx:
            previous=tx._db.execute('SELECT * FROM pool WHERE k=?',(pool,)).fetchone()
            if previous is not None:
                require(previous==spec)
                return
            tx._db.execute('INSERT INTO pool VALUES (?,?,?,?,?)',spec)
            tx.record(digest(['pool',pool]),list(spec),tx.seq)

    def remaining(self,pool):
        with self.store._tx() as tx:return _available(tx,pool)

    def _check(self,tx,t):
        require(t['project']==self.store.project,'IDENTITY')
        require(tx.epoch==natural(t['epoch']),'REVOKED')
        check=self._checker(tx,dict(t))
        require(check.get('allowed') is True and check.get('action')==t['action']
                and t['action'] in check.get('scope',[]) and check.get('epoch')==tx.epoch
                and check.get('grantRef')==t['grantRef'],'REVOKED')
        require(_live(check.get('expires')),'REVOKED')
        return check['expires']

    def issue(self,*args,**options):
        ticket,receipt=self.reserve(*args,**options)
        return ticket if ticket is not None else receipt

    def reserve(self,run,card,attempt,action,target,grant_ref,epoch,expected_seq,*,
              pool=None,cost=0,resources=(),payload=None,preview=False,apply=None):
        op=operation(run,card,attempt,action,target)
        natural(cost)
        require(pool is not None or cost==0,'BUDGET')
        key=digest([self.store.project,op])
        ids=sorted(set(resources))
        t=dict(ticketId=key,project=self.store.project,run=run,card=card,attempt=attempt,
               action=action,targetDigest=target,grantRef=grant_ref,epoch=epoch)
        body=dict(request=t.copy(),pool=pool,cost=cost,resources=ids,payload=payload)
        with self.store._tx() as tx:
            if self._read_check is not None:
                require(self._read_check(tx,dict(t)) is True,'SCOPE')
            else:
                # For trusted internal calls with no separate read grant, use the current epoch.
                require(tx.epoch==natural(epoch),'REVOKED')
            if preview:
                self._check(tx,t)
                return None,None
            previous=tx.previous(op,body)
            if previous:
                # No new permission. Never return an already consumed ticket as usable.
                return None,previous
            deadline=self._check(tx,t)
            require(tx.seq==natural(expected_seq),'STALE')
            if pool is not None:
                require(_available(tx,ident(pool))>=cost,'BUDGET')
                tx._db.execute('INSERT INTO reservation(ticket,project,pool,amount) VALUES(?,?,?,?)',
                               (key,tx.project,pool,cost))
            t.update(nonce=secrets.token_hex(16),state='ISSUED',expires=deadline)
            tx.claim(ids,key)
            tx.once('ticket',key,t)
            tx.once('outbox',key,dict(status='RESERVED',resources=ids,pool=pool,payload=payload))
            if apply:apply(tx,dict(t))
            receipt=tx.record(op,body,expected_seq)
        return t,receipt

    def consume(self,ticket,action,target,*,apply=None):
        key=ticket['ticketId']
        with self.store._tx() as tx:
            actual=tx.get('ticket',key)
            require(actual is not None and actual['nonce']==ticket.get('nonce'),'IDENTITY')
            require(actual['action']==action and actual['targetDigest']==target,'SCOPE')
            self._check(tx,actual)
            require(_live(actual['expires']),'REVOKED')
            require(actual['state']=='ISSUED','USED')
            require(actual==ticket,'IDENTITY')
            out=tx.get('outbox',key)
            if out['pool'] is not None:_available(tx,out['pool'])
            for k in out['resources']:
                require(tx._db.execute('SELECT 1 FROM resource WHERE k=? AND project=? AND owner=?',
                                       (k,tx.project,key)).fetchone(),'IDENTITY')
            tx.put('ticket',key,{**actual,'state':'USED'})
            tx.put('outbox',key,{**out,'status':'PENDING'})
            if apply:apply(tx,dict(actual))
            return tx.record(digest(['consume',key]),{'ticket':key},tx.seq)

    def settle(self,key,actual,disposition):
        """Invoke only after trusted confirmation. Unknown effects stay reserved."""
        require(disposition in ('confirmed','not-sent'),'EVIDENCE')
        require(natural(actual)==0 or disposition=='confirmed','BUDGET')
        with self.store._tx() as tx:
            t=tx.get('ticket',key)
            require(t is not None,'IDENTITY')
            op=digest(['settle',key])
            body={'ticket':key,'disposition':disposition,'actual':actual}
            prev=tx.previous(op,body)
            if prev:return prev
            require(t['state']=='USED' or disposition=='not-sent','EVIDENCE')
            out=tx.get('outbox',key)
            if out['pool'] is None:require(actual==0,'BUDGET')
            else:
                row=tx._db.execute('SELECT amount FROM reservation WHERE ticket=? AND project=?',
                                   (key,tx.project)).fetchone()
                require(row and actual<=row[0],'BUDGET')
                tx._db.execute('UPDATE reservation SET actual=?, disposition=? WHERE ticket=?',
                               (actual,disposition,key))
            if t['state']=='ISSUED':tx.put('ticket',key,{**t,'state':'VOID'})
            tx.put('outbox',key,{**out,'status':disposition})
            tx.release(out['resources'],key)
            return tx.record(op,body,tx.seq)

    @staticmethod
    def revoke_in(tx,reason):
        tx.epoch=natural(tx.epoch+1)
        tx.put('control','epoch',{'epoch':tx.epoch,'reason':reason})
        rows=tx._db.execute("SELECT body FROM projection WHERE project=? AND domain='ticket'",
                             (tx.project,)).fetchall()
        from core.decode import strict_loads
        for (raw,) in rows:
            t=strict_loads(raw)
            if t['state']!='ISSUED':continue
            key=t['ticketId']
            tx.put('ticket',key,{**t,'state':'VOID'})
            out=tx.get('outbox',key)
            tx.put('outbox',key,{**out,'status':'VOID'})
            # Resource and amount remain fenced until reconciliation confirms no dispatch.

    def revoke(self,reason):
        with self.store._tx() as tx:
            self.revoke_in(tx,reason)
            return tx.record(digest(['revoke',tx.epoch]),{'reason':reason},tx.seq)

