"""I03 controller-only event log. One host file, project namespaces, global resource keys.
Callers must authorize the project before opening any handle. No SQL from workers.
"""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import re
import sqlite3

from core.decode import canonical, strict_loads, SAFE


class Conflict(ValueError):
    """A failed invariant. Consumers must not retry blindly."""


def require(ok, reason='CONFLICT'):
    if not ok:
        raise Conflict(reason)


def ident(value):
    require(isinstance(value, str) and re.fullmatch('[A-Za-z0-9._-]{1,128}', value), 'SCOPE')
    return value


def natural(value):
    require(type(value) is int and 0 <= value <= SAFE, 'SCOPE')
    return value


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def operation(run, card, attempt, action, target):
    require(isinstance(target, str) and re.fullmatch('[0-9a-f]{64}', target), 'SCOPE')
    return digest([ident(run),ident(card),natural(attempt),ident(action),target])


DDL = """
CREATE TABLE IF NOT EXISTS project(name TEXT PRIMARY KEY,seq INTEGER NOT NULL DEFAULT 0,
 epoch INTEGER NOT NULL DEFAULT 0, tip TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS event(
 project TEXT REFERENCES project(name), seq INTEGER, op TEXT NOT NULL,
 payload BLOB NOT NULL, receipt BLOB NOT NULL,
 PRIMARY KEY(project,seq), UNIQUE(project,op));
CREATE TABLE IF NOT EXISTS projection(
 project TEXT REFERENCES project(name), domain TEXT, k TEXT, body BLOB,
 PRIMARY KEY(project,domain,k));
CREATE TABLE IF NOT EXISTS resource(
 k TEXT PRIMARY KEY, project TEXT REFERENCES project(name), owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pool(
 k TEXT PRIMARY KEY, unit TEXT NOT NULL, cap INTEGER NOT NULL,
 buffer INTEGER NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reservation(
 ticket TEXT PRIMARY KEY, project TEXT REFERENCES project(name), pool TEXT REFERENCES pool(k),
 amount INTEGER NOT NULL, actual INTEGER, disposition TEXT);
"""
# Typed projections use one storage format. Creation-only domains cannot be overwritten.
IMMUTABLE=frozenset(('first','snapshot','review','evidence','route','handoff','need','lesson','hostEvent'))
DOMAINS=IMMUTABLE|frozenset(('decision','grant','task','attempt','outbox','ticket',
 'budget','incident','recovery','resource','knowledge','dispatch','references','transport',
 'approval','delivery','join','lease','experiment','consumption','scope','session','control'))


class Transaction:
    def __init__(self,c,project):
        self._db=c
        self.project=project
        self.seq,self.epoch,self.tip=c.execute(
            'SELECT seq,epoch,tip FROM project WHERE name=?',(project,)).fetchone()
        self.changes=[]

    def get(self,domain,key,default=None):
        require(domain in DOMAINS,'SCOPE')
        row=self._db.execute('SELECT body FROM projection WHERE project=? AND domain=? AND k=?',
             (self.project,domain,digest(key))).fetchone()
        return default if row is None else strict_loads(row[0])

    def put(self,domain,key,value,*,create=False):
        require(domain in DOMAINS,'SCOPE')
        raw=canonical(value)
        require(len(raw)<=4194304,'SCOPE')
        q='INSERT INTO projection VALUES (?,?,?,?)'
        if not create and domain not in IMMUTABLE:
            q+=' ON CONFLICT(project,domain,k) DO UPDATE SET body=excluded.body'
        self._db.execute(q,(self.project,domain,digest(key),raw))
        self.changes.append([domain,digest(key),digest(value)])

    def once(self,domain,key,value):
        self.put(domain,key,value,create=True)

    def claim(self,keys,owner):
        ident(owner)
        for key in sorted(set(keys)):
            require(isinstance(key,str) and key,'SCOPE')
            self._db.execute('INSERT INTO resource VALUES (?,?,?)',(key,self.project,owner))
            self.changes.append(['claim',key,owner])

    def release(self,keys,owner):
        for key in sorted(set(keys)):
            require(self._db.execute('DELETE FROM resource WHERE k=? AND project=? AND owner=?',
                (key,self.project,owner)).rowcount==1,'IDENTITY')
            self.changes.append(['release',key,owner])

    def previous(self,op,body):
        row=self._db.execute('SELECT payload,receipt FROM event WHERE project=? AND op=?',
                             (self.project,op)).fetchone()
        if row is None:
            return None
        require(canonical(strict_loads(row[0])['request'])==canonical(body))
        return strict_loads(row[1])

    def record(self,op,body,expected):
        require(self.seq==natural(expected),'STALE')
        seq=natural(self.seq+1)
        payload={'project':self.project,'op':op,'request':body,'changes':self.changes}
        raw=canonical(payload)
        require(len(raw)<=4194304,'SCOPE')
        rec={'event':digest([self.project,seq,op]),'seq':seq,'prev':self.tip,'body':digest(payload)}
        self._db.execute('INSERT INTO event VALUES (?,?,?,?,?)',
                        (self.project,seq,op,raw,canonical(rec)))
        self.seq=seq
        self.tip=digest(rec)
        self._db.execute('UPDATE project SET seq=?,epoch=?,tip=? WHERE name=?',
                         (seq,self.epoch,self.tip,self.project))
        self.changes=[]
        return rec


class Store:
    """Trusted host chooses a private absolute path outside all project workspaces."""
    def __init__(self,path,project):
        self.path=Path(path)
        require(self.path.is_absolute() and self.path.parent.is_dir(),'SCOPE')
        for p in (self.path,*self.path.parents):
            require(not p.is_symlink() and not p.is_junction(),'IDENTITY')
        if self.path.exists():
            require(self.path.is_file() and self.path.stat().st_nlink==1,'IDENTITY')
        self.project=ident(project)
        with self._connection() as c:
            c.executescript(DDL)
            c.execute('INSERT OR IGNORE INTO project(name,tip) VALUES (?,?)',(project,'0'*64))

    @contextmanager
    def _connection(self):
        c=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        try:
            c.execute('PRAGMA foreign_keys=ON')
            c.execute('PRAGMA synchronous=FULL')
            yield c
        finally:
            c.close()

    @contextmanager
    def _tx(self):
        with self._connection() as c:
            try:
                c.execute('BEGIN IMMEDIATE')
                tx=Transaction(c,self.project)
                yield tx
                require(not tx.changes,'EVIDENCE')
                c.commit()
            except sqlite3.IntegrityError as exc:
                raise Conflict('CONFLICT') from exc
            finally:
                if c.in_transaction:c.rollback()

    def seq(self):
        with self._tx() as tx:return tx.seq

    def epoch(self):
        with self._tx() as tx:return tx.epoch

    def get(self,domain,key,default=None):
        with self._tx() as tx:return tx.get(domain,key,default)

    def append(self,run,card,attempt,action,target,body,expected_seq,*,apply=None,authorize=None):
        op=operation(run,card,attempt,action,target)
        body=strict_loads(canonical(body))
        with self._tx() as tx:
            if authorize is not None:require(authorize(tx),'REVOKED')
            existing=tx.previous(op,body)
            if existing:return existing
            require(tx.seq==natural(expected_seq),'STALE')
            if apply is not None:apply(tx)
            return tx.record(op,body,expected_seq)

    def verify(self):
        with self._tx() as tx:
            tip='0'*64
            n=0
            for seq,op,data,r in tx._db.execute(
                    'SELECT seq,op,payload,receipt FROM event WHERE project=? ORDER BY seq',(self.project,)):
                n+=1
                expected={'event':digest([self.project,n,op]),'seq':n,'prev':tip,
                          'body':hashlib.sha256(data).hexdigest()}
                require(n==seq and canonical(expected)==r,'EVIDENCE')
                tip=digest(expected)
            require(n==tx.seq and tip==tx.tip,'EVIDENCE')
            return n


def appendEvent(store,*args,**kwargs):
    return store.append(*args,**kwargs)

