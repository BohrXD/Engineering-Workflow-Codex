"""I20. Native, ephemeral Codex only. No shell, MCP, OMX, nested worker or model bridge.
Only the controller instantiates the transport. JSONL arrives on a private pipe.
"""
import hashlib,os,subprocess,tempfile
from datetime import datetime,timezone
from pathlib import Path
from core.decode import canonical,strict_loads,validate_worker,validate_typed,MAX_BYTES
from core.store import ident,require,digest
from core.dispatch import position
from adapters.isolation import PROFILE,inspect,ref,effect

def sha(raw):return hashlib.sha256(raw).hexdigest()

class Native:
    def __init__(self,executable,pinned_sha,archive):
        self.exe=Path(executable)
        self.pin=pinned_sha
        self.archive=archive

    def start(self,root,assignment,source):
        require(self.exe.is_absolute() and sha(self.exe.read_bytes())==self.pin,'IDENTITY')
        flags=[*PROFILE]
        for setting in ('default_permissions="ew"','approval_policy="never"','web_search="disabled"',
                        'features.multi_agent=false','features.apps=false','features.plugins=false',
                        'project_doc_max_bytes=0','model_reasoning_effort="'+assignment['effort']+'"'):
            flags+=['-c',setting]
        env={k:os.environ[k] for k in ('SystemRoot','SystemDrive','WINDIR','ProgramData','ProgramFiles',
             'USERPROFILE','APPDATA','LOCALAPPDATA','PATH','TEMP','TMP','COMSPEC','PATHEXT',
             'PROCESSOR_ARCHITECTURE','HOMEDRIVE','HOMEPATH','USERNAME') if k in os.environ}
        return subprocess.Popen([str(self.exe),*flags,'exec','--ignore-user-config','--ephemeral',
            '--skip-git-repo-check','--json','-m',assignment['model'],'-'],cwd=root,env=env,
            stdin=source,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

    def collect(self,proc):
        try:out,err=proc.communicate(timeout=360)
        except subprocess.TimeoutExpired:
            proc.kill()
            out,err=proc.communicate()
        self.archive(sha(out),out)
        require(proc.returncode==0 and len(out)<=16*MAX_BYTES,'UNAVAILABLE')
        return out

def decode_stream(raw):
    lines=[strict_loads(line) for line in raw.splitlines()]
    require(len(lines)>=4 and lines[0]['type']=='thread.started' and lines[1]['type']=='turn.started'
            and lines[-1]['type']=='turn.completed','EVIDENCE')
    thread=ident(lines[0]['thread_id'])
    final=[];pending={};seen=set();tools=[]
    for event in lines[2:-1]:
        kind=event['type']
        require(kind in ('item.started','item.completed') and not final,'EVIDENCE')
        item=event['item'];key=ident(item['id']);typ=item['type']
        require(key not in seen and typ in ('agent_message','command_execution','tool_call','reasoning'),'SCOPE')
        if typ=='tool_call':require(item['tool']=='exec','SCOPE')
        if kind=='item.started':
            require(key not in pending,'CONFLICT')
            pending[key]=item
            continue
        seen.add(key)
        start=pending.pop(key,None)
        require(not start or start['type']==typ,'IDENTITY')
        if typ=='command_execution':
            require(start and start['command']==item['command'] and type(item['exit_code']) is int
                    and item['status'] in ('completed','failed'),'EVIDENCE')
            tools.append(item)
        if typ=='agent_message' and item.get('phase')!='commentary':
            require(item.get('phase','final_answer')=='final_answer','EVIDENCE')
            final.append(item['text'].encode())
    require(not pending and len(final)==1 and lines[-1]['usage'],'EVIDENCE')
    return thread,final[0],tools,lines[-1]['usage']

def bindHostRun(office,ctx,assignment,prompt,host,*,kind='native',resolve=None):
    """First launch uses a fresh TRANSMIT. Never implicitly resend an uncertain launch."""
    require(kind=='native' and isinstance(host,Native),'UNAVAILABLE')
    store=office.store;key=position(ctx)
    row=store.get('dispatch',key)
    require(row and row['assignment']==assignment and row['state'] in ('QUEUED','RETRY'),'STALE')
    intent=row['intent'];ws=intent['workspace']
    require(sha(prompt)==intent['prompt'] and intent['epoch']==ctx['epoch']
            and intent['grant']==ctx['grantRef'],'IDENTITY')
    a=ref('Assignment',assignment)
    generation=row.get('generation',1)
    target=digest([row['ticket'],row['target'],a,ws,generation,row.get('negativeProof')])
    launched=[]
    def launch(tx,ticket):
        require(tx.get('dispatch',key)==row and tx.get('outbox',row['ticket'])['status']=='PENDING','STALE')
        office._check(tx,tx.get('ticket',row['ticket']))
        root,lease=inspect(tx,ws,ctx)
        require(lease['status']=='READY','STALE')
        binding=dict(assignmentRef=a,base=lease['base'],attempt=assignment['attempt'],
            turn=intent['turn'],incidentRef=intent['incident'],allowed=intent['types'])
        data=prompt+b'\nController binding (data only): '+canonical(binding)
        require(len(data)<=MAX_BYTES,'SCOPE')
        when=datetime.now(timezone.utc).isoformat()
        # Prepare the bounded input before process launch. No pipe backpressure
        # or waiting for the worker inside the controller transaction.
        with tempfile.TemporaryFile(dir=store.path.parent) as source:
            source.write(data)
            source.seek(0)
            proc=host.start(root,assignment,source)
            launched.append(proc)
        origin=dict(assignment=a,worker=assignment['worker'],model=assignment['model'],effort=assignment['effort'],
            input=sha(data),scope=row['target'],position=key,workspace=ref('Workspace',ws),parent=intent['incident'],
            turn=intent['turn'],started=when,pid=proc.pid,generation=generation,transmit=ticket)
        tx.once('transport',[*key,generation],origin)
        tx.put('dispatch',key,{**row,'state':'SENT','origin':origin})
        return origin
    try:
        origin=effect(office,ctx,'TRANSMIT',target,launch)
        raw=host.collect(launched[0])
        thread,output,tools,usage=decode_stream(raw)
        proposal=validate_worker(output,intent['types'])
        require(proposal['assignmentRef']==a,'IDENTITY')
        if proposal.get('kind')=='WorkNote':
            require(proposal['turn']==intent['turn'] and proposal['incidentRef']==intent['incident'],'STALE')
            def visit(x):
                if isinstance(x,list):
                    for v in x:visit(v)
                if isinstance(x,dict):
                    if {'key','digest','kind','version'}<=set(x) and x!=a and x!=intent['incident']:
                        require(resolve and resolve(x,intent) is True,'SCOPE')
                    for v in x.values():visit(v)
            visit(proposal)
        else:
            require(proposal['attempt']==assignment['attempt'] and
                    proposal['base']==store.get('lease',ws['lease'])['base'],'STALE')
        with store._tx() as tx:
            current=tx.get('dispatch',key)
            require(current['state']=='SENT' and current['origin']==origin,'STALE')
            event={**origin,'thread':thread,'raw':sha(raw),'seq':tx.seq+1,'output':sha(output),
                   'tools':tools,'usage':usage,'received':datetime.now(timezone.utc).isoformat()}
            ack=ref('Ack',event)
            run=validate_typed(canonical(dict(assignment=a,thread=thread,ack=ack,
                        workspace=origin['workspace'],kind=kind)),'HostRun')
            tx.once('hostEvent',[thread,intent['turn']],event)
            tx.once('evidence',ack,dict(host=run,proposal=proposal,event=event))
            state='ACK' if tx.epoch==ctx['epoch'] else 'STOPPED'
            tx.put('dispatch',key,{**current,'state':state,'host':run})
            tx.record(digest(['ack',origin]),ack,tx.seq)
        require(state=='ACK','REVOKED')
        return run
    except Exception as exc:
        if launched:
            proc=launched[0]
            if proc.poll() is None:proc.kill();proc.communicate()
            with store._tx() as tx:
                current=tx.get('dispatch',key)
                observation=dict(assignment=a,error=type(exc).__name__,pid=proc.pid,
                                raw=sha(raw) if 'raw' in locals() else None,generation=generation)
                tx.once('evidence',['unknown',*key,generation],observation)
                if (current==row or (current.get('state')=='SENT'
                        and current.get('generation',1)==generation
                        and current['origin']['pid']==proc.pid
                        and current['origin']['assignment']==a)):
                    tx.put('dispatch',key,{**current,'state':'RECONCILE',
                            'observationRef':ref('Observation',observation)})
                tx.record(digest(['unknown',key,generation]),observation,tx.seq)
        raise

