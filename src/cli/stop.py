"""Out-of-band authenticated local control plane. No worker wait or model call."""
from pathlib import Path
import argparse,sys,os
if __name__=='__main__':sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.decode import strict_loads,canonical
from core.store import Store,require,ident
from core.authority import Authority

def localHome():
    return Path(os.environ['LOCALAPPDATA'])/'EngineeringWorkflow'/'control'

def registration(project):
    # A deployment provisions this owner-only area outside worker-readable roots.
    require(ident(project) not in ('.','..') and project.isalnum(),'SCOPE')
    directory=localHome()/project
    file=directory/'host.json'
    if not file.is_file():return None
    require(not file.is_symlink() and file.stat().st_nlink==1 and
            all(not p.is_junction() and not p.is_symlink() for p in file.parents),'IDENTITY')
    profile=strict_loads(file.read_bytes())
    require(profile['project']==project and (directory/'state.db').is_file(),'IDENTITY')
    return directory,profile

def stop(project):
    reg=registration(project)
    require(reg is not None,'UNAVAILABLE')
    directory,profile=reg
    return Authority(Store(directory/'state.db',project),None).stop('user-stop')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--project',default='active')
    try:sys.stdout.buffer.write(canonical(stop(parser.parse_args().project)))
    except (ValueError,OSError,KeyError):
        print('STOP_UNCONFIRMED',file=sys.stderr)
        raise SystemExit(2)

