"""Read a short-lived grant for this lane and operation, never an owner fallback."""
import json
import os
from pathlib import Path
import re
import stat
import time


ACTOR=Path('/etc/workplace-actor/identity.json')
GRANTS=Path('/run/p0-grants')


def lease(service,action,*,actor=ACTOR,directory=GRANTS):
    # Only parsed CLI service / action names select a file. No cwd, HOME or
    # project-controlled settings. /run is a private tmpfs inside this lane.
    if not all(re.fullmatch('[a-z][a-z0-9-]*',s) for s in (service,action)):
        raise ValueError('invalid tool')
    identity=json.loads(actor.read_bytes())
    if set(identity)!={'issuer','sub','lane'} or identity['lane']!=os.environ['P0_LANE_ID']:
        raise PermissionError('not this lane')
    parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(parent)
        if info.st_uid!=os.getuid() or info.st_mode & 0o077: raise PermissionError('unsafe grants')
        fd=os.open(f'{service}.{action}.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or
                    info.st_mode & 0o077 or info.st_size>32768): raise PermissionError('unsafe lease')
            record=json.loads(stream.read(32769))
    finally:
        os.close(parent)
    now=int(time.time())
    if (record['actor']!=identity or record['action']!=action or record['grant']['service']!=service
            or type(record['expires']) is not int or not now<record['expires']<=now+3600):
        raise PermissionError('missing or expired lease')
    return record['grant']


def display(result,grant):
    # Application responses are untrusted. Strip credential fields and refuse
    # reflections of the actual bearer or encryption-store key, even in text.
    secrets=[v for k,v in grant.items() if k in ('token','key') and isinstance(v,str) and v]
    def clean(value):
        if isinstance(value,list): return [clean(v) for v in value]
        if isinstance(value,dict):
            return {k:clean(v) for k,v in value.items() if not re.search(
                r'token|secret|password|api.?key|cookie|authorization|private.?key',k,re.I)}
        return value
    public=clean(result)
    encoded=json.dumps(public,ensure_ascii=False,allow_nan=False)
    if any(json.dumps(s,ensure_ascii=False)[1:-1] in encoded for s in secrets):
        raise ValueError('reflected credential')
    return public
