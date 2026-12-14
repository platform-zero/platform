#!/usr/bin/python3 -IB
"""Unprivileged publication into one volatile, read-only-to-the-lane mount."""
import json
import os
from pathlib import Path
import sys
import tempfile


def publish(directory,value):
    if (directory.is_symlink() or directory.stat().st_uid!=os.geteuid() or directory.stat().st_mode&0o077
            or value['lane']!=directory.name):
        raise PermissionError('unsafe lane projection')
    target=directory/'identity.json'
    if value=={'lane':directory.name,'withdraw':True}:
        target.unlink(missing_ok=True)
        return
    if set(value)!={'issuer','sub','lane'} or not all(isinstance(s,str) and s for s in value.values()):
        raise ValueError('only the public subject may be published')
    with tempfile.NamedTemporaryFile(mode='w',dir=directory,delete=False) as out:
        path=Path(out.name)
        try:
            json.dump(value,out)
            out.flush()
            os.replace(path,target)
        finally:
            path.unlink(missing_ok=True)


if __name__=='__main__':
    directory=Path(sys.argv[1])
    if not os.geteuid() or directory.parent!=Path(f'/run/user/{os.getuid()}/worklane'):
        raise PermissionError('expected the lane account')
    publish(directory,json.loads(sys.stdin.buffer.read(4096)))
