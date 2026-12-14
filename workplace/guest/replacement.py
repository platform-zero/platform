#!/usr/bin/python3 -IB
"""Reconcile one stopped replacement while worklane holds the account lock."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile
from uuid import UUID


def require(ok):
    if not ok:
        raise RuntimeError('ambiguous replacement state')


def podman(*args):
    return subprocess.run(['/usr/bin/podman',*args],check=True,capture_output=True,text=True).stdout


def inspect(name, lane):
    exists=subprocess.run(['/usr/bin/podman','container','exists',name],capture_output=True)
    if exists.returncode==1:
        return None
    exists.check_returncode()
    row,=json.loads(podman('inspect','--type','container',name))
    labels=row['Config']['Labels']
    require(row['Name'].removeprefix('/')==name and row['State']['Running'] is False
            and row['State']['Status'] in ('created','configured','exited','stopped')
            and labels['net.p0.worklane.owner']==str(os.getuid()) and labels['net.p0.worklane.uuid']==lane
            and re.fullmatch('[0-9a-f]{64}',row['Id']))
    return row['Id'],labels.get('net.p0.worklane.replaces')


def sync(directory):
    fd=os.open(directory,os.O_DIRECTORY|os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)


def reconcile(root, *begin):
    journal=root/'replace.json'
    if begin:
        name,lane=begin
        require(not journal.exists())
    else:
        require(journal.is_file() and not journal.is_symlink())
        name,lane,original=json.loads(journal.read_bytes())
        require(re.fullmatch('[a-f0-9]{64}',original))
    require(re.fullmatch('p0-lane-[a-z][a-z0-9-]{0,30}',name) and str(UUID(lane))==lane
            and (root/lane/'home').is_dir() and not (root/lane/'active').exists())
    previous='p0-previous-'+lane
    pending='p0-pending-'+lane
    current,old,new=(inspect(n,lane) for n in (name,previous,pending))
    if begin:
        require(current and not old and not new)
        original=current[0]
        with NamedTemporaryFile('w',dir=root,delete=False) as f:
            json.dump([name,lane,original],f); f.flush(); os.fsync(f.fileno())
        os.replace(f.name,journal); sync(root)
        return original
    # The second rename commits. Before that point preserve the original; afterwards
    # keep the replacement. Never create, start, reprovision or remove a home here.
    if current and current[0]!=original:
        require(current[1]==original and not new and (not old or old[0]==original))
        if old: podman('rm',original)
        expected=current[0]
    else:
        require((current or old) and not (current and old) and (current or old)[0]==original)
        require(not new or (new[1]==original and new[0]!=original))
        if old: podman('rename',original,name)
        if new: podman('rm',new[0])
        expected=original
    require(inspect(name,lane)[0]==expected and not inspect(previous,lane) and not inspect(pending,lane))
    journal.unlink(); sync(root)


if __name__=='__main__':
    try:
        require(os.getuid()!=0 and len(sys.argv) in (1,3))
        result=reconcile(Path.home()/'.local/share/worklane',*sys.argv[1:])
        if result: print(result)
    except Exception:
        raise SystemExit('worklane: stopped replacement requires reconciliation') from None
