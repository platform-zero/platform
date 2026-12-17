#!/usr/bin/python3 -IB
"""Separate Workplace system and opt-in user observations. No grant or content access."""
from collections import Counter
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import selectors
import time

UUID=r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
SYSTEM=('work.mount','workplace-peer.service','ssh.service','systemd-logind.service')


def command(args,env):
    # Bound even a misconfigured runtime before its output is read into memory.
    deadline=time.monotonic()+5
    with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          env=env,cwd='/') as proc, selectors.DefaultSelector() as wait:
        try:
            wait.register(proc.stdout,selectors.EVENT_READ)
            data=bytearray()
            while len(data)<65536 and time.monotonic()<deadline and wait.select(deadline-time.monotonic()):
                part=os.read(proc.stdout.fileno(),min(8192,65536-len(data)))
                if not part:
                    if proc.wait(timeout=max(0,deadline-time.monotonic()))==0:
                        return data.decode('ascii')
                    break
                data.extend(part)
            raise ValueError('unavailable')
        finally:
            if proc.poll() is None:
                proc.kill()


def system():
    if os.getuid()!=0:
        raise PermissionError
    observed={}
    for unit in SYSTEM:
        try:
            state=command(['/usr/bin/systemctl','show',unit,'--property=ActiveState','--value'],
                          {'PATH':'/usr/bin:/bin','LANG':'C'}).strip()
        except (OSError,ValueError,subprocess.SubprocessError):
            state='unknown'
        observed[unit]=state if state in {'active','inactive','activating','deactivating','failed'} else 'unknown'
    result=dict(units=observed,workMounted=os.path.ismount('/work'),userStores='not-inspected')
    if result['workMounted']:
        fs=os.statvfs('/work')
        result.update(freeBytes=fs.f_bavail*fs.f_frsize,freeInodes=fs.f_favail)
    return result


def classify(root,uid,raw):
    lanes={}
    for line in raw.splitlines():
        name,owner,lane,state=line.split('\t')
        if not name.startswith('p0-lane-'):
            continue
        if (not re.fullmatch('p0-lane-[a-z][a-z0-9-]{0,30}',name) or owner!=str(uid) or
                not re.fullmatch(UUID,lane) or lane in lanes or len(lanes)>=256):
            raise ValueError('invalid lane inventory')
        directory=root/lane
        for path in (directory,directory/'home'):
            info=path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid:
                raise ValueError('unavailable home')
        try:
            marker=(directory/'active').lstat()
            if not stat.S_ISREG(marker.st_mode) or marker.st_nlink!=1 or marker.st_uid!=uid:
                raise ValueError('invalid active marker')
            active=True
        except FileNotFoundError:
            active=False
        if state=='running':
            outcome='running' if active else 'unexpected-running'
        elif state in ('exited','created','configured','stopped'):
            outcome='unexpected-stop' if active else 'idle'
        else:
            outcome='unknown'
        lanes[lane]=outcome
    # A disappearing managed container must not become a successful empty set.
    for path in root.iterdir():
        if re.fullmatch(UUID,path.name) and path.name not in lanes:
            raise ValueError('unmatched lane state')
    return dict(counts=dict(Counter(lanes.values())),applicationGrants='not-inspected')


def user():
    uid=os.getuid()
    if not uid or uid!=os.geteuid():
        raise PermissionError
    record=pwd.getpwuid(uid)
    root=Path(record.pw_dir)/'.local/share/worklane'
    if root.resolve(strict=True)!=root or root.stat().st_uid!=uid:
        raise PermissionError
    fd=os.open(root/'lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=uid:
            raise PermissionError
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        if os.path.lexists(root/'replace.json'):
            return dict(replacement='pending',applicationGrants='not-inspected')
        env=dict(PATH='/usr/bin:/bin',HOME=record.pw_dir,USER=record.pw_name,LANG='C',XDG_RUNTIME_DIR=f'/run/user/{uid}')
        fmt='{{.Names}}\t{{.Label "net.p0.worklane.owner"}}\t{{.Label "net.p0.worklane.uuid"}}\t{{.State}}'
        raw=command(['/usr/bin/podman','ps','-a','--filter',f'label=net.p0.worklane.owner={uid}',
                     '--format',fmt],env)
        return classify(root,uid,raw)
    finally:
        os.close(fd)


if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['system']:
            data=system()
        elif sys.argv[1:]==['user']:
            data=user()
        else:
            raise ValueError
        print(json.dumps(dict(schema=1,utc=int(time.time()),scope=sys.argv[1],data=data),sort_keys=True))
    except (KeyError,OSError,ValueError,subprocess.SubprocessError):
        sys.exit('Workplace health unavailable')
