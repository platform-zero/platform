"""Guest witness for two bounded, simultaneous jobs. Only on the disposable SSH fixture."""
from contextlib import ExitStack
import json
from pathlib import Path
import re
import subprocess
import time

# No fork bomb, disk writes, memory pressure test or deliberate OOM. Two fixed workers
# per lane keep each container below its own memory and task bounds.
JOB='''import os,time,hashlib
assert os.getuid()==1000
child=os.fork()
buffer=bytearray(24*1024**2)
end=time.monotonic()+9
while time.monotonic()<end: hashlib.sha256(buffer).digest()
if child: assert os.waitpid(child,0)[1]==0
'''


def settings(group):
    quota,period=map(int,(group/'cpu.max').read_text().split())
    return (quota/period,int((group/'memory.max').read_text()),int((group/'pids.max').read_text()))


def sample(group):
    cpu=dict(line.split() for line in (group/'cpu.stat').read_text().splitlines())
    return {'usage':int(cpu['usage_usec']),'throttled':int(cpu['nr_throttled']),
            'memory':int((group/'memory.current').read_text()),'pids':int((group/'pids.current').read_text())}


def account_runner(account):
    if not Path('/work/ssh/disposable_ca').is_file(): raise PermissionError('not a fixture')
    rows=json.loads(Path('/work/accounts.json').read_bytes())
    row,=[r for r in rows if r['enabled'] and r['name']==account]
    uid=row['uid']
    if not 10000<=uid<20000 or not re.fullmatch('[a-z][a-z0-9_-]{0,30}',account): raise ValueError('bad owner')
    return uid,['/usr/sbin/runuser','-u',account,'--','/usr/bin/env','-i','HOME=/work/home/'+account,
                'USER='+account,'PATH=/usr/bin:/bin','XDG_RUNTIME_DIR=/run/user/'+str(uid)]


def interrupted(account,lane,prepare):
    from uuid import UUID
    if str(UUID(lane))!=lane: raise ValueError('invalid lane')
    _,runner=account_runner(account)
    # A precise simulated interruption: journal durable and original renamed. No
    # process kill, write retry, active container change, missing fixture or lost home.
    script='''set -eu
    umask 077
    cd "$HOME/.local/share/worklane"
    exec 9>lock
    flock -w 10 9
    test -f "$1/home/parked" && test ! -e "$1/active" || exit 1
    if [ "$2" = prepare ]; then
        id=$(/usr/bin/python3 -IB /usr/local/lib/workplace/replacement.py p0-lane-parked "$1")
        podman rename "$id" "p0-previous-$1" 9>&-
        test -f replace.json
    else
        test ! -e replace.json
        id=$(podman inspect --type container --format '{{.Id}}' p0-lane-parked 9>&-)
    fi
    printf '%s' "$id"'''
    cid=subprocess.check_output(runner+['/bin/sh','-c',script,'probe',lane,'prepare' if prepare else 'check'],
                                cwd='/',stderr=subprocess.DEVNULL,timeout=40).decode()
    if not re.fullmatch('[a-f0-9]{64}',cid): raise RuntimeError('invalid stopped container')
    return {'original':cid}


def exercise(account):
    uid,runner=account_runner(account)
    runner.append('/usr/bin/podman')
    root=Path(f'/sys/fs/cgroup/user.slice/user-{uid}.slice')
    if settings(root)!=(3,6<<30,4096): raise RuntimeError('wrong aggregate policy')
    groups={}
    for name in ('research','parked'):
        info=subprocess.check_output(runner+['inspect','--type','container','--format','{{.Id}} {{.State.Pid}}',
                                            'p0-lane-'+name],stderr=subprocess.DEVNULL,cwd='/',timeout=10)
        cid,pid=info.decode().strip().split()
        if not re.fullmatch('[a-f0-9]{64}',cid) or not re.fullmatch('[1-9][0-9]{0,8}',pid): raise ValueError('bad container')
        scope=Path('/sys/fs/cgroup'+Path('/proc',pid,'cgroup').read_text().strip().removeprefix('0::'))
        if root not in scope.parents: raise PermissionError('lane outside account slice')
        group,=[p for p in [scope,*scope.parents] if p.name=='libpod-'+cid+'.scope']
        if settings(group)!=(2,4<<30,1024): raise RuntimeError('wrong lane policy')
        groups[cid]=group
    if len(groups)!=2: raise RuntimeError('two distinct containers required')
    before=sample(root);initial=[sample(g) for g in groups.values()]
    with ExitStack() as stack:
        processes=[stack.enter_context(subprocess.Popen(runner+['exec',cid,'/usr/bin/python3','-IB','-c',JOB],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd='/')) for cid in groups]
        # Podman exec startup is asynchronous. Require all witnesses in one
        # overlapping window, not a sample at a fixed instant after Popen.
        deadline=time.monotonic()+20
        while True:
            active=sample(root);lanes=[sample(g) for g in groups.values()]
            result=witness(before,initial,active,lanes)
            if all(result.values()) or time.monotonic()>=deadline or any(p.poll() is not None for p in processes):
                break
            time.sleep(.25)
        for p in processes:
            if p.wait(timeout=15): raise RuntimeError('bounded workload failed')
    return result


def witness(before,initial,active,lanes):
    both=all(after['usage']>old['usage']+200000 and after['memory']>old['memory']+(32<<20)
             and after['pids']>=old['pids']+2 for old,after in zip(initial,lanes,strict=True))
    return {'bothActive':both,'aggregateThrottled':active['throttled']>before['throttled'],
            'aggregateMemory':active['memory']>before['memory']+(64<<20),'distinct':len(lanes)}
