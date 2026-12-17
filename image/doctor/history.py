"""Local, bounded service history. Records are evidence, not repair instructions."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from inventory import checked, encode, fingerprint, PIN, require

DAY = 86400
BUDGET = 256*1024*1024
RESERVE = 2*1024**3
LIMIT = 65536
DAEMON = {'ready','running-only','activating','deactivating','inactive','failed','missing','unknown',
          'changed','drift','limits-drift','absent','probe-failed'}
OK = {'completed','ready','running-only'}
NAME = r'([0-9]{10})-([0-9a-f]{64})\.(sample|incident)'


def unique(items):
    result = dict(items)
    require(len(result)==len(items))
    return result


def decode(raw):
    require(0 < len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=unique)


COUNTERS=('cpuUsec','throttledUsec','high','oomKills','pidsMaxEvents')
GAUGES=('memoryBytes','pids')


def validate(inv, data):
    require(type(data) is dict and type(data.get('schema')) is int and data['schema'] in (1,2))
    fields={'schema','inventory','boot','tick','utc','durationMs','units','missingVolumes','freeBytes','freeInodes'}
    if data['schema']==2:
        fields.update(('resources','paths'))
        require(type(data.get('paths')) is dict and data['paths'].keys()==inv['paths'].keys())
        require(all(v in ('connected','failed','unknown') for v in data['paths'].values()))
        expected={n for n,s in inv['units'].items() if s['lifecycle']=='daemon'}
        require(type(data.get('resources')) is dict and data['resources'].keys()==expected)
        for usage in data['resources'].values():
            if usage is not None:
                require(type(usage) is dict and set(usage)=={'instance',*COUNTERS,*GAUGES})
                checked(PIN,usage['instance'])
                require(all(type(usage[k]) is int and 0<=usage[k]<2**63 for k in COUNTERS+GAUGES))
    require(set(data)==fields and data['inventory']==fingerprint(inv))
    checked(PIN,data['boot'])
    for key in ('tick','utc','durationMs','freeBytes','freeInodes'):
        require(type(data[key]) is int and 0 <= data[key] < 2**63)
    require(10**9 <= data['utc'] < 10**10 and data['tick']>0 and data['durationMs']<=45000)
    require(isinstance(data['units'],dict) and data['units'].keys()==inv['units'].keys())
    for name,row in data['units'].items():
        require(isinstance(row,list) and len(row)==2)
        value,count = row
        if inv['units'][name]['lifecycle']=='initializer':
            require(value in {'completed','unconfirmed','unknown'} and count is None)
        else:
            require(value in DAEMON and (count is None or type(count) is int and 0<=count<2**32))
    missing = data['missingVolumes']
    require(isinstance(missing,list) and sorted(set(missing))==missing and set(missing)<=set(inv['volumes']))
    require(len(encode(data))<=LIMIT)
    return data


def findings(data):
    return {name:row[0] for name,row in data['units'].items() if row[0] not in OK} | {
        'volume:'+v:'missing' for v in data['missingVolumes']} | {
        'path:'+edge:status for edge,status in data.get('paths',{}).items() if status!='connected'}


def resource_changes(first,last):
    changes={}
    for name,usage in last.get('resources',{}).items():
        prior=first.get('resources',{}).get(name)
        if prior is None or usage is None:
            changes[name]=dict(status='unobserved')
        elif first['boot']!=last['boot'] or prior['instance']!=usage['instance']:
            changes[name]=dict(status='replaced')
        elif any(usage[k]<prior[k] for k in COUNTERS):
            changes[name]=dict(status='reset')
        else:
            changes[name]=dict(status='comparable',delta={k:usage[k]-prior[k] for k in COUNTERS})
    return changes


def compare(inv, first, last):
    for data in (first,last):
        validate(inv,data)
    require(first['boot']==last['boot'] and first['tick']<last['tick'] and first['utc']<=last['utc'])
    diffs = {}
    for name,(state,count) in last['units'].items():
        old,prior = first['units'][name]
        if [state,count] != [old,prior]:
            delta = None if prior is None or count is None or count<prior else count-prior
            diffs[name] = dict(before=old,after=state,restartDelta=delta)
    return dict(before=fingerprint(first),after=fingerprint(last),units=diffs,resources=resource_changes(first,last),
                paths={k:[first.get('paths',{}).get(k),v] for k,v in last.get('paths',{}).items()
                       if first.get('paths',{}).get(k)!=v},
                missingBefore=first['missingVolumes'],missingAfter=last['missingVolumes'],
                gapSeconds=last['utc']-first['utc'])


def metrics(inv, data):
    validate(inv,data)
    rows = [f'p0_doctor_sample_timestamp_seconds {data["utc"]}',
            f'p0_doctor_sweep_duration_seconds {data["durationMs"]/1000}',
            f'p0_doctor_missing_volumes {len(data["missingVolumes"])}',
            f'p0_doctor_site_free_bytes {data["freeBytes"]}',
            f'p0_doctor_site_free_inodes {data["freeInodes"]}']
    for name,(status,count) in sorted(data['units'].items()):
        rows.append(f'p0_doctor_unit_state{{unit="{name}",state="{status}"}} 1')
        if count is not None:
            rows.append(f'p0_doctor_unit_restarts{{unit="{name}"}} {count}')
    for key,status in sorted(data.get('paths',{}).items()):
        edge=inv['paths'][key]
        rows.append(f'p0_doctor_dependency_tcp{{consumer="{edge["consumer"]}",provider="{edge["provider"]}",state="{status}"}} 1')
    for name,usage in sorted(data.get('resources',{}).items()):
        rows.append(f'p0_doctor_cgroup_observed{{unit="{name}"}} {int(usage is not None)}')
        if usage is not None:
            for key,metric in [('oomKills','oom_kills_total'),('high','memory_high_total'),
                               ('pidsMaxEvents','pids_max_total'),('throttledUsec','throttled_microseconds_total')]:
                rows.append(f'p0_doctor_cgroup_{metric}{{unit="{name}"}} {usage[key]}')
    return ('\n'.join(rows)+'\n').encode('ascii')


@contextmanager
def locked(root):
    require(root.is_absolute() and root.resolve()==root)
    fd = os.open(root,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        require(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def publish(path, raw, *, replace_metrics=False):
    require(len(raw)<=LIMIT)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.pending-',delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            if replace_metrics:
                os.fchmod(stream.fileno(),0o644)
            os.fsync(stream.fileno())
            if replace_metrics:
                os.replace(tmp,path)
            else:
                os.link(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_record(path):
    match = re.fullmatch(NAME,path.name)
    require(match)
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_uid==os.geteuid())
        data=decode(stream.read(LIMIT+1))
    require(match[2]==fingerprint(data) and int(match[1])==data['utc'])
    return data


def reconcile(root, directory):
    """Under the exclusive lock, finish only our interrupted no-clobber links."""
    for tmp in root.glob('.pending-*'):
        s=tmp.lstat()
        require(re.fullmatch(r'\.pending-[a-z0-9_]{8}',tmp.name) and stat.S_ISREG(s.st_mode) and
                stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==os.geteuid() and s.st_size<=LIMIT)
        if s.st_nlink==2:
            # The file was synced before the final link. Require a unique,
            # correctly addressed final name before removing the staging name.
            data=decode(tmp.read_bytes())
            stem=f"{data['utc']}-{fingerprint(data)}"
            target, = [p for p in root.glob(stem+'.*') if re.fullmatch(NAME,p.name)]
            require(os.path.samestat(s,target.lstat()))
        else:
            require(s.st_nlink==1)
        tmp.unlink()
        os.fsync(directory)


def entries(root):
    files=[]
    for path in root.iterdir():
        require(len(files)<16384 and re.fullmatch(NAME,path.name))
        s=path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and s.st_size<=LIMIT)
        files.append((path,s.st_blocks*512))
    return sorted(files)


def append(root, inv, data, *, budget=BUDGET, reserve=RESERVE):
    validate(inv,data)
    raw=encode(data)
    require(0<budget<=BUDGET and reserve>=0)
    with locked(root) as fd:
        reconcile(root,fd)
        files=entries(root)
        previous=read_record(files[-1][0]) if files else None
        if previous:
            require(previous['utc']<data['utc'])
            if previous['boot']==data['boot']:
                require(previous['tick']<data['tick'])
        transition = (not previous or previous['boot']!=data['boot'] or previous['inventory']!=data['inventory']
                      or previous['units']!=data['units'] or previous['missingVolumes']!=data['missingVolumes']
                      or previous.get('paths')!=data.get('paths'))
        if not transition:
            for change in resource_changes(previous,data).values():
                delta=change.get('delta',{})
                if change['status'] in ('reset','replaced') or delta.get('oomKills') or delta.get('pidsMaxEvents'):
                    transition=True
                    break
        suffix='incident' if transition else 'sample'
        name=f"{data['utc']}-{fingerprint(data)}.{suffix}"
        size=0
        for path,allocated in files:
            window=7*DAY if path.suffix=='.incident' else DAY
            if data['utc']-int(path.name[:10])>window:
                read_record(path)  # never evict a corrupt or unexpected member
                path.unlink()
            else:
                size+=allocated
        os.fsync(fd)
        space=os.fstatvfs(fd)
        cost=((len(raw)+space.f_frsize-1)//space.f_frsize)*space.f_frsize
        require(size+cost<=budget and space.f_bavail*space.f_frsize>=reserve+cost and space.f_favail>=128)
        publish(root/name,raw)
        return name
