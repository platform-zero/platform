"""Independently audit a finished, pinned, disposable Services observation series."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'image/doctor'),str(ROOT/'qualification/full_stack'),str(ROOT/'image')]
from inventory import require,checked,PIN,encode
from history import decode,BUDGET,DAEMON,OK
from elastic_memory import verify_telemetry,full_policy


def series(raw,*,double_lf=False):
    delimiter=b'\n\n' if double_lf else b'\n'
    require(0<len(raw)<=32*1024*1024 and raw.endswith(delimiter))
    lines=raw[:-len(delimiter)].split(delimiter)
    require(4321<=len(lines)<=4400)
    previous=None
    durations=[]
    peak=gaps=repeats=alerts=longest=host_gap=0
    for index,line in enumerate(lines):
        row=decode(line)
        require(encode(row)==line+b'\n' and set(row)=={'index','elapsedMs','guestTick','sample',
                'usedBytes','durationMs','freeBytes','findings'})
        checked(PIN,row['sample'])
        for key in ('index','elapsedMs','guestTick','usedBytes','durationMs','freeBytes'):
            require(type(row[key]) is int and 0<=row[key]<2**63)
        require(row['index']==index and row['guestTick']>0 and 0<row['usedBytes']<=BUDGET and row['durationMs']<=45000)
        faults=row['findings']
        require(type(faults) is dict and len(faults)<=512)
        for name,state in faults.items():
            checked(r'(?:(?:volume:|p0v3-vm-)[a-z][a-z0-9-]{0,63}|path:p0v3-vm-[a-z0-9-]{1,64}:p0v3-vm-[a-z0-9-]{1,64})',name)
            require(state in (DAEMON-OK)|{'unconfirmed'})
        if previous is None:
            require(row['elapsedMs']==0)
            first=row['guestTick']
        else:
            host=row['elapsedMs']-previous['elapsedMs']
            diff=row['guestTick']-previous['guestTick']
            require(0<host<95000 and diff>=0)
            require((diff==0)==(row['sample']==previous['sample']))
            host_gap=max(host_gap,host)
            longest=max(longest,diff)
            gaps+=int(diff>90*10**9)
            repeats+=int(diff==0)
        if faults and (previous is None or previous['findings']!=faults):
            alerts+=1
        peak=max(peak,row['usedBytes'])
        durations.append(row['durationMs'])
        previous=row
    require(72*3600*1000<=row['elapsedMs']<=74*3600*1000 and row['guestTick']-first>=72*3600*10**9)
    durations.sort()
    totals=dict(samples=len(lines),elapsedMs=row['elapsedMs'],guestElapsedNs=row['guestTick']-first,
                gaps=gaps,repeatedSamples=repeats,alerts=alerts,peakBytes=peak,
                longestIntervalSeconds=longest/1e9,scope='services-only')
    return totals,dict(maxHostGapMs=host_gap,p95Ms=durations[(95*len(lines)-1)//100],maxMs=durations[-1],
                       traceSha256=hashlib.sha256(raw).hexdigest(),releaseCredit=False)


def read(path,size):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size<=size)
    with path.open('rb') as stream:
        raw=stream.read(size+1)
    require(0<len(raw)<=size)
    return raw


def audit(folder,receipt_pin,*,original_trace_pin=None):
    raw=read(folder/'verified.json',65536)
    require(hashlib.sha256(raw).hexdigest()==receipt_pin)
    receipt=decode(raw)
    require(receipt['clean'] is True and receipt['telemetry'] is True and receipt['releaseCredit'] is False)
    verify_telemetry(read(folder/'memory.jsonl',8*1024**2),full_policy(8),cut=False,doctor_soak=True)
    totals,stats=series(read(folder/'service-soak.jsonl',32*1024**2),double_lf=original_trace_pin is not None)
    if original_trace_pin is not None:
        require(stats['traceSha256']==original_trace_pin)
    else:
        totals['traceSha256']=stats['traceSha256']
    require(encode(receipt['soak'])==encode(totals))
    return totals|stats


if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('folder',type=Path)
    args.add_argument('--receipt-sha256',required=True)
    args.add_argument('--original-trace-pin',help='separate digest for original double-LF framing only')
    options=args.parse_args()
    print(json.dumps(audit(options.folder,options.receipt_sha256,original_trace_pin=options.original_trace_pin),sort_keys=True))
