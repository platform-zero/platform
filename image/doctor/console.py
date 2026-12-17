#!/usr/bin/python3 -IB
"""Private operator console. Only the timer action can sample; all queries read history."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import history
from inventory import fingerprint, require
from observe import SITE, sweep

ROOT = SITE/'doctor-history'
INVENTORY = Path('/usr/share/p0/doctor-inventory.json')
METRICS = Path('/run/p0-metrics/doctor-services.prom')


def snapshot(inv, root, now, since):
    with history.locked(root):
        paths = [path for path,_ in history.entries(root) if int(path.name[:10])>=now-since]
        require(paths)
        data = history.validate(inv,history.read_record(paths[-1]))
        require(data['utc']<=now)
        return data, dict(requestedSince=now-since,firstRetained=int(paths[0].name[:10]),
                          lastRetained=data['utc'], records=len(paths),
                          maxGapSeconds=max([now-data['utc']]+[int(b.name[:10])-int(a.name[:10])
                                                             for a,b in zip(paths,paths[1:])]))


def summary(inv, data, now):
    history.validate(inv,data)
    age=now-data['utc']
    require(age>=0)
    gaps=[n for n,(state,_) in data['units'].items() if state=='running-only']
    faults=history.findings(data)
    return dict(evidence=fingerprint(data), ageSeconds=age,
                availability='stale' if age>120 else 'attention' if faults else 'partial' if gaps else 'observed',
                findings=faults, runtimeOnly=gaps, freeBytes=data['freeBytes'], freeInodes=data['freeInodes'],
                resources='capacity-only' if 'resources' not in data else 'capacity-and-cgroup-sample',
                missingCgroups=[n for n,v in data.get('resources',{}).items() if v is None],
                vulnerability='not-assessed', journeys='not-run',
                manualTasks=sorted(inv['jobs']))


def explain(inv,data,unit,now):
    require(unit in inv['units'])
    status=summary(inv,data,now)
    spec=inv['units'][unit]
    state=data['units'][unit][0]
    related={n:status['findings'][n] for n in spec['requires'] if n in status['findings']}
    related.update({key:value for key,value in status['findings'].items() if key.startswith('path:'+unit+':')})
    if status['availability']=='stale':
        check='Check the observer heartbeat before interpreting these historical findings.'
    elif state=='unconfirmed':
        check='Check original initializer intent and completion receipts. Do not rerun the initializer.'
    elif state in ('missing','drift','limits-drift'):
        check='Compare the loaded unit and image against the trusted release inventory.'
    elif related:
        check='Check the affected dependencies independently. Correlation is not a confirmed cause.'
    elif state in ('ready','running-only'):
        check='Check the application journey independently; runtime status does not prove user access.'
    elif state=='completed':
        check='Receipt confirmed. Do not repeat initialization to assess current service availability.'
    else:
        check='Repeat the bounded observation and check the last comparable transition.'
    return dict(evidence=status['evidence'],unit=unit,ageSeconds=status['ageSeconds'],stateAtSample=state,
                dependencyFindings=related, cause='undetermined', nextCheck=check, repair=None)


def verify(inv, incident, latest, unit, now):
    """Re-evaluate only an existing native assertion; no command or effect replay."""
    delta=history.compare(inv,incident,latest)
    require(unit in history.findings(incident) and unit in inv['units'])
    age=now-latest['utc']
    require(age>=0)
    state=latest['units'][unit][0]
    if age>120:
        outcome='stale'
    elif state=='ready':
        outcome='native-ready'
    elif state=='completed':
        outcome='receipt-confirmed'
    elif state in ('running-only','changed','unknown'):
        outcome='inconclusive'
    else:
        outcome='attention'
    return dict(before=delta['before'],after=delta['after'],unit=unit,native=outcome,
                independentWitness='not-checked',closed=False)


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('sample','health','collect','compare','explain','view','verify'))
    parser.add_argument('--since', choices=('1h','24h','7d'),default='24h')
    parser.add_argument('--unit')
    parser.add_argument('--before')
    parser.add_argument('--after')
    args=parser.parse_args()
    require(os.geteuid()==0 and os.path.ismount(SITE))
    inv=json.loads(INVENTORY.read_bytes(),object_pairs_hook=history.unique)
    if args.action=='sample':
        ROOT.mkdir(mode=0o700,exist_ok=True)
        data=sweep(inv)
        history.append(ROOT,inv,data)
        history.publish(METRICS,history.metrics(inv,data),replace_metrics=True)
        return
    now=int(time.time())
    if args.action in ('compare','verify'):
        with history.locked(ROOT):
            selected={p.name.split('-')[1].split('.')[0]:p for p,_ in history.entries(ROOT)}
            before=history.read_record(selected[args.before])
            if args.action=='verify':
                require(args.after is None)
                latest=history.read_record(selected[next(reversed(selected))])
                require_current_boot(latest)
                result=verify(inv,before,latest,args.unit,now)
            else:
                result=history.compare(inv,before,history.read_record(selected[args.after]))
    else:
        data,window=snapshot(inv,ROOT,now,{'1h':3600,'24h':86400,'7d':604800}[args.since])
        if args.action!='collect':
            require_current_boot(data)
        if args.action in ('explain','view'):
            result=explain(inv,data,args.unit,now)
            if args.action=='view':
                result=dict(schema='p0-doctor-view-1',unit=args.unit,evidence=result['evidence'],
                            state=result['stateAtSample'],utc=data['utc'],
                            affectedDependencies=len(result['dependencyFindings']))
        elif args.action=='collect':
            result=dict(latest=data,id=fingerprint(data),window=window)
        else:
            result=summary(inv,data,now)
    print(json.dumps(result,sort_keys=True,indent=2))


def require_current_boot(data):
    require(data['boot']==hashlib.sha256(Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest())
    require(data['tick']<=time.monotonic_ns())


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        sys.exit('Doctor: evidence unavailable, invalid, busy or outside budget')
