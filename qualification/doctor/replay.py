"""Replay a pinned, sanitized VM run. No VM, credentials, network or model."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import doctor

TRIAL = HERE/'grafana-trial.json'
PIN = '5f35606c044ff4994a302308b0b18d667517fa04b2dc3437490014903b500433'


def replay():
    raw = TRIAL.read_bytes()
    doctor.require(hashlib.sha256(raw).hexdigest() == PIN)
    data = json.loads(raw, object_pairs_hook=doctor.unique)
    records = {}
    for name, sample in data['observations'].items():
        records[name] = doctor.collect('grafana', data['release'], data['expected'], sample,
                                       data['browser'].get(name, 'not-run'))
    return records, data['fixtureCpuThrottles']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='new directory for normalized snapshots')
    args = parser.parse_args()
    records, events = replay()
    if args.output:
        args.output.mkdir(mode=0o700)
    first = records['baseline']
    previous = None
    for name, record in records.items():
        if previous:
            doctor.compare(previous, record)
        previous = record
        obs = record['observed']
        result = doctor.explain(record, obs['utc'])
        print(f"{name:14} {obs['utc'][11:19]} {obs['postgres_tcp']:10} {obs['http']:9} "
              f"{result['finding']:24} {result['journey']} [{record['id'][:12]}]")
        if args.output:
            with (args.output/(name+'.json')).open('x') as out:
                json.dump(record, out, sort_keys=True, indent=2)
                out.write('\n')
    print('Separate fixture cgroup:', doctor.cpu_pressure(events)['finding'], events, 'throttled periods')
    print('Final vs baseline:', json.dumps(doctor.compare(first, previous)['changes'], sort_keys=True))


if __name__ == '__main__':
    main()
