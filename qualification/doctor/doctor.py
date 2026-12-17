"""Offline Doctor PoC. Never dispatch a command from an incident record."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grafana_rules import RULES


def require(ok):
    if not ok:
        raise ValueError('invalid or incompatible evidence')


def unique(items):
    data = dict(items)
    require(len(data) == len(items))
    return data


def load(path):
    with path.open('rb') as stream:
        raw = stream.read(16385)
    require(len(raw) <= 16384)
    data = json.loads(raw, object_pairs_hook=unique)
    require(type(data) is dict)
    return data


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def pin(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)


def timestamp(value):
    require(type(value) is str and re.fullmatch(r'[0-9T:-]{19}\+00:00', value))
    result = dt.datetime.fromisoformat(value)
    require(result.isoformat() == value)
    return result


def expected(bundle, app):
    """Use a trusted compiled bundle, not the image reported by the guest."""
    unit = RULES[app].unit
    services = (bundle/'services.list').read_text().splitlines()
    initializers = {line.split('\t')[0].removesuffix('.service') for line in
                    (bundle/'initializers.tsv').read_text().splitlines()}
    require(services.count(unit+'.service') == 1 and unit not in initializers)
    lines = (bundle/'units'/(unit+'.container')).read_text().splitlines()
    image, = [line[6:] for line in lines if line.startswith('Image=')]
    require(pin(image) and (bundle/'images.tsv').read_text().splitlines().count(app+'.oci\t'+image) == 1)
    deps = sorted(line[9:] for line in lines if line.startswith('Requires='))
    require(deps and all(dep in services for dep in deps))
    require(RULES[app].database_unit in deps)
    return {'unit': unit, 'image': image, 'requires': deps}


def validate(record):
    require(set(record) == {'version','app','release','expected','observed','witness','id'})
    require(type(record['version']) is int and record['version'] == 1 and pin(record['release']))
    require(record['app'] in RULES)
    rules = RULES[record['app']]
    spec, obs = record['expected'], record['observed']
    require(type(spec) is dict and set(spec) == {'unit','image','requires'})
    require(spec['unit'] == rules.unit and pin(spec['image']))
    deps = spec['requires']
    require(type(deps) is list and 0 < len(deps) <= 64 and deps == sorted(set(deps)))
    require(all(re.fullmatch(r'p0v3-vm-[a-z0-9-]{1,80}\.service', d) for d in deps))
    require(rules.database_unit in deps)
    require(type(obs) is dict and set(obs) == {'tick','utc','boot','image'} | rules.fields.keys())
    timestamp(obs['utc'])
    require(type(obs['tick']) is int and 0 < obs['tick'] < 2**63 and pin(obs['boot']))
    require(obs['image'] == 'unknown' or pin(obs['image']))
    for key, choices in rules.fields.items():
        require(obs[key] in choices)
    require(record['witness'] in rules.witnesses)
    require(record['id'] == digest({k:v for k,v in record.items() if k != 'id'}))
    return record


def collect(app, release, spec, observation, witness='not-run'):
    data = dict(version=1, app=app, release=release, expected=spec, observed=observation, witness=witness)
    return validate(dict(data, id=digest(data)))


def cpu_pressure(throttled_periods):
    """A scoped delta is evidence about that cgroup only, not the cause of an outage."""
    require(type(throttled_periods) is int and 0 <= throttled_periods < 10**8)
    return dict(finding='cpu-throttled' if throttled_periods else 'no-throttling-observed',
                fields=['cpu.stat:nr_throttled'], scope='sampled-cgroup', repair=None)


def explain(record, at):
    validate(record)
    obs = record['observed']
    age = (timestamp(at) - timestamp(obs['utc'])).total_seconds()
    require(age >= 0)
    if age > 120:
        outcome = ('stale', ['utc'], 'Collect a fresh sample; do not infer an outage.')
    elif obs['image'] not in ('unknown', record['expected']['image']):
        outcome = ('image-mismatch', ['image'], 'Verify installed release and container identity before diagnosis.')
    else:
        outcome = RULES[record['app']].diagnose(obs, record['witness'])
    finding, keys, check = outcome
    return dict(evidence=record['id'], ageSeconds=int(age), finding=finding, fields=keys,
                nextCheck=check, journey=record['witness'], repair=None)


def compare(before, after):
    validate(before)
    validate(after)
    for field in ('app','version','expected','release'):
        require(before[field] == after[field])
    a, b = before['observed'], after['observed']
    require(a['boot'] == b['boot'] and a['tick'] < b['tick'] and timestamp(a['utc']) <= timestamp(b['utc']))
    changes = {k:[a[k], b[k]] for k in a if k not in ('tick','utc') and a[k] != b[k]}
    if before['witness'] != after['witness']:
        changes['witness'] = [before['witness'], after['witness']]
    return dict(before=before['id'], after=after['id'], changes=changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    ingest = commands.add_parser('collect', help='normalize a private guest observation, offline')
    ingest.add_argument('app', choices=RULES)
    ingest.add_argument('--bundle', type=Path, required=True)
    ingest.add_argument('--release', required=True)
    ingest.add_argument('--sample', type=Path, required=True)
    ingest.add_argument('--witness', default='not-run', help='independently observed journey outcome')
    diff = commands.add_parser('compare')
    diff.add_argument('before', type=Path)
    diff.add_argument('after', type=Path)
    diagnose = commands.add_parser('explain')
    diagnose.add_argument('record', type=Path)
    diagnose.add_argument('--at', help='explicit UTC replay time; defaults to now')
    args = parser.parse_args()
    if args.command == 'collect':
        result = collect(args.app, args.release, expected(args.bundle, args.app), load(args.sample), args.witness)
    elif args.command == 'compare':
        result = compare(load(args.before), load(args.after))
    else:
        result = explain(load(args.record), args.at or dt.datetime.now(dt.UTC).isoformat(timespec='seconds'))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (KeyError, ValueError, TypeError, OSError, RecursionError, OverflowError):
        sys.exit('doctor: invalid, unavailable or incompatible evidence')
