"""Export bounded facts from a trusted, final compiled Services bundle, never secrets."""
import argparse
import collections
import hashlib
import json
import re
from pathlib import Path

NAME = r'[a-z][a-z0-9-]{0,63}'
UNIT = 'p0v3-vm-' + NAME
PIN = r'[a-f0-9]{64}'


def require(condition):
    if not condition:
        raise ValueError('invalid Doctor inventory')


def checked(pattern, text):
    require(isinstance(text, str) and re.fullmatch(pattern, text))
    return text


def read(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 1048576)
    return path.read_text(encoding='utf8')


def table(path, pattern, values):
    result = {}
    for line in read(path).splitlines():
        key, *cells = line.split('\t')
        require(key not in result and len(cells) == len(values))
        result[checked(pattern, key)] = [checked(p, v) for p, v in zip(values, cells)]
    return result


def describe(path, unit, images, services, initializers, volumes):
    fields = collections.defaultdict(list)
    for line in read(path).splitlines():
        key, sep, value = line.partition('=')
        if sep:
            fields[key].append(value)
    require(fields['ContainerName'] == [unit])
    image, = fields['Image']
    require(image in images)
    args, = fields['PodmanArgs']
    limits = re.match(r'--memory=([1-9][0-9]{0,5})m --pids-limit=([1-9][0-9]{0,5}) ', args)
    require(limits and args.count('--memory=') == args.count('--pids-limit=') == 1)
    persistent = set()
    for mount in fields['Volume']:
        if mount.startswith('/var/lib/p0/volumes/'):
            volume = mount.split(':')[0].split('/')[5]
            require(volume in volumes)
            persistent.add(volume)
    required = sorted(checked(UNIT+r'\.service', dep)[:-8] for dep in fields['Requires'])
    require(set(required) <= services and unit not in required)
    after = sorted(checked(UNIT+r'\.service', dep)[:-8] for dep in fields['After'])
    post, = fields['ExecStartPost']
    spec = dict(image=image, requires=required, after=after, volumes=sorted(persistent),
                memoryMiB=int(limits[1]), pidsLimit=int(limits[2]))
    if unit in initializers:
        identity, = initializers[unit]
        require(post == f'/usr/libexec/p0/initializer complete {unit} {identity}')
        return dict(spec, lifecycle='initializer', receipt=identity)
    prefix = f'/usr/libexec/p0/guest-ready {unit} '
    require(post.startswith(prefix) and not fields['ExecCondition'])
    probe = post[len(prefix):]
    if probe.startswith('"exec" '):
        # Never turn an installation-time command into a periodic probe.
        return dict(spec, lifecycle='daemon', readiness='exec')
    match = re.fullmatch(r'"http" "([1-9][0-9]{0,4})" "(/[a-zA-Z0-9./_-]{0,80})"', probe)
    require(match and int(match[1]) <= 65535)
    return dict(spec, lifecycle='daemon', readiness='http', port=int(match[1]), path=match[2])


# Fixed protocol endpoints only. A shared network without a declared
# dependency, or ordering without connectivity, never creates a probe.
PORTS={'postgres':5432,'mariadb':3306,'memcached':11211,'valkey':6379,
       'prometheus':9090,'node-exporter':9100}


def paths(units,specs):
    networks={}
    for name,spec in specs.items():
        if spec['lifecycle']!='daemon':
            continue
        networks[name]={checked(r'p0v3-vm-net-[a-z0-9-]{1,64}\.network',line[8:].partition(':')[0])[:-8]
                        for line in read(units/(name+'.container')).splitlines() if line.startswith('Network=')}
    result={}
    for name in sorted(networks):
        for provider in specs[name]['requires']:
            port=PORTS.get(provider.removeprefix('p0v3-vm-'))
            if port and provider in networks:
                common=networks[name]&networks[provider]
                if len(common)==1:
                    network,=common
                    result[name+':'+provider]=dict(consumer=name,provider=provider,network=network,port=port)
    require(len(result)<=48)
    return result


def export(bundle,*,schema=2):
    units = bundle/'units'
    require(units.is_dir() and not units.is_symlink())
    images = table(bundle/'images.tsv', NAME+r'\.oci', [PIN])
    by_image = {value[0]: name[:-4] for name, value in images.items()}
    require(len(by_image) == len(images))
    volumes = table(bundle/'volumes.tsv', NAME, [r'\d{1,9}',r'\d{1,9}'])
    initializers = table(bundle/'initializers.tsv', UNIT, [PIN])
    services = {name[:-8] for name in table(bundle/'services.list', UNIT+r'\.service', [])}
    require(services and set(initializers) <= services and len(services) <= 512)
    require(services == {p.stem for p in units.glob('*.container')})
    specs = {name:describe(units/(name+'.container'), name, by_image, services, initializers, volumes)
             for name in sorted(services)}
    jobs = {}
    require(not (bundle/'tasks').is_symlink())
    for path in sorted((bundle/'tasks').glob('*.json')):
        task = json.loads(read(path))
        name = checked(NAME, task['id'])
        require(path.stem == name and task['lifecycle'] == 'manual' and task['repositoryVolume'] in volumes)
        require(by_image[task['imageConfigId']] == task['artifact'])
        jobs[name] = dict(image=task['imageConfigId'], volume=task['repositoryVolume'], lifecycle='manual')
    require({row['image'] for row in [*specs.values(), *jobs.values()]} == set(by_image))
    require(type(schema) is int and schema in (1,2))
    result=dict(schema=schema, units=specs, jobs=jobs, volumes=sorted(volumes), images=by_image)
    if schema==2:
        result['paths']=paths(units,specs)
    return result


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode('ascii')


def fingerprint(data):
    return hashlib.sha256(encode(data)).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    inventory = export(args.bundle)
    with args.output.open('xb') as stream:
        stream.write(encode(inventory))
    print(fingerprint(inventory))
