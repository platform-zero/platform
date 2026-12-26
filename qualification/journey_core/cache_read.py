"""Private Podman checks for the scheduled and controlled assurance clients."""
import json
from pathlib import Path
import re
import subprocess

NAME = 'p0v3-vm-memcached'
NETWORK = 'p0v3-vm-net-'


def query(*args):
    import provider_guard
    return subprocess.run(['podman',*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,check=True,timeout=provider_guard.bound(6)).stdout


def private_container(images,artifact,name,expected):
    # Only public identity and network fields. Never export a container's env.
    image, = [line.split('\t')[1] for line in images.read_text().splitlines()
              if re.fullmatch(re.escape(artifact)+r'\t[a-f0-9]{64}',line)]
    result=query('inspect','--type','container','--format',
                 '{{.Id}} {{.Image}} {{.State.Running}} {{json .NetworkSettings.Networks}}',name)
    cid,actual,running,networks=result.decode().split(' ',3)
    if (not re.fullmatch('[a-f0-9]{64}',cid) or actual!=image or running!='true' or
            set(json.loads(networks))!=expected or query('port',cid).strip()):
        raise PermissionError('unexpected service or exposure')
    for net in sorted(expected):
        if query('network','inspect','--format','{{.Internal}}',net)!=b'true\n':
            raise PermissionError('service network is not internal')
    return cid


def isolated():
    # Project no container environment, only the identity and network bindings.
    raw = query('inspect','--type','container','--format',
                '{{.Id}} {{json .NetworkSettings.Networks}}',NAME)
    cid, networks = raw.split(b' ',1)
    if not re.fullmatch(b'[a-f0-9]{64}',cid) or query('port',NAME).strip():
        raise RuntimeError('unexpected cache exposure')
    expected = {NETWORK+'memcached-private'}
    if Path('/etc/containers/systemd/p0v3-vm-sogod.container').is_file():
        expected.add(NETWORK+'sogo-cache')
    if set(json.loads(networks))!=expected:
        raise RuntimeError('unexpected cache attachments')
    for name in sorted(expected):
        if query('network','inspect','--format','{{.Internal}}',name)!=b'true\n':
            raise RuntimeError('cache network not internal')
    return cid.decode('ascii')
