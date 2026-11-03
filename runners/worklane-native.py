#!/usr/bin/env python3
"""Invocation-bound native lane operations. Missing semantics stay false, not green.

Only run under the qualified runner with a private rootless store. No ambient
credentials/configuration, automatic effect retry, cleanup sweep, or shell argv.
"""
import sys
if not __debug__:
    raise SystemExit('optimized Python is not supported')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private_json(path):
    p = Path(path)
    meta = p.lstat()
    require(p.is_absolute() and p.resolve() == p, 'JSON path must be absolute and link-free')
    require(stat.S_ISREG(meta.st_mode) and meta.st_mode & 0o077 == 0 and meta.st_size <= 1048576, 'unsafe JSON input')
    return json.loads(p.read_text())


def pinned(path, digest):
    p = Path(path)
    require(p.is_absolute() and not p.is_symlink() and p.is_file(), 'executable/config path must be an absolute regular file')
    require(re.fullmatch('[a-f0-9]{64}', digest or '') is not None, 'missing artifact pin')
    require(hashlib.sha256(p.read_bytes()).hexdigest() == digest, 'artifact pin mismatch')
    return str(p)


class Native:
    def __init__(self, context, execute=subprocess.run):
        self.c = context
        self.execute = execute
        self.worklane = pinned(context['worklane'], context['worklaneSha256'])
        self.podman = pinned(context['podman'], context['podmanSha256'])
        require(Path(self.podman).name == 'podman', 'worklane must resolve the pinned podman')
        storage = pinned(context['storageConfig'], context['storageConfigSha256'])
        roots = {}
        for key in ('home', 'configHome', 'dataHome', 'runtimeDir'):
            p = Path(context[key])
            require(p.is_absolute() and p.resolve() == p and p.is_dir() and p.stat().st_mode & 0o077 == 0, 'private controller roots required')
            roots[key] = str(p)
        self.env = {'PATH': str(Path(self.podman).parent) + os.pathsep + os.defpath,
                    'HOME': roots['home'], 'XDG_CONFIG_HOME': roots['configHome'],
                    'XDG_DATA_HOME': roots['dataHome'], 'XDG_RUNTIME_DIR': roots['runtimeDir'],
                    'CONTAINERS_STORAGE_CONF': storage, 'LANG': 'C.UTF-8'}
        self.commands = []

    def call(self, argv, *, input=None, ok=True):
        self.commands.append(list(argv))
        # Errors never reflect command output: a compromised credential consumer
        # must not smuggle secret-bearing stderr into an acceptance artifact.
        result = self.execute(argv, input=input, capture_output=True, text=True,
                              env=self.env, timeout=90, check=False)
        require(len(result.stdout) <= 1048576, 'native response exceeds limit')
        if ok:
            require(result.returncode == 0, 'native command failed; no retry performed')
        return result

    def wl(self, *argv, ok=True):
        return self.call([self.worklane, '--json', 'lane', *argv], ok=ok)

    def pm(self, *argv, input=None, ok=True):
        return self.call([self.podman, *argv], input=input, ok=ok)

    def lane(self, lane_id):
        require(str(uuid.UUID(lane_id)) == lane_id, 'canonical lane UUID required')
        listed = json.loads(self.wl('list').stdout)
        # Registry entries, not caller-authored container names, resolve targets.
        matches = [entry.get('spec', entry) for entry in listed if entry.get('spec', entry).get('id') == lane_id]
        require(len(matches) == 1, 'selected lane is not unique in private registry')
        lane = matches[0]
        require(lane['host'] == 'local' and lane['profile']['terminal_backend'] == 'tuios-v3'
                and lane['profile']['agent'] == 'pi', 'native v3 lane required')
        require(not lane['profile'].get('mount_codex_credentials', True)
                and not lane['profile'].get('mount_gh_credentials', True), 'ambient credential mounts forbidden')
        details = json.loads(self.pm('inspect', lane['container_name']).stdout)
        require(len(details) == 1, 'ambiguous container')
        container = details[0]
        labels = container['Config']['Labels']
        require(labels.get('io.worklane.id') == lane_id and labels.get('io.worklane.name') == lane['session_name'], 'foreign container')
        binding = self.c['laneBindings'][lane_id]
        require(re.fullmatch(r'sha256:[a-f0-9]{64}', binding['imageId']) is not None
                and container['Image'] == binding['imageId'], 'container image differs from candidate binding')
        require(re.fullmatch(r'[a-f0-9]{64}', binding['configSha256']) is not None
                and labels.get('io.worklane.config-sha256') == binding['configSha256'], 'container config differs from candidate binding')
        require(re.search(r'@sha256:[a-f0-9]{64}$', lane['profile']['image']) is not None
                and Path(lane['project_path']).resolve() == Path(binding['projectPath']).resolve(), 'unpinned image or foreign workspace binding')
        return lane, container

    def rootless(self):
        info = json.loads(self.pm('info', '--format', 'json').stdout)
        require(info['host']['security']['rootless'] is True, 'rootful store refused')
        require(Path(info['store']['graphRoot']).resolve() == Path(self.c['graphRoot']).resolve()
                and Path(info['store']['runRoot']).resolve() == Path(self.c['runRoot']).resolve(), 'foreign rootless store')

    def exec(self, lane, script, *args, user='dev', input=None, ok=True):
        return self.pm('exec', '-i', '--user', user, lane['container_name'], 'python3', '-c', script, *args, input=input, ok=ok)

    def tuios(self, lane, *args, ok=True):
        return self.pm('exec', '--user', 'dev', '--env', 'XDG_RUNTIME_DIR=/run/user/1000',
                       lane['container_name'], 'tuios', *args, ok=ok)


READ = "import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())"
WRITE = "import os,sys; f=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600); os.write(f,sys.stdin.buffer.read()); os.fsync(f); os.close(f)"
DENIED = """import os,sys
try:
    fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW)
except PermissionError:
    print('permission-denied')
else:
    os.close(fd)
    raise SystemExit('unexpected access')
"""


def exercise(native, request):
    invocation = request['invocation']
    phase = invocation['binding']['phase']
    require(phase in ('INSTALL', 'RESTORE'), 'unknown phase')
    native.rootless()
    lane, container = native.lane(native.c['laneId'])
    foreign, foreign_container = native.lane(native.c['foreignLaneId'])
    require(lane['id'] != foreign['id'] and lane['project_path'] != foreign['project_path'], 'workspace isolation requires distinct lanes')
    require(container['State']['Running'] is True and foreign_container['State']['Running'] is True, 'owned fixture lanes must be running')
    mounts = container['Mounts']
    require(any(m['Destination'] == '/home/dev' and Path(m['Source']).resolve() == Path(lane['project_path']).resolve() for m in mounts), 'workspace bind mismatch')
    require(not any(Path(m.get('Source', '/')).resolve() == Path(foreign['project_path']).resolve() for m in mounts), 'foreign workspace mounted')
    if phase == 'INSTALL':
        require(request.get('sourceOracle') is None, 'install cannot take a source oracle')
        name = '.p0v3-native-' + uuid.uuid4().hex
        content = ('synthetic-worklane-' + uuid.uuid4().hex).encode()
        oracle = {'fixture': name, 'sha256': hashlib.sha256(content).hexdigest(), 'laneId': lane['id']}
        native.exec(lane, WRITE, '/home/dev/' + name, input=content.decode())
    else:
        oracle = request['sourceOracle']
        require(oracle['laneId'] == lane['id'] and re.fullmatch(r'\.p0v3-native-[a-f0-9]{32}', oracle['fixture']), 'foreign restore oracle')
    file = '/home/dev/' + oracle['fixture']
    require(native.exec(lane, READ, file).stdout.strip() == oracle['sha256'], 'original workspace bytes differ')
    denial = native.exec(lane, DENIED, file, user='65534').stdout.strip()
    require(denial == 'permission-denied', 'workspace denial was not verified')
    absent = native.exec(foreign, "import os,sys; print('absent' if not os.path.lexists(sys.argv[1]) else 'present')", file).stdout.strip()
    require(absent == 'absent', 'workspace leaked into foreign lane')
    actual = {'rootless-store-binding': True, 'isolated-workspace': True, 'authorization-denial': True}
    if phase == 'RESTORE':
        actual['source-oracle-readback'] = True
    if 'lane-lifecycle' in invocation['requiredAssertions']:
        native.wl('stop', lane['id'])
        stopped = json.loads(native.pm('inspect', lane['container_name']).stdout)[0]
        require(stopped['State']['Running'] is False, 'lane stop did not quiesce the selected container')
        native.wl('start', lane['id'])  # one attempt only; restored-Pi refusal is a real failure
        require(native.exec(lane, READ, file).stdout.strip() == oracle['sha256'], 'workspace changed across restart')
        actual['lane-lifecycle'] = True
    if 'retirement' in invocation['requiredAssertions']:
        retirement, _ = native.lane(native.c['retirementLaneId'])
        require(retirement['id'] not in (lane['id'], foreign['id'])
                and retirement['project_path'] not in (lane['project_path'], foreign['project_path']), 'retirement target overlaps fixture lane')
        native.wl('delete', retirement['id'])
        require(native.pm('container', 'exists', retirement['container_name'], ok=False).returncode == 1, 'retired container still exists or readback failed')
        remaining = json.loads(native.wl('list').stdout)
        require(not any(x.get('spec', x).get('id') == retirement['id'] for x in remaining), 'retired lane remains registered')
        require(Path(retirement['project_path']).is_dir(), 'retirement deleted persistent home')
        actual['retirement'] = True
    # Restore isolation and initializer retirement require controller evidence,
    # not a copied oracle or healthy container. They deliberately stay false.
    return actual, oracle


def finish(request, result_path, actual, oracle):
    invocation = request['invocation']
    required = invocation['requiredAssertions']
    require(required and len(required) == len(set(required)), 'invalid assertion set')
    assertions = {name: actual.get(name) is True for name in required}
    artifact = Path(request['artifactDirectory']) / ('managed-lane-' + uuid.uuid4().hex + '.json')
    require(artifact.parent.is_dir() and artifact.parent.resolve() == artifact.parent
            and artifact.parent.stat().st_mode & 0o077 == 0, 'invalid artifact directory')
    result_parent = Path(result_path).parent
    require(result_parent.is_dir() and result_parent.resolve() == result_parent
            and result_parent.stat().st_mode & 0o077 == 0, 'invalid result directory')
    evidence = {'invocationId': invocation['invocationId'], 'assertions': assertions, 'oracle': oracle}
    payload = (json.dumps(evidence, sort_keys=True) + '\n').encode()
    fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(payload); out.flush(); os.fsync(out.fileno())
    result = {'schemaVersion': 1, **evidence, 'artifacts': {artifact.name: hashlib.sha256(payload).hexdigest()}}
    fd = os.open(result_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(result, out); out.flush(); os.fsync(out.fileno())
    return 0 if all(assertions.values()) else 1


def main(target='worklane', exercise_fn=exercise):
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    request = private_json(args.request)
    require(request['schemaVersion'] == 1 and request['invocation']['serviceId'] == target
            and request['invocation']['surface'] == 'HEADLESS', 'wrong adapter target/surface/schema')
    actual, oracle = exercise_fn(Native(request['context']), request)
    return finish(request, args.result, actual, oracle)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        raise SystemExit('managed-lane native operation failed; effects may be uncertain; no automatic retry')
