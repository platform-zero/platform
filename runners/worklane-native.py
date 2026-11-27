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
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
            and meta.st_nlink == 1 and meta.st_mode & 0o077 == 0 and meta.st_size <= 1048576, 'unsafe JSON input')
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
        # The sealed native managed manifest selects an imported OCI image ID,
        # not a repository@digest spelling. Bind registry, container and context
        # to the SAME exact ID; never accept a different tag or digest alias.
        require(lane['profile']['image'] == binding['imageId'] and
                Path(lane['project_path']).resolve() == Path(binding['projectPath']).resolve(),
                'unpinned image or foreign workspace binding')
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


def restore_receipt(native, request, source_oracle):
    """A bound controller import/start receipt, never a caller assertion or a healthy-container shortcut."""
    context = request['context']
    path = pinned(context['managedRestoreStartupReceiptPath'], context['managedRestoreStartupReceiptSha256'])
    receipt = private_json(path)
    binding = request['invocation']['binding']
    original = private_json(context['sourceObservation'])
    require(receipt['sourceGeneration'] != receipt['targetGeneration'] == binding['generationId']
            and receipt['sourceGeneration'] == original['generationId'], 'foreign managed restore generation')
    require(receipt['sourceLaneId'] != receipt['targetLaneId'] == native.c['laneId']
            and receipt['sourceLaneId'] == source_oracle['laneId'], 'restored identity reused source lane')
    for key in ('sourceCaptureSha256', 'oracleSha256', 'importIntentSha256', 'importResultSha256',
                'startIntentSha256', 'startResultSha256', 'sourceManifestSha256', 'targetManifestSha256'):
        require(re.fullmatch('[a-f0-9]{64}', receipt[key]), 'missing bound managed recovery digest: ' + key)
    require(receipt['sourceManifestSha256'] != receipt['targetManifestSha256'],
            'restored lane adopted the original authority manifest')
    # The native selected registry and pinned manifest must independently match the imported target.
    # Both lane-facing cases need owner-derived source and target homes.
    # Preserve Pi's separate credential and attempt-proof contract below.
    if request['invocation']['serviceId'] in ('worklane', 'tuios'):
        source_proof = protected_source_lane(request, receipt)
        source_home = Path(source_proof['sourceManagedHome'])
        target_home = Path(source_proof['targetManagedHome'])
    else:
        source_home = Path(context['sourceManagedHome']).resolve()
        target_home = Path(context['targetManagedHome']).resolve()
    lane, _ = native.lane(receipt['targetLaneId'])
    target_manifest = target_home / '.worklane' / 'lane.toml'
    require(Path(lane['project_path']).resolve() == target_home and
            not overlapping_homes(source_home, target_home) and target_manifest.resolve() == target_manifest
            and target_manifest.is_file(), 'foreign restored lane home')
    require(hashlib.sha256(target_manifest.read_bytes()).hexdigest() == receipt['targetManifestSha256'],
            'target native identity manifest differs from bound recovery result')
    if request['invocation']['serviceId'] == 'pi':
        attempt_path = Path(context['sourceInvocation']).parent / 'pi-original-tool-attempt.result.json'
        original_attempt = private_json(attempt_path)
        require(hashlib.sha256(attempt_path.read_bytes()).hexdigest() == receipt['originalAttemptSha256'] and
                original_attempt['nativeAttemptVerified'] is True and
                original_attempt['resultAcknowledged'] is False and
                original_attempt['uncertainToolCalls'] == source_oracle['uncertainToolCalls'] ==
                    receipt['uncertainToolCalls'] and
                original_attempt['uncertainHistorySha256'] == source_oracle['uncertainHistorySha256'] and
                receipt['sourcePiOracleSha256'] == hashlib.sha256(
                    Path(context['sourceInvocation']).parent.joinpath('oracle.json').read_bytes()).hexdigest() and
                receipt['sourcePiWindowId'] == source_oracle['hookWindowId'],
                'Original Pi uncertain native effect not bound to completed INSTALL')
        target_readback = (Path(context['managedRestoreStartupReceiptPath']).parent /
                           'managed-restore-target-pi-window.observation.json')
        native_readback = private_json(target_readback)
        require(hashlib.sha256(target_readback.read_bytes()).hexdigest() ==
                    receipt['targetPiReadbackSha256'] and
                native_readback['proof']['window_id'] == receipt['targetPiWindowId'] and
                native_readback['lane_id'] == lane['id'],
                'Target Pi window lacks native owner readback')
    return receipt


def saved_restore_record(request, name, pin_key):
    root = Path(request['artifactDirectory']) / 'owner-proofs'
    path = root / ('managed-saved-restore.' + name + '.json')
    require(root.is_absolute() and root.resolve() == root and path.resolve() == path,
            'saved-only record must be projected into this exact owned case')
    digest = request['context'][pin_key]
    return private_json(pinned(path, digest)), digest


def saved_restore_readback(native, request, lane, container):
    """Check the distinct owner-held startup receipt and reread the inert pane, never Pi OPEN."""
    context = request['context']
    inv = request['invocation']
    binding = inv['binding']
    source_oracle = request['sourceOracle']
    require(binding['phase'] == 'RESTORE' and inv['serviceId'] in ('worklane', 'tuios'),
            'saved-only readback is limited to Worklane/TUIOS RESTORE')
    intent, intent_sha = saved_restore_record(request, 'intent', 'managedSavedRestoreIntentSha256')
    cold, cold_sha = saved_restore_record(request, 'cold.result', 'managedSavedRestoreColdSha256')
    result, _ = saved_restore_record(request, 'result', 'managedSavedRestoreResultSha256')
    isolated_path = Path(request['artifactDirectory']) / 'owner-proofs' / 'target-isolation.json'
    require(isolated_path.resolve() == isolated_path, 'foreign target isolation path')
    isolation = private_json(pinned(isolated_path, context['targetIsolationProofSha256']))
    require(intent['protocol'] == 'managed-saved-restore-v1' and intent['source']['id'] != intent['target']['id']
            == binding['generationId'] == isolation['targetGeneration']
            and intent['source']['id'] == isolation['sourceGeneration']
            and intent['sourceStoppedProofSha256'] == isolation['sourceStoppedProofSha256']
            and isolation['targetIngressAbsent'] is True, 'saved restore lacks owner-held source isolation')
    for obj, keys in ((intent, ('quiescenceSha256', 'sourceStoppedProofSha256', 'sourceOwnerRecordSha256', 'importResultSha256',
                                'originalOracleSha256', 'sourceStateSha256', 'targetStateSha256', 'worklaneSha256')),
                      (intent['source'], ('bundleSha256',)), (intent['target'], ('bundleSha256',))):
        require(all(re.fullmatch(r'[a-f0-9]{64}', obj[key]) for key in keys), 'invalid saved restore pin')
    cid = container['Id']
    config_sha = container['Config']['Labels']['io.worklane.config-sha256']
    require(re.fullmatch(r'[a-f0-9]{64}', cid) and re.fullmatch(r'[a-f0-9]{64}', config_sha)
            and re.fullmatch(r'[a-f0-9]{64}', intent['sourceContainerId']) and cid != intent['sourceContainerId']
            and cold == {'intentSha256': intent_sha, 'targetContainerId': cid, 'targetConfigSha256': config_sha}
            and result['targetContainerId'] == cid and result['intentSha256'] == intent_sha
            and result['coldResultSha256'] == cold_sha and container['State']['Running'] is True
            and container['HostConfig']['NetworkMode'] == 'none'
            and container['Config']['Labels'].get('io.worklane.saved-restore') == '1',
            'saved restore did not select the exact separate running container')
    source_home, target_home = (Path(intent[key]) for key in ('sourceManagedHome', 'targetManagedHome'))
    require(source_home.is_absolute() and source_home.resolve() == source_home and target_home.is_absolute()
            and target_home.resolve() == target_home and not overlapping_homes(source_home, target_home)
            and Path(lane['project_path']).resolve() == target_home and owns_workspace(lane, container)
            and not mounts_home(container, source_home)
            and sorted((m['Destination'], m['Source']) for m in container['Mounts']) ==
                [('/home/dev', str(target_home)), ('/tmp', str(target_home / '.tmp'))]
            and intent['sourceContainerId'] == source_oracle['containerId']
            and intent['sourceLaneId'] == source_oracle['laneId'] != lane['id'] == intent['targetLaneId']
            and intent['sourceSession'] == source_oracle['session'] != lane['session_name'] == intent['targetSession']
            and intent['worklaneSha256'] == native.c['worklaneSha256'], 'foreign saved restore home, lane or executable')
    target_manifest = target_home / '.worklane' / 'lane.toml'
    require(target_manifest.resolve() == target_manifest, 'foreign saved restore manifest path')
    pinned(target_manifest, intent['targetManifestSha256'])
    # Compare the exact original case oracle bytes selected by the owner, not a rebuilt JSON object.
    oracle_path = Path(context['sourceInvocation']).parent / 'oracle.json'
    install_pin = intent[('worklaneInstallOracleSha256' if inv['serviceId'] == 'worklane' else 'tuiosInstallOracleSha256')]
    require(private_json(pinned(oracle_path, install_pin)) == source_oracle, 'foreign original INSTALL oracle')
    if inv['serviceId'] == 'worklane':
        require(source_oracle['windowIds'] == intent['windowIds'], 'saved windows differ from original oracle')
    else:
        require(source_oracle['windowId'] == intent['windowId'] and
                source_oracle['savedAgentSessionId'] == intent['savedAgentSessionId'] and
                source_oracle['managedName'] == 'worklane-pi', 'saved window differs from original oracle')
    observed = json.loads(native.wl('tuios-inspect-saved', lane['id']).stdout)
    require(observed == result['pane'] == {'lane_id': lane['id'], 'session': lane['session_name'],
                'window_id': intent['windowId'], 'agent_session_id': intent['savedAgentSessionId'],
                'observation_only': True, 'process_state': 'saved-shell-not-live-agent'}
            and window_ids(native, lane) == intent['windowIds'], 'original inert pane or windows changed')
    return intent


def saved_auxiliary(native, request, intent):
    """Foreign/retirement/live-Pi fixtures never share the saved target registry or store."""
    bound, _ = saved_restore_record(request, 'auxiliary', 'managedSavedRestoreAuxiliarySha256')
    require(set(bound) == {'intentSha256', 'nativeContext'} and
            bound['intentSha256'] == request['context']['managedSavedRestoreIntentSha256'],
            'auxiliary fixtures belong to a foreign restore intent')
    context = bound['nativeContext']
    keys = ('home', 'configHome', 'dataHome', 'runtimeDir', 'graphRoot', 'runRoot')
    protected = [native.c[key] for key in keys] + [intent['sourceManagedHome'], intent['targetManagedHome']]
    for home, generation in ((intent['sourceManagedHome'], intent['source']),
                             (intent['targetManagedHome'], intent['target'])):
        generation_root = Path(home).parent.parent
        require(generation_root.name == generation['id'], 'saved fixture home is not generation-local')
        protected.append(generation_root)
    require(all(not overlapping_homes(context[key], root) for key in keys for root in protected),
            'auxiliary roots overlap saved fixture')
    auxiliary = Native(context, execute=native.execute)
    auxiliary.rootless()
    return auxiliary


def require_saved_auxiliary(lane, container, intent, target_container):
    require(lane['id'] not in (intent['sourceLaneId'], intent['targetLaneId']) and
            lane['session_name'] not in (intent['sourceSession'], intent['targetSession']) and
            re.fullmatch(r'[a-f0-9]{64}', container['Id']) and
            container['Id'] not in (intent['sourceContainerId'], target_container['Id']) and owns_workspace(lane, container) and
            all(not overlapping_homes(lane['project_path'], intent[home]) and not mounts_home(container, intent[home])
                for home in ('sourceManagedHome', 'targetManagedHome')), 'auxiliary fixture overlaps saved capture')


def protected_source_lane(request, receipt):
    """C1-issued source identity, never resolved through the target Worklane registry.

    Absence is a refusal until the source-selected owner can prove the stopped
    original container. The case context alone is not a source identity proof.
    """
    context = request['context']
    root = Path(request['artifactDirectory'])
    proof_path = root / 'owner-proofs' / 'managed-source-lane.json'
    require(proof_path.is_absolute() and proof_path.resolve() == proof_path and
            Path(context['managedSourceLaneProofFile']) == proof_path,
            'managed source proof must be issued in this exact owned case')
    proof = private_json(pinned(proof_path, context['managedSourceLaneProofSha256']))
    required = {'schemaVersion', 'sourceGeneration', 'targetGeneration', 'sourceLaneId', 'sourceSession',
                'sourceContainerName', 'sourceManagedHome', 'sourceManifestSha256', 'sourceCaptureOracleSha256',
                'sourceWorkspaceArchiveSha256', 'sourceStoppedProofSha256', 'targetLaneId', 'targetManagedHome',
                'targetSession', 'targetManifestSha256', 'managedRestoreStartupReceiptSha256'}
    require(set(proof) == required and type(proof['schemaVersion']) is int and
            proof['schemaVersion'] == 2 and
            all(proof[key] == receipt[key] for key in
                ('sourceGeneration', 'targetGeneration', 'sourceLaneId', 'targetLaneId',
                 'sourceManifestSha256', 'targetManifestSha256')) and
            proof['managedRestoreStartupReceiptSha256'] == context['managedRestoreStartupReceiptSha256'] and
            proof['sourceCaptureOracleSha256'] == receipt['sourceCaptureSha256'] == receipt['oracleSha256'] and
            re.fullmatch(r'[a-f0-9]{64}', proof['sourceWorkspaceArchiveSha256']) and
            proof['sourceSession'] != proof['targetSession'] and all(
                re.fullmatch(r'[a-z][a-z0-9-]{0,40}', proof[key]) for key in ('sourceSession', 'targetSession')) and
            proof['sourceContainerName'] == f"worklane-{proof['sourceSession']}-{proof['sourceLaneId']}" and
            re.fullmatch(r'[a-zA-Z0-9_.-]{1,160}', proof['sourceContainerName']) and
            Path(proof['sourceManagedHome']).is_absolute() and
            Path(proof['sourceManagedHome']).resolve() == Path(proof['sourceManagedHome']) and
            Path(proof['targetManagedHome']).is_absolute() and
            Path(proof['targetManagedHome']).resolve() == Path(proof['targetManagedHome']) and
            not overlapping_homes(proof['sourceManagedHome'], proof['targetManagedHome']),
            'managed source identity not bound to owner-selected original and target')
    isolation = root / 'owner-proofs' / 'target-isolation.json'
    require(isolation.is_absolute() and isolation.resolve() == isolation,
            'managed isolation proof must be issued in this exact owned case')
    isolated = private_json(pinned(isolation, context['targetIsolationProofSha256']))
    require(re.fullmatch(r'[a-f0-9]{64}', proof['sourceStoppedProofSha256']) and
            all(isolated.get(key) == proof[key] for key in
                ('sourceStoppedProofSha256', 'sourceGeneration', 'targetGeneration')) and
            isolated.get('targetIngressAbsent') is True,
            'managed source not bound to stopped original isolation proof')
    return proof


def require_original_session(source, target, proof):
    # The retained oracle names the captured session; the actual reader scopes
    # observations to the distinct projected target session. Neither substitutes
    # for the other or permits adopting source registry/process authority.
    require(source['laneId'] == proof['sourceLaneId'] and source['session'] == proof['sourceSession']
            and target['id'] == proof['targetLaneId'] and target['session_name'] == proof['targetSession']
            and Path(target['project_path']).resolve() == Path(proof['targetManagedHome']),
            'original captured session or selected target session/project differs')


def session_windows(native, lane):
    session = lane['session_name']
    reply = json.loads(native.tuios(lane, 'list-agents', '-s', session, '--all', '--json').stdout)
    require(reply.get('success') is True and reply.get('session') == session
            and isinstance(reply.get('agents'), list), 'native session/window list mismatch')
    windows = reply['agents']
    require(windows and all(w.get('session') == session and isinstance(w.get('window_id'), str)
                           and w['window_id'] for w in windows), 'missing or foreign native windows')
    require(len({w['window_id'] for w in windows}) == len(windows), 'duplicate native window ID')
    return windows


def window_ids(native, lane):
    return sorted(w['window_id'] for w in session_windows(native, lane))


READ = "import hashlib,os,sys; f=os.fdopen(os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW),'rb'); print(hashlib.sha256(f.read()).hexdigest())"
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


def overlapping_homes(a, b):
    a, b = Path(a).resolve(), Path(b).resolve()
    return a == b or a in b.parents or b in a.parents


def mounts_home(container, home):
    return any(m.get('Source') and overlapping_homes(m['Source'], home) for m in container['Mounts'])


def separate(*lanes):
    return all(a['id'] != b['id'] and a['container_name'] != b['container_name']
               and not overlapping_homes(a['project_path'], b['project_path'])
               for i, a in enumerate(lanes) for b in lanes[i + 1:])


def owns_workspace(lane, container):
    return any(m['Destination'] == '/home/dev' and Path(m['Source']).resolve() == Path(lane['project_path']).resolve()
               for m in container['Mounts'])


def restart_saved(native, lane, container, file, digest, windows):
    container_id = container['Id']
    require(isinstance(container_id, str) and re.fullmatch(r'[a-f0-9]{64}', container_id),
            'missing original physical container identity')
    native.wl('stop', lane['id'])
    stopped_lane, stopped = native.lane(lane['id'])
    require(stopped_lane == lane and stopped['Id'] == container_id and stopped['State']['Running'] is False,
            'lane stop did not quiesce the original container')
    native.wl('start', lane['id'], '--saved-session')  # one attempted effect; never replay on failure
    restarted, running = native.lane(lane['id'])
    require(restarted == lane and running['Id'] == container_id and running['State']['Running'] is True
            and running['Mounts'] == container['Mounts'], 'restart did not preserve the selected container and mounts')
    require(window_ids(native, restarted) == windows, 'saved windows changed across restart')
    require(native.exec(restarted, READ, file).stdout.strip() == digest, 'workspace changed across restart')


def exercise(native, request):
    invocation = request['invocation']
    phase = invocation['binding']['phase']
    require(phase in ('INSTALL', 'RESTORE'), 'unknown phase')
    native.rootless()
    lane, container = native.lane(native.c['laneId'])
    if phase == 'RESTORE':
        return exercise_saved_restore(native, request, lane, container)
    foreign, foreign_container = native.lane(native.c['foreignLaneId'])
    require(separate(lane, foreign), 'workspace isolation requires distinct lanes')
    require(container['State']['Running'] is True and foreign_container['State']['Running'] is True, 'owned fixture lanes must be running')
    require(owns_workspace(lane, container) and owns_workspace(foreign, foreign_container), 'workspace bind mismatch')
    require(not mounts_home(container, foreign['project_path'])
            and not mounts_home(foreign_container, lane['project_path']), 'foreign workspace mounted')
    lifecycle, lifecycle_container = lane, container
    if phase == 'INSTALL' and 'lane-lifecycle' in invocation['requiredAssertions']:
        # Do not stop the Pi/TUIOS original used for capture and tool-attempt custody.
        lifecycle, lifecycle_container = native.lane(native.c['lifecycleLaneId'])
        require(separate(lane, foreign, lifecycle) and lifecycle_container['State']['Running'] is True
                and owns_workspace(lifecycle, lifecycle_container), 'restart requires a separate owned running fixture')
        require(not mounts_home(lifecycle_container, lane['project_path'])
                and not mounts_home(lifecycle_container, foreign['project_path']),
                'restart fixture mounts another lane home')
    require(request.get('sourceOracle') is None, 'install cannot take a source oracle')
    name = '.p0v3-native-' + uuid.uuid4().hex
    content = ('synthetic-worklane-' + uuid.uuid4().hex).encode()
    oracle = {'fixture': name, 'sha256': hashlib.sha256(content).hexdigest(), 'laneId': lane['id'],
              'session': lane['session_name'], 'containerId': container['Id'], 'windowIds': window_ids(native, lane)}
    native.exec(lane, WRITE, '/home/dev/' + name, input=content.decode())
    file = '/home/dev/' + oracle['fixture']
    require(native.exec(lane, READ, file).stdout.strip() == oracle['sha256'], 'original workspace bytes differ')
    denial = native.exec(lane, DENIED, file, user='65534').stdout.strip()
    require(denial == 'permission-denied', 'workspace denial was not verified')
    absent = native.exec(foreign, "import os,sys; print('absent' if not os.path.lexists(sys.argv[1]) else 'present')", file).stdout.strip()
    require(absent == 'absent', 'workspace leaked into foreign lane')
    actual = {'rootless-store-binding': True, 'isolated-workspace': True, 'authorization-denial': True}
    if 'lane-lifecycle' in invocation['requiredAssertions']:
        windows = window_ids(native, lifecycle)
        native.exec(lifecycle, WRITE, file, input=content.decode())
        require(native.exec(lifecycle, READ, file).stdout.strip() == oracle['sha256'], 'restart fixture write not confirmed')
        restart_saved(native, lifecycle, lifecycle_container, file, oracle['sha256'], windows)
        actual['lane-lifecycle'] = True
    if 'retirement' in invocation['requiredAssertions']:
        retirement, _ = native.lane(native.c['retirementLaneId'])
        active_fixtures = (lane, foreign) if lifecycle is lane else (lane, foreign, lifecycle)
        require(separate(*active_fixtures, retirement), 'retirement target overlaps fixture lane')
        native.wl('delete', retirement['id'])
        require(native.pm('container', 'exists', retirement['container_name'], ok=False).returncode == 1, 'retired container still exists or readback failed')
        remaining = json.loads(native.wl('list').stdout)
        require(not any(x.get('spec', x).get('id') == retirement['id'] for x in remaining), 'retired lane remains registered')
        require(Path(retirement['project_path']).is_dir(), 'retirement deleted persistent home')
        actual['retirement'] = True
    return actual, oracle


def exercise_saved_restore(native, request, lane, container):
    oracle = request['sourceOracle']
    require(re.fullmatch(r'\.p0v3-native-[a-f0-9]{32}', oracle['fixture']), 'foreign restore oracle')
    intent = saved_restore_readback(native, request, lane, container)
    aux = saved_auxiliary(native, request, intent)
    foreign, foreign_container = aux.lane(aux.c['foreignLaneId'])
    require_saved_auxiliary(foreign, foreign_container, intent, container)
    require(foreign_container['State']['Running'] is True, 'owned foreign fixture must be running')
    file = '/home/dev/' + oracle['fixture']
    require(native.exec(lane, READ, file).stdout.strip() == oracle['sha256'], 'original workspace bytes differ')
    require(native.exec(lane, DENIED, file, user='65534').stdout.strip() == 'permission-denied',
            'workspace denial was not verified')
    require(aux.exec(foreign, "import os,sys; print('absent' if not os.path.lexists(sys.argv[1]) else 'present')",
                     file).stdout.strip() == 'absent', 'workspace leaked into foreign lane')
    actual = {'rootless-store-binding': True, 'isolated-workspace': True, 'authorization-denial': True,
              'source-oracle-readback': True, 'restore-isolation': True, 'bootstrap-not-replayed': True}
    required = request['invocation']['requiredAssertions']
    active = [(foreign, foreign_container)]
    if 'lane-lifecycle' in required:
        lifecycle, lifecycle_container = aux.lane(aux.c['lifecycleLaneId'])
        require_saved_auxiliary(lifecycle, lifecycle_container, intent, container)
        require(separate(foreign, lifecycle) and lifecycle_container['Id'] != foreign_container['Id'] and
                lifecycle_container['State']['Running'] is True and
                not mounts_home(lifecycle_container, foreign['project_path']) and
                not mounts_home(foreign_container, lifecycle['project_path']), 'lifecycle overlaps foreign fixture')
        # This scratch restart proves auxiliary lifecycle only, not original-state preservation.
        window_set = window_ids(aux, lifecycle)
        nonce = uuid.uuid4().hex
        lifecycle_file = '/home/dev/.p0v3-lifecycle-' + nonce
        aux.exec(lifecycle, WRITE, lifecycle_file, input=nonce)
        digest = hashlib.sha256(nonce.encode()).hexdigest()
        require(aux.exec(lifecycle, READ, lifecycle_file).stdout.strip() == digest, 'lifecycle write not confirmed')
        restart_saved(aux, lifecycle, lifecycle_container, lifecycle_file, digest, window_set)
        active.append((lifecycle, lifecycle_container))
        actual['lane-lifecycle'] = True
    if 'retirement' in required:
        retirement, retired_container = aux.lane(aux.c['retirementLaneId'])
        require_saved_auxiliary(retirement, retired_container, intent, container)
        require(all(separate(other, retirement) and retired_container['Id'] != active_container['Id'] and
                    not mounts_home(retired_container, other['project_path']) and
                    not mounts_home(active_container, retirement['project_path'])
                    for other, active_container in active), 'retirement overlaps an active fixture')
        aux.wl('delete', retirement['id'])
        require(aux.pm('container', 'exists', retirement['container_name'], ok=False).returncode == 1 and
                not any(x.get('spec', x).get('id') == retirement['id'] for x in json.loads(aux.wl('list').stdout)) and
                Path(retirement['project_path']).is_dir(), 'retirement did not preserve home and remove ownership')
        actual['retirement'] = True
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
    artifacts = {artifact.name: hashlib.sha256(payload).hexdigest()}
    if invocation['serviceId'] == 'pi' and invocation['binding']['phase'] == 'INSTALL':
        attempt = Path(request['artifactDirectory']) / 'pi-original-tool-attempt.result.json'
        receipt = private_json(attempt)
        require(receipt['nativeAttemptVerified'] is True and receipt['resultAcknowledged'] is False and
                receipt['uncertainToolCalls'] == oracle['uncertainToolCalls'] and
                receipt['uncertainHistorySha256'] == oracle['uncertainHistorySha256'],
                'Original Pi effect lacks protected source attempt')
        artifacts[attempt.name] = hashlib.sha256(attempt.read_bytes()).hexdigest()
    result = {'schemaVersion': 1, **evidence, 'artifacts': artifacts}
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
