#!/usr/bin/env python3
"""Native explicit-session/Pi-proof and targeted graceful-detach runner."""
import sys
if not __debug__:
    raise SystemExit('optimized Python is not supported')
import importlib.util
from pathlib import Path
import json
import os
import pty
import select
import subprocess
import time
import uuid

_spec = importlib.util.spec_from_file_location('managed_lane_native', Path(__file__).with_name('worklane-native.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require


def clients(native, lane):
    data = json.loads(native.tuios(lane, 'list-clients', '--json').stdout)
    require(isinstance(data, list), 'invalid native clients')
    return [c for c in data if c.get('session') == lane['session_name']]


def detach_roundtrip(native, lane, spawn=subprocess.Popen):
    require(not clients(native, lane), 'detach fixture already has a client; refusing to affect it')
    master, slave = pty.openpty()
    child = None
    try:
        child = spawn([native.podman, 'exec', '-it', '--user', 'dev', '--env',
                       'XDG_RUNTIME_DIR=/run/user/1000', lane['container_name'],
                       'tuios', 'attach', lane['session_name']],
                      stdin=slave, stdout=slave, stderr=slave, env={**native.env, 'TERM': 'xterm-256color'}, close_fds=True)
        os.close(slave); slave = -1
        deadline = time.monotonic() + 15
        attached = []
        while time.monotonic() < deadline and child.poll() is None:
            if select.select([master], [], [], 0.05)[0]:
                os.read(master, 65536)
            attached = clients(native, lane)
            if attached:
                break
        require(len(attached) == 1 and child.poll() is None, 'attach did not produce exactly one live native client')
        client_id = attached[0]['client_id']
        reply = json.loads(native.tuios(lane, 'detach-client', '--client', client_id, '--json').stdout)
        require(reply.get('detached') == [client_id], 'detach did not confirm this exact client')
        require(child.wait(timeout=8) == 0, 'native attach did not exit gracefully')
        require(not clients(native, lane), 'detached client remains attached')
    finally:
        if slave >= 0:
            os.close(slave)
        os.close(master)
        # Only our own client may be cleaned up. Timeout remains failure and is
        # never converted into detach success or permission to restart a daemon.
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill(); child.wait(timeout=5)


def reserved_pane(native, lane):
    named = [w for w in base.session_windows(native, lane) if w.get('name') == 'worklane-pi']
    require(len(named) == 1, 'expected exactly one reserved TUIOS pane')
    return named[0]


def live_pane(native, lane):
    pane = reserved_pane(native, lane)
    proof = json.loads(native.wl('pi-inspect', lane['id']).stdout)
    process = proof['proof']
    require(proof['lane_id'] == process['lane_id'] == lane['id']
            and proof['session'] == process['session'] == lane['session_name']
            and proof['observation_only'] is True and process['window_id'] == pane['window_id']
            and type(process['pid']) is int and process['pid'] > 1
            and type(process['start_ticks']) is int and process['start_ticks'] > 0
            and process['boot_id'] and process['tty'].startswith('/dev/pts/')
            and pane['harness_id'] == 'pi' and pane['identity'] == 'report'
            and pane['state'] in ('working', 'needs_input', 'idle'), 'Pi uniqueness/process proof mismatch')
    return pane, process


def saved_pane(native, lane):
    before = reserved_pane(native, lane)
    require(before['state'] == 'none' and before['harness_id'] == before['identity'] == '',
            'reserved pane still reports live or ambiguous agent state')
    saved = json.loads(native.wl('tuios-inspect-saved', lane['id']).stdout)
    require(saved['lane_id'] == lane['id'] and saved['session'] == lane['session_name']
            and saved['window_id'] == before['window_id']
            and saved['agent_session_id'] == before.get('agent_session_id')
            and saved['observation_only'] is True and saved['process_state'] == 'saved-shell-not-live-agent',
            'missing independently observed inert saved shell')
    require(reserved_pane(native, lane) == before, 'observation changed the saved pane')
    return before


def exercise(native, request):
    phase = request['invocation']['binding']['phase']
    require(phase in ('INSTALL', 'RESTORE'), 'foreign managed TUIOS phase')
    source = request.get('sourceOracle')
    native.rootless()
    lane, container = native.lane(native.c['laneId'])
    require(container['State']['Running'] is True, 'selected TUIOS lane is not running')
    session = lane['session_name']
    actual = {}
    if phase == 'RESTORE':
        owner = base.saved_restore_readback(native, request, lane, container)
        pane = saved_pane(native, lane)
        require(source['windowId'] == pane['window_id']
                and isinstance(source['savedAgentSessionId'], str) and source['savedAgentSessionId']
                and source['savedAgentSessionId'] == pane.get('agent_session_id')
                and source['managedName'] == 'worklane-pi', 'original saved session/pane identity differs')
        actual.update({'source-oracle-readback': True, 'restore-isolation': True,
                       'stale-pane-reconciliation': True, 'bootstrap-not-replayed': True})
        # A separate owner-bound physical fixture can prove live uniqueness. A saved shell cannot.
        if 'managed-agent-uniqueness' in request['invocation']['requiredAssertions']:
            auxiliary = base.saved_auxiliary(native, request, owner)
            live_lane, live_container = auxiliary.lane(auxiliary.c['livePiLaneId'])
            base.require_saved_auxiliary(live_lane, live_container, owner, container)
            require(live_container['State']['Running'] is True and
                    live_container['Config']['Labels'].get('io.worklane.saved-restore') != '1',
                    'live uniqueness requires a distinct running Pi fixture')
            live_pane(auxiliary, live_lane)
            actual['managed-agent-uniqueness'] = True
        oracle = source
    else:
        require(source is None, 'install cannot adopt a source oracle')
        pane, process = live_pane(native, lane)
        actual['managed-agent-uniqueness'] = True
        oracle = {'laneId': lane['id'], 'session': session, 'containerId': container['Id'], 'windowId': pane['window_id'],
                  'savedAgentSessionId': pane.get('agent_session_id'), 'managedName': 'worklane-pi',
                  'processState': 'ephemeral-not-restored-as-authority'}
    correlation = str(uuid.uuid4())
    denial = native.call([native.worklane, 'api'], input=json.dumps({
        'version': 1, 'request_id': correlation, 'method': 'tuios.read',
        'params': {'lane': lane['id'], 'verb': 'get-window',
                   'params': {'session': 'foreign-' + uuid.uuid4().hex, 'window': pane['window_id']}}}), ok=False)
    rejected = json.loads(denial.stdout)
    require(rejected.get('request_id') == correlation and rejected.get('ok') is False
            and 'requires params.session matching' in rejected['error']['message'], 'cross-session authority was not denied')
    actual.update({'explicit-session-target': True, 'authorization-denial': True})
    required = request['invocation']['requiredAssertions']
    if phase == 'INSTALL' and 'stale-pane-reconciliation' in required:
        stale, stale_container = native.lane(native.c['staleLaneId'])
        require(base.separate(lane, stale) and stale_container['State']['Running'] is True
                and base.owns_workspace(stale, stale_container)
                and not base.mounts_home(stale_container, lane['project_path']),
                'stale fixture overlaps live lane or is stopped')
        saved_pane(native, stale)
        actual['stale-pane-reconciliation'] = True
    if 'graceful-detach' in required:
        detach_roundtrip(native, lane)
        if phase == 'INSTALL':
            require(live_pane(native, lane)[1] == process, 'detach changed the original live process')
        else:
            require(saved_pane(native, lane) == pane, 'detach changed the original saved pane')
        actual['graceful-detach'] = True
    return actual, oracle


if __name__ == '__main__':
    try:
        raise SystemExit(base.main('tuios', exercise))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        raise SystemExit('TUIOS native operation failed; no daemon/agent retry performed')
