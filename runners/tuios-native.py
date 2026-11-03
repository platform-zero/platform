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


def exercise(native, request):
    native.rootless()
    lane, _ = native.lane(native.c['laneId'])
    session = lane['session_name']
    proof = json.loads(native.wl('pi-inspect', lane['id']).stdout)
    require(proof['lane_id'] == lane['id'] and proof['session'] == session and proof['observation_only'] is True, 'foreign or mutating Pi observation')
    listed = json.loads(native.tuios(lane, 'list-agents', '-s', session, '--all', '--json').stdout)
    require(listed.get('success') is True and listed.get('session') == session, 'native session mismatch')
    selected = [a for a in listed['agents'] if a.get('name') == 'worklane-pi']
    require(len(selected) == 1 and selected[0]['window_id'] == proof['proof']['window_id']
            and selected[0]['harness_id'] == 'pi' and selected[0]['identity'] == 'report', 'Pi uniqueness/proof mismatch')
    correlation = str(uuid.uuid4())
    denial = native.call([native.worklane, 'api'], input=json.dumps({
        'version': 1, 'request_id': correlation, 'method': 'tuios.read',
        'params': {'lane': lane['id'], 'verb': 'get-window',
                   'params': {'session': 'foreign-' + uuid.uuid4().hex, 'window': selected[0]['window_id']}}}), ok=False)
    rejected = json.loads(denial.stdout)
    require(rejected.get('request_id') == correlation and rejected.get('ok') is False
            and 'requires params.session matching' in rejected['error']['message'], 'cross-session authority was not denied')
    actual = {'explicit-session-target': True, 'managed-agent-uniqueness': True, 'authorization-denial': True}
    required = request['invocation']['requiredAssertions']
    if 'graceful-detach' in required:
        detach_roundtrip(native, lane)
        actual['graceful-detach'] = True
    if 'stale-pane-reconciliation' in required:
        stale, _ = native.lane(native.c['staleLaneId'])
        require(stale['id'] != lane['id'], 'stale fixture overlaps live agent')
        argv = ('list-agents', '-s', stale['session_name'], '--all', '--json')
        before = json.loads(native.tuios(stale, *argv).stdout)
        panes = [a for a in before['agents'] if a.get('name') == 'worklane-pi']
        require(len(panes) == 1 and panes[0].get('state') == 'none' and not panes[0].get('harness_id'), 'fixture is not a restored stale shell')
        refused = native.wl('pi-inspect', stale['id'], ok=False)
        require(refused.returncode != 0, 'stale pane was adopted as live Pi')
        after = json.loads(native.tuios(stale, *argv).stdout)
        require(after == before, 'observation changed or duplicated stale pane')
        actual['stale-pane-reconciliation'] = True
    oracle = {'session': session, 'windowId': selected[0]['window_id'], 'managedName': 'worklane-pi',
              'processState': 'ephemeral-not-restored-as-authority'}
    if request['invocation']['binding']['phase'] == 'RESTORE':
        require(request['sourceOracle'] == oracle, 'restored session identity differs from original oracle')
        actual['source-oracle-readback'] = True
    else:
        require(request['invocation']['binding']['phase'] == 'INSTALL' and request.get('sourceOracle') is None, 'invalid phase/oracle')
    # No assertion that persisted PID/title proves model state, or that restore
    # bootstrap was retired: those require independent controller evidence.
    return actual, oracle


if __name__ == '__main__':
    try:
        raise SystemExit(base.main('tuios', exercise))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        raise SystemExit('TUIOS native operation failed; no daemon/agent retry performed')
