"""Offline candidate for the final qBittorrent case. Not wired to the runner.

Only the lifecycle owner can call this on its own private QMP socket. Guest
sysfs must independently confirm no physical devices before the client runs.
"""
import json
import os
from pathlib import Path
import socket
import stat
import time

RESTRICTED = 'p0-private-web'
RTC = 'p0-private-rtc'


def remove_nics(path, *, rtc, timeout=30):
    path = Path(path)
    parent = path.parent.lstat()
    endpoint = path.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077 or
            not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != os.geteuid()):
        raise ValueError('QMP socket is not in runner custody')
    if type(rtc) is not bool or not 0 < timeout <= 60:
        raise ValueError('invalid terminal transport parameters')
    devices = (RESTRICTED, RTC) if rtc else (RESTRICTED,)
    end = time.monotonic() + timeout
    queued = b''
    sent, removed = set(), set()
    count = 0

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        def deadline():
            remain = end-time.monotonic()
            if remain <= 0:
                raise TimeoutError('no correlated NIC removal')
            conn.settimeout(remain)

        def receive():
            nonlocal queued, count
            while b'\n' not in queued:
                deadline()
                data = conn.recv(4096)
                if not data or len(queued)+len(data) > 65536:
                    raise ValueError('invalid QMP framing')
                queued += data
            line, queued = queued.split(b'\n', 1)
            count += 1
            if count > 256:
                raise ValueError('too many QMP frames')
            r = json.loads(line)
            if not isinstance(r, dict):
                raise ValueError('unexpected QMP frame type')
            if r.get('event') == 'DEVICE_UNPLUG_GUEST_ERROR':
                raise RuntimeError('guest refused unplug')
            if r.get('event') == 'DEVICE_DELETED':
                data = r.get('data', {})
                name = data.get('device') if isinstance(data, dict) else None
                if name not in sent or name in removed:
                    raise RuntimeError('uncorrelated QMP device deletion')
                removed.add(name)
            return r

        def request(id_, name, args=None):
            r = {'execute':name,'id':id_}
            if args is not None:
                r['arguments'] = args
            deadline()
            conn.sendall(json.dumps(r).encode('ascii')+b'\n')
            while True:
                reply = receive()
                if 'event' in reply:
                    continue
                if reply.get('id') != id_ or 'return' not in reply or 'error' in reply:
                    raise RuntimeError('QMP terminal isolation request refused')
                return

        deadline()
        conn.connect(str(path))
        greeting = receive()
        if not isinstance(greeting.get('QMP'), dict):
            raise RuntimeError('unexpected QMP greeting')
        request('setup','qmp_capabilities')
        for name in devices:
            sent.add(name)
            request('detach-'+name, 'device_del', {'id':name})
        while removed != sent:
            r = receive()
            if 'event' not in r:
                raise RuntimeError('unexpected QMP terminal isolation reply')
    return tuple(d for d in devices if d in removed)
