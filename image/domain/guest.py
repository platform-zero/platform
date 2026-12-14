#!/usr/bin/python3
"""Dedicated VM port: two bounded PEM fields in, fixed status out. No commands or paths."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess as sp
import tempfile
import time

EDGE = Path('/run/p0-domain')
PORT = Path('/dev/virtio-ports/net.datamancy.leaf')
UNIT = 'p0-domain-edge.service'


def run(*args):
    return sp.check_output(args, timeout=100, stderr=sp.DEVNULL).strip()


def put(path, data):
    with path.open('xb') as f:
        f.write(data)
        os.fchown(f.fileno(), 0, 1000)
        os.fchmod(f.fileno(), 0o440)


def prepare():
    os.chown(EDGE, 0, 1000)
    os.chmod(EDGE, 0o750)
    profile = json.loads(Path('/usr/share/p0/domain.json').read_text())['profile']
    if profile == 'datamancy-direct-v1':
        run('/usr/libexec/p0/rtc-edge-ca')
        roots = ()
    elif profile == 'datamancy-sso-v1':
        roots = ('identity', 'finance-ingress', 'sogo', 'onlyoffice-office', 'seafile')
    else:
        raise ValueError('unrecognized domain profile')
    put(EDGE/'edge-ca.pem', Path('/run/p0-rtc-edge/root.pem').read_bytes())
    for name in roots:
        file = name+'-ca.pem'
        put(EDGE/file, (Path('/var/lib/p0/inputs')/file).read_bytes())
    return b'DIRECT1\n' if profile == 'datamancy-direct-v1' else b'DOMAIN1\n'


def network():
    nic, = [p.parent.name for p in Path('/sys/class/net').glob('*/address')
            if p.read_text().strip() == '52:54:00:70:00:01']
    expected = b'10.0.2.15/24'
    addresses = re.findall(rb'\binet ([^\s]+)', run('busybox','ip','-4','addr','show','dev',nic))
    if addresses not in ([], [expected]):
        raise ValueError('unexpected addresses on restricted ingress NIC')
    run('busybox', 'ip', 'link', 'set', nic, 'up')
    # A dependency restart can leave the same restricted NIC configured.
    # Never replace a different address or add a default route.
    if not addresses:
        run('busybox', 'ip', 'addr', 'add', expected.decode('ascii'), 'dev', nic)


def load(chain, key):
    current = EDGE/'current'
    old = current.resolve(strict=True) if current.is_symlink() else None
    directory = Path(tempfile.mkdtemp(dir=EDGE))
    os.chown(directory, 0, 1000)
    os.chmod(directory, 0o750)
    put(directory/'fullchain.pem', chain)
    put(directory/'privkey.pem', key)
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(directory/'fullchain.pem', directory/'privkey.pem', password=b'')
    (EDGE/'next').symlink_to(directory.name)
    (EDGE/'next').replace(current)
    return old


def activate(old):
    if old is None:
        run('systemctl', 'start', UNIT)
    else:
        run('podman', 'exec', 'p0-domain-edge', '/usr/bin/caddy', 'reload', '--force', '--config', '/etc/p0-edge.json')
        shutil.rmtree(old)


def forward():
    template = '{{with index .NetworkSettings.Networks "p0v3-vm-net-domain-link"}}{{.IPAddress}}{{end}}'
    addr = ipaddress.IPv4Address(run('podman', 'inspect', '--format', template, 'p0-domain-edge').decode())
    if addr not in ipaddress.ip_network('10.0.0.0/8'):
        raise ValueError('unexpected edge network')
    for _ in range(50):
        try:
            with socket.create_connection((str(addr), 8443), timeout=1):
                break
        except OSError:
            time.sleep(.2)
    else:
        raise RuntimeError('edge did not start')
    return sp.Popen(['/usr/bin/systemd-socket-activate', '-l', '10.0.2.15:8443',
                     '/usr/lib/systemd/systemd-socket-proxyd', f'{addr}:8443'],
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def read(stream, size):
    data = bytearray()
    while len(data) < size:
        buf = stream.read(size-len(data))
        if not buf:
            raise EOFError
        data.extend(buf)
    return bytes(data)


def main():
    proxy = None
    with PORT.open('r+b', buffering=0) as link:
        stage = b'ROOTS'
        try:
            hello = prepare()
            stage = b'NETWORK'
            network()
            link.write(hello)
            while True:
                stage = b'FRAME'
                n, m = struct.unpack('!II', read(link, 8))
                if not (0 < n <= 32768 and 0 < m <= 8192):
                    raise ValueError('invalid frame')
                stage = b'LEAF'
                old = load(read(link, n), read(link, m))
                stage = b'START' if old is None else b'RELOAD'
                activate(old)
                stage = b'FORWARD'
                if proxy is None:
                    proxy = forward()
                if proxy.poll() is not None:
                    raise RuntimeError('edge proxy stopped')
                link.write(b'LOADED\n')
        except EOFError:
            return
        except Exception:
            link.write(stage+b'\n')
            raise SystemExit('public edge refused') from None
        finally:
            if proxy is not None:
                proxy.terminate()
                proxy.wait(timeout=5)
            sp.run(['systemctl', '--no-block', 'stop', UNIT], timeout=10, check=False)


if __name__ == '__main__':
    main()
