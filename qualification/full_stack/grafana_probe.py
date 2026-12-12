"""Read-only, disposable boot observer. Print only the fixed outcome vocabulary.

No shell, log files, credentials, response bodies, redirects, or app traffic other
than the same native /api/health GET that the release already requires.
"""
import errno
import ipaddress
from pathlib import Path
import re
import socket
import stat
import subprocess


UNIT = 'p0v3-vm-grafana'
DATA = Path('/var/lib/p0/volumes/grafana/grafana.db')


def engine(*args, stderr=subprocess.DEVNULL):
    try:
        proc = subprocess.run(['podman', *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=stderr, timeout=2, check=False)
        return proc.stdout if proc.returncode == 0 else b''
    except (OSError, subprocess.TimeoutExpired):
        return b''


def phase(log):
    # Only classify a known message in a matching Grafana logger. Never emit
    # the message, migration name, environment or Podman diagnostic stream.
    markers = ((b'logger=migrator ', b'msg="Executing migration"', 'migrating'),
               (b'logger=migrator ', b'msg="Migration successfully executed"', 'migrating'),
               (b'logger=migrator ', b'msg="migrations completed"', 'migrations-complete'),
               (b'logger=http.server ', b'msg="HTTP Server Listen"', 'http-start'),
               (b'logger=sqlstore ', b'msg="Connecting to DB"', 'database-connect'))
    result = 'unknown'
    for line in log.splitlines():
        for logger, msg, code in markers:
            if logger in line and msg in line:
                result = code
                break
    return result


def listener(pid):
    if not re.fullmatch(rb'[1-9][0-9]{0,8}', pid):
        return 'unknown'
    seen = False
    for name in ('tcp', 'tcp6'):
        try:
            lines = (Path('/proc') / pid.decode('ascii') / 'net' / name).read_bytes().splitlines()
        except OSError:
            continue
        seen = True
        for line in lines[1:]:
            cells = line.split()
            if len(cells) > 3 and cells[1].endswith(b':0BB8') and cells[3] == b'0A':
                return 'listening'
    return 'not-listening' if seen else 'unknown'


def native(ip):
    # Plain private HTTP is the compiled native unit probe, not the client SSO
    # journey. Do not follow a redirect or read/save any application body.
    try:
        with socket.create_connection((str(ip), 3000), timeout=.6) as sock:
            sock.sendall(f'GET /api/health HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            with sock.makefile('rb', buffering=0) as stream:
                status = stream.readline(96)
        m = re.match(rb'^HTTP/1\.[01] ([1-5][0-9][0-9])(?:\s|$)', status)
        if not m:
            return 'no-status'
        return 'http-200' if m[1] == b'200' else 'http-' + chr(m[1][0]) + 'xx'
    except TimeoutError:
        return 'timed-out'
    except OSError as exc:
        return 'refused' if exc.errno == errno.ECONNREFUSED else 'network-error'


def classify_addresses(raw):
    ips = []
    for value in raw.split():
        try:
            ip = ipaddress.IPv4Address(value.decode('ascii'))
        except (ValueError, UnicodeError):
            return []
        if not any(ip in net for net in PRIVATE):
            return []
        if ip not in ips:
            ips.append(ip)
    # The generated unit has exactly two private network attachments.
    return ips if len(ips) <= 2 else []


PRIVATE = tuple(ipaddress.ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))


def sample():
    layout = engine('inspect', '--type', 'container', '--format',
                    '{{.State.Pid}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}', UNIT).split(maxsplit=1)
    listen = listener(layout[0]) if layout else 'unknown'
    ips = classify_addresses(layout[1]) if len(layout) == 2 else []
    results = [native(ip) for ip in ips]
    health = 'no-address' if not results else results[0] if len(set(results)) == 1 else 'mixed'
    try:
        meta = DATA.lstat()
        db = 'nonempty' if stat.S_ISREG(meta.st_mode) and meta.st_size > 0 else 'empty-or-other'
    except FileNotFoundError:
        db = 'absent'
    except OSError:
        db = 'unknown'
    stage = phase(engine('logs', '--tail', '80', UNIT, stderr=subprocess.STDOUT))
    return f'{stage} {db} {listen} {health}'


if __name__ == '__main__':
    print(sample())
