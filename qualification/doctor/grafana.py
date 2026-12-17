"""Read-only Grafana collector for an isolated Services guest.

Load beside the existing grafana_probe in the qualification observer. No caller
supplied addresses, commands, paths, log strings or response bodies in output.
"""
import datetime
import hashlib
import json
import time

import grafana_probe as probe


def query(*args):
    try:
        return probe.subprocess.check_output(args, stdin=probe.subprocess.DEVNULL,
                                             stderr=probe.subprocess.DEVNULL, timeout=4).strip()
    except (OSError, probe.subprocess.SubprocessError):
        return b''


def database_path():
    # The daemon being active is not evidence of reachability from Grafana.
    pid = probe.engine('inspect', '--type', 'container', '--format', '{{.State.Pid}}', probe.UNIT).strip()
    fmt = '{{with index .NetworkSettings.Networks "p0v3-vm-net-grafana-pg"}}{{.IPAddress}}{{end}}'
    ips = probe.classify_addresses(probe.engine('inspect', '--type', 'container', '--format', fmt,
                                                'p0v3-vm-postgres'))
    if len(ips) != 1 or not probe.re.fullmatch(rb'[1-9][0-9]{0,8}', pid):
        return 'unknown'
    check = """import socket,sys
try:
    socket.create_connection((sys.argv[1],5432),1).close()
except OSError:
    print('failed')
else:
    print('connected')"""
    answer = query('nsenter', '-t', pid, '-n', 'python3', '-IBc', check, str(ips[0]))
    return answer.decode() if answer in (b'connected', b'failed') else 'unknown'


def collect():
    phase, driver, listener, http = probe.sample().split()
    image = probe.engine('inspect', '--type', 'container', '--format', '{{.Image}}', probe.UNIT).strip()
    state = query('systemctl', 'show', probe.UNIT+'.service', '-p', 'ActiveState', '--value')
    return dict(utc=datetime.datetime.now(datetime.UTC).isoformat(timespec='seconds'),
                boot=hashlib.sha256(probe.Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),
                tick=time.monotonic_ns(), phase=phase, driver=driver, listener=listener, http=http,
                postgres_tcp=database_path(),
                image=image.decode() if probe.re.fullmatch(rb'[a-f0-9]{64}', image) else 'unknown',
                unit=state.decode() if state in (b'active', b'activating', b'failed', b'inactive') else 'unknown')


if __name__ == '__main__':
    print(json.dumps(collect(), separators=(',', ':')))
