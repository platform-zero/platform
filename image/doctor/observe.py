"""Observe the Services system store. No environment, logs, user data or command export."""
import concurrent.futures
from contextlib import contextmanager
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import time

from inventory import PORTS, fingerprint, require

SITE = Path('/var/lib/p0')
# Opt in by reviewed path. Do not run arbitrary startup execs, fetch documents,
# or follow redirects. Never request a URL supplied by an incident.
HEALTH = {'/api/health', '/api/healthz', '/healthz', '/health', '/ping', '/-/ready',
          '/ready', '/healthcheck', '/api/v1/streaming/health'}
PRIVATE = tuple(map(ipaddress.ip_network, ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']))


def bounded(args, timeout=5, limit=262144, *, pass_fds=()):
    """Return bytes only on full success within both budgets."""
    deadline = time.monotonic()+timeout
    env = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','HOME':'/root'}
    try:
        with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,pass_fds=pass_fds) as proc, selectors.DefaultSelector() as selector:
            try:
                selector.register(proc.stdout, selectors.EVENT_READ)
                data = bytearray()
                while len(data) <= limit and time.monotonic() < deadline:
                    if not selector.select(max(0,deadline-time.monotonic())):
                        return None
                    part = os.read(proc.stdout.fileno(), min(8192,limit+1-len(data)))
                    if not part:
                        if proc.wait(timeout=max(0,deadline-time.monotonic())) == 0:
                            return bytes(data)
                        return None
                    data.extend(part)
            finally:
                if proc.poll() is None:
                    proc.kill()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def system(names):
    raw = bounded(['systemctl','show','--no-pager','-p','Id,LoadState,ActiveState,NRestarts',
                   *(name+'.service' for name in names)])
    states = {}
    if raw is None:
        return states
    for block in raw.decode('ascii','replace').strip().split('\n\n'):
        fields = dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        name = fields.get('Id','').removesuffix('.service')
        if name not in names:
            continue
        state = fields.get('ActiveState')
        if fields.get('LoadState') == 'not-found':
            state = 'missing'
        elif fields.get('LoadState') != 'loaded' or state not in ('active','activating','inactive','failed','deactivating'):
            state = 'unknown'
        count = fields.get('NRestarts','')
        states[name] = (state, int(count) if re.fullmatch('[0-9]{1,10}', count) else None)
    return states


def containers(names):
    raw = bounded(['podman','ps','--format','{{.Names}}'])
    if raw is None:
        return None
    running = sorted(set(raw.decode('ascii','replace').splitlines()) & set(names))
    if not running:
        return {}
    # Explicit record framing: Podman's multi-object template renderer need
    # not delimit adjacent objects. Measure effective limits in the cgroup.
    fmt = ('{{println .Name .Image .State.Pid}}'
           '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}{{println "END"}}')
    raw = bounded(['podman','inspect','--type','container','--format',fmt,*running])
    if raw is None:
        return None
    observed = {}
    for row in raw.decode('ascii','replace').split('END'):
        fields = row.split()
        if not fields:
            continue
        if len(fields) < 3:
            return None
        name, image, pid, *ips = fields
        if name not in running or name in observed:
            return None
        # Caddy and PostgreSQL currently span 30 and 17 private networks.
        # Quarantine malformed fields per unit instead of erasing peer evidence.
        observed[name] = None
        if (len(ips)<=64 and re.fullmatch('[a-f0-9]{64}',image) and
                re.fullmatch('[1-9][0-9]{0,8}',pid)):
            observed[name] = runtime(pid,image,ips)
    return observed if len(observed) == len(running) else None


def runtime(pid,image,ips):
    try:
        proc = Path('/proc')/pid
        cgroup, = (proc/'cgroup').read_text().splitlines()
        if not cgroup.startswith('0::/') or '..' in cgroup:
            return None
        base = Path('/sys/fs/cgroup'+cgroup[3:])
        start = (proc/'stat').read_bytes().rsplit(b')',1)[1].split()[19]
        identity = (start,base.stat().st_ino,(proc/'ns/net').stat().st_ino)
        def limit(file):
            value = (base/file).read_text().strip()
            return 0 if value=='max' else int(value)
        return identity,image,int(pid),limit('memory.max'),limit('pids.max'),sorted(ips)
    except (OSError,ValueError,IndexError):
        return None


def endpoints(paths,observed):
    targets=sorted({p['provider'] for p in paths.values()} & observed.keys())
    if not targets:
        return {}
    fmt=('{{range $net,$entry := .NetworkSettings.Networks}}'
         '{{println $.Name $net $entry.IPAddress}}{{end}}')
    raw=bounded(['podman','inspect','--type','container','--format',fmt,*targets])
    if raw is None:
        return {}
    result={}
    for row in raw.splitlines():
        if not row.strip():
            continue
        fields=row.decode('ascii','replace').split()
        if len(fields)!=3:
            return {}
        provider,net,address=fields
        if provider not in targets or (provider,net) in result:
            return {}
        if observed[provider] and address in observed[provider][-1]:
            result[provider,net]=address
    return result


def connect(path,observed,addresses):
    client=observed.get(path['consumer'])
    provider=path['provider']
    ip=addresses.get((provider,path['network']))
    if not client or not ip or PORTS.get(provider.removeprefix('p0v3-vm-'))!=path['port']:
        return 'unknown'
    try:
        address=ipaddress.IPv4Address(ip)
        if not any(address in net for net in PRIVATE):
            return 'unknown'
        # Only a short-lived child enters the pinned network namespace. Never
        # use container binaries, mounts, credentials, environment or DNS.
        with open_namespace(client) as ns:
            answer=bounded(['/usr/bin/nsenter',f'--net=/proc/self/fd/{ns}',
                            '/usr/bin/python3','-IBc',TCP,str(address),str(path['port'])],
                           2,32,pass_fds=(ns,))
        return {b'connected\n':'connected',b'failed\n':'failed'}.get(answer,'unknown')
    except (OSError,ValueError):
        return 'unknown'


TCP='''import socket,sys
try:
    socket.create_connection((sys.argv[1],int(sys.argv[2])),1).close()
except OSError:
    print('failed')
else:
    print('connected')'''


@contextmanager
def open_namespace(client):
    identity,image,pid,_,_,ips=client
    fd=os.open(f'/proc/{pid}/ns/net',os.O_RDONLY)
    try:
        require(os.fstat(fd).st_ino==identity[2] and identity[2]!=os.stat('/proc/self/ns/net').st_ino)
        require(runtime(str(pid),image,ips)==client)
        yield fd
    finally:
        os.close(fd)


def usage(info):
    """Read the process cgroup between identity checks. No PID or path in evidence."""
    identity,image,pid,_,_,ips=info
    try:
        row,=(Path('/proc')/str(pid)/'cgroup').read_text().splitlines()
        if not row.startswith('0::/') or '..' in row:
            return None
        base=Path('/sys/fs/cgroup'+row[3:])
        if base.stat().st_ino!=identity[1]:
            return None
        def stats(name):
            return dict(line.split() for line in (base/name).read_text().splitlines())
        cpu=stats('cpu.stat')
        memory=stats('memory.events.local')
        pids=stats('pids.events')
        result=dict(instance=hashlib.sha256(repr(identity).encode()).hexdigest(),
                    cpuUsec=int(cpu['usage_usec']),throttledUsec=int(cpu['throttled_usec']),
                    memoryBytes=int((base/'memory.current').read_text()),high=int(memory['high']),
                    oomKills=int(memory['oom_kill']),pids=int((base/'pids.current').read_text()),
                    pidsMaxEvents=int(pids['max']))
        if runtime(str(pid),image,ips)==info:
            return result
    except (OSError,ValueError,KeyError):
        pass
    return None


def http(spec, ips):
    if spec.get('path') not in HEALTH:
        return 'not-admitted'
    try:
        addresses = [ipaddress.IPv4Address(x) for x in ips]
    except ValueError:
        return 'unknown'
    if not addresses or not all(any(ip in net for net in PRIVATE) for ip in addresses):
        return 'unknown'
    deadline = time.monotonic()+2.5
    for address in addresses:
        if time.monotonic() >= deadline:
            return 'unknown'
        try:
            with socket.create_connection((str(address),spec['port']),timeout=.5) as stream:
                stream.sendall(f"GET {spec['path']} HTTP/1.0\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode('ascii'))
                status = b''
                while len(status)<96 and b'\n' not in status:
                    stream.settimeout(max(.001,min(.5,deadline-time.monotonic())))
                    chunk = stream.recv(96-len(status))
                    if not chunk or time.monotonic() >= deadline:
                        break
                    status += chunk
                if re.match(rb'^HTTP/1\.[01] 200\s',status):
                    return 'passed'
        except OSError:
            continue
    return 'failed'


def receipt(site, name, identity):
    try:
        for suffix in ('started','completed'):
            path = site/'initializers'/(name+'.'+suffix)
            if path.is_symlink() or not path.is_file() or path.stat().st_size != 65 or path.read_bytes() != (identity+'\n').encode():
                return 'unconfirmed'
        return 'completed'
    except OSError:
        return 'unknown'


def check(spec, state, first, last, probe):
    if state != 'active':
        return state
    if first is None or last is None:
        return 'unknown'
    if not first and not last:
        return 'absent'
    if not first or first != last:
        return 'changed'
    _, image, pid, memory, pids, _ = first
    if pid <= 1:
        return 'unknown'
    if image != spec['image']:
        return 'drift'
    if memory != spec['memoryMiB']*1048576 or pids != spec['pidsLimit']:
        return 'limits-drift'
    return {'passed':'ready','failed':'probe-failed','not-admitted':'running-only'}.get(probe,'unknown')


def sweep(inventory, site=SITE):
    start = time.monotonic()
    require(os.path.ismount(site))
    specs = inventory['units']
    daemons = {k:v for k,v in specs.items() if v['lifecycle']=='daemon'}
    before = containers(daemons)
    probes = {}
    paths=inventory.get('paths',{})
    trusted={n:r for n,r in (before or {}).items() if r and r[1]==daemons[n]['image']}
    addresses=endpoints(paths,trusted)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for name, info in (before or {}).items():
            if info and info[1] == daemons[name]['image']:
                probes[name] = pool.submit(http, daemons[name], info[-1])
        connections={key:pool.submit(connect,path,trusted,addresses) for key,path in paths.items()}
    resources={name:usage(info) if info and info[1]==daemons[name]['image'] else None
               for name,info in (before or {}).items()}
    states = system(daemons)
    after = containers(daemons)
    route_status={}
    for key,path in paths.items():
        stable=all(name in trusted and trusted[name]==(after or {}).get(name)
                   for name in (path['consumer'],path['provider']))
        route_status[key]=connections[key].result() if stable else 'unknown'
    results = {}
    for name, spec in specs.items():
        if name not in daemons:
            results[name] = [receipt(site,name,spec['receipt']), None]
            continue
        state, count = states.get(name,('unknown',None))
        outcome = check(spec, state, None if before is None else before.get(name,()),
                        None if after is None else after.get(name,()),
                        probes[name].result() if name in probes else 'unknown')
        results[name] = [outcome,count]
        if outcome not in ('ready','running-only','probe-failed','limits-drift'):
            resources[name]=None
        resources.setdefault(name,None)
    missing = [n for n in inventory['volumes'] if not (site/'volumes'/n).is_dir() or (site/'volumes'/n).is_symlink()]
    space = os.statvfs(site)
    return dict(schema=2, inventory=fingerprint(inventory), resources=resources, paths=route_status,
                boot=hashlib.sha256(Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),
                tick=time.monotonic_ns(), utc=int(time.time()), durationMs=int((time.monotonic()-start)*1000),
                units=results, missingVolumes=missing, freeBytes=space.f_bavail*space.f_frsize, freeInodes=space.f_favail)
