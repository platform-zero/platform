"""Two bounded native grants on a disposable real-search site. No host handoff."""
from contextlib import contextmanager
import functools
import json
from uuid import UUID
import os
from pathlib import Path
import pwd
import socket
import struct
import subprocess
import sys

COUNTERS=Path('/run/p0-ca-search/search-counts.json')
KEY=b'workplace.searxng.real-search'


def approved():
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    journey=(creds/'p0-ca-journey').read_bytes()
    return (journey in (KEY,b'workplace.integrated') and all((creds/name).read_bytes()==value for name,value in (
        ('p0-ca-disposable',b'fresh-v1'),('p0-ca-disruptive',journey),
        ('p0-ca-search',KEY+b' upstream-web-v2'))) and
        Path('/run/p0-ca-first-boot').read_bytes()==Path('/var/lib/p0/site-id').read_bytes() and
        not any(Path('/sys/class/net').glob('*/device')) and COUNTERS.is_file() and not COUNTERS.is_symlink())


def close_link():
    # The remainder of an integrated cycle is strictly offline. Stop the
    # guest connector rather than relying on later clients not to use it.
    if not approved():raise PermissionError('missing search authority')
    unit='p0-search-link.service'
    subprocess.run(['systemctl','stop',unit],check=True,timeout=40,stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    state=subprocess.check_output(['systemctl','show','-P','ActiveState',unit],timeout=5)
    raw=COUNTERS.read_bytes()
    if state!=b'inactive\n' or not 0<len(raw)<=8192:raise RuntimeError('search connector not stopped')
    counts=json.loads(raw)
    if not counts or not all(type(v) is int and v>=0 for v in counts.values()) or sum(counts.values())==0:
        raise RuntimeError('no upstream response')
    return raw


def originals(realm):
    pins={}
    for name in ('parked','research'):
        row,=[user for user in realm['users'] if user.get('serviceAccountClientId')=='p0-search-'+name]
        value=row['id']
        if (str(UUID(value))!=value or value in pins.values() or row['enabled'] is not True or
                row['groups']!=(['/search-readers'] if name=='research' else [])):
            raise PermissionError('wrong commissioned search subjects')
        pins[name]=value
    return pins


@contextmanager
def broker(home):
    if not approved(): raise PermissionError('missing isolated search authorization')
    import search_grants
    pins=originals(search_grants.commissioned())
    with (home/'search-subjects').open('x') as out:json.dump(pins,out)
    account=pwd.getpwnam('p0-ca')
    path=home/'search-broker'
    (home/'search-counts.json').symlink_to(COUNTERS)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(path));path.chmod(0o600);os.chown(path,account.pw_uid,account.pw_gid)
        server.listen(1)
        with subprocess.Popen([sys.executable,'-IB',__file__,str(server.fileno())],pass_fds=(server.fileno(),),
                              stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as child:
            try:
                yield
                if child.wait(timeout=10) or originals(search_grants.commissioned())!=pins:
                    raise RuntimeError('incomplete or changed native search broker')
            finally:
                if child.poll() is None: child.kill()
                path.unlink(missing_ok=True)


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'workplace/tests'))
    import search_grants
    if not approved(): sys.exit(1)
    realm=search_grants.commissioned()
    with socket.socket(fileno=int(sys.argv[1])) as listener:
        listener.settimeout(3600)
        with listener.accept()[0] as client:
            if struct.unpack('3i',client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=pwd.getpwnam('p0-ca').pw_uid:
                sys.exit(1)
            client.settimeout(600)
            with client.makefile('rwb',buffering=0) as wire:
                search_grants.paired(wire,realm,functools.partial(search_grants.exchange,local=True))
