"""Fail before authentication if the OCI client is not confined as requested."""
import hashlib
import os
from pathlib import Path
import sys


def check_edit(path,pin):
    required=os.ST_RDONLY|os.ST_NODEV|os.ST_NOSUID|os.ST_NOEXEC
    if (path.is_symlink() or not path.is_file() or os.statvfs(path).f_flag & required != required
            or hashlib.sha256(path.read_bytes()).hexdigest()!=pin):
        raise PermissionError('missing or changed development mount')


def enter(command):
    status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines())
    home = Path(os.environ['PW_SITE'])
    phone = 'ANDROID_HOME' in os.environ
    if (not os.geteuid() or not os.getegid() or int(status['NoNewPrivs'])!=1 or int(status['Seccomp'])!=2
            or any(int(status[field],16) for field in ('CapEff','CapBnd','CapPrm','CapAmb'))
            or not os.statvfs('/').f_flag & os.ST_RDONLY or not Path('/run/.containerenv').exists()
            or home.parent!=Path('/dev/shm') or str(home)!=os.environ['HOME'] or home.stat().st_uid!=os.geteuid()
            or any(os.path.lexists(path) for path in ('/run/podman/podman.sock','/var/lib/p0','/run/credentials',
                   '/run/p0-ca-grants','/run/p0-ca-fresh','/run/docker.sock'))
            or Path('/dev/kvm').is_char_device()!=phone
            or (phone and not os.statvfs('/opt/p0-android').f_flag & os.ST_RDONLY)):
        raise PermissionError('unconfined CA client')
    if 'P0_DEV_FILE' in os.environ or 'P0_DEV_SHA256' in os.environ:
        check_edit(Path(os.environ.pop('P0_DEV_FILE')),os.environ.pop('P0_DEV_SHA256'))
    if os.environ.get('P0_CA_SUPERVISED')=='1':
        if not all((Path('/run/p0-progress')/k).is_fifo() for k in ('events','proof')):
            raise PermissionError('missing supervisor')
        os.environ['NODE_OPTIONS']='--require='+str(Path(__file__).with_name('progress.cjs'))
    os.umask(0o077)
    os.execvp(command[0],command)


if __name__=='__main__':
    try:
        enter(sys.argv[1:])
    except Exception:
        sys.exit(119)
