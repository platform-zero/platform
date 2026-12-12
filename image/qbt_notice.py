"""Operator-local standing qBittorrent decision (not part of the guest image)."""
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

# Source-reviewed, identical notice text in release-5.3.0 and release-5.3.1.
# A later version or changed notice does not inherit either decision.
DEFAULT_VERSION = '5.3.0'
NOTICE_BODY = b'qBittorrent is a file sharing program. When you run a torrent, its data will be made available to others by means of upload. Any content you share is your sole responsibility.\n'
REVIEWED_NOTICES = {version: f'qBittorrent {version}: '.encode('ascii') + NOTICE_BODY
                    for version in (DEFAULT_VERSION, '5.3.1')}
NOTICE = REVIEWED_NOTICES[DEFAULT_VERSION]


def notice_for(version):
    if version not in REVIEWED_NOTICES:
        raise ValueError('unreviewed qBittorrent notice version')
    return REVIEWED_NOTICES[version]


def location(version=DEFAULT_VERSION):
    notice_for(version)
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')
    if not base.is_absolute(): raise ValueError('XDG_CONFIG_HOME must be absolute')
    name = 'qbittorrent-notice' if version == DEFAULT_VERSION else f'qbittorrent-notice-{version}'
    return base/'p0'/name


def saved(version=DEFAULT_VERSION):
    notice = notice_for(version)
    p = location(version)
    try:
        parent = p.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022: return False
        fd = os.open(p, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError: return False
    with os.fdopen(fd,'rb') as f:
        s = os.fstat(fd)
        return (stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1 and
                stat.S_IMODE(s.st_mode) == 0o600 and f.read(len(notice)+1) == notice)


def remember(version=DEFAULT_VERSION):
    notice = notice_for(version)
    p=location(version); p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if saved(version): return
    if p.parent.is_symlink() or p.parent.stat().st_uid != os.getuid() or p.parent.stat().st_mode & 0o022:
        raise ValueError('unsafe operator preference directory')
    with NamedTemporaryFile(dir=p.parent) as f:
        f.write(notice); f.flush(); os.fsync(f.fileno()); os.link(f.name,p)
    assert saved(version)


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=NOTICE_BODY.decode().strip())
    parser.add_argument('--remember-acceptance',action='store_true',required=True)
    parser.add_argument('--version',choices=REVIEWED_NOTICES,default=DEFAULT_VERSION,
                        help='reviewed version to record (default: %(default)s)')
    args=parser.parse_args(); remember(args.version); print(location(args.version))
