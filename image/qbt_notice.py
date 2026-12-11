"""Operator-local standing qBittorrent decision (not part of the guest image)."""
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

# A change to the reviewed notice requires a new decision.
NOTICE = b'qBittorrent 5.3.0: qBittorrent is a file sharing program. When you run a torrent, its data will be made available to others by means of upload. Any content you share is your sole responsibility.\n'

def location():
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')
    if not base.is_absolute(): raise ValueError('XDG_CONFIG_HOME must be absolute')
    return base/'p0'/'qbittorrent-notice'

def saved():
    p = location()
    try:
        parent = p.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022: return False
        fd = os.open(p, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError: return False
    with os.fdopen(fd,'rb') as f:
        s = os.fstat(fd)
        return (stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1 and
                stat.S_IMODE(s.st_mode) == 0o600 and f.read(len(NOTICE)+1) == NOTICE)

def remember():
    p=location(); p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if saved(): return
    if p.parent.is_symlink() or p.parent.stat().st_uid != os.getuid() or p.parent.stat().st_mode & 0o022:
        raise ValueError('unsafe operator preference directory')
    with NamedTemporaryFile(dir=p.parent) as f:
        f.write(NOTICE); f.flush(); os.fsync(f.fileno()); os.link(f.name,p)
    assert saved()

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=NOTICE.decode().strip())
    parser.add_argument('--remember-acceptance',action='store_true',required=True)
    parser.parse_args(); remember(); print(location())
