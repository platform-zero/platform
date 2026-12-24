"""Rotate only completed, standalone templates in an enrolled private scratch pool."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import sys
import tempfile

KEEP = 3
ROLES = ('services', 'workplace')
MARKER = '.p0-disposable'


def require(ok):
    if not ok:
        raise ValueError('unsafe disposable disk or inventory')


def valid_name(name):
    require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*\.qcow2', name))


def identity(st):
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def standalone(fd):
    # v3 output of make-uefi-qcow2.sh: no backing chain, snapshots, external
    # data, encryption or incompatible features. Never follow an image link.
    header = os.pread(fd, 104, 0)
    return (len(header) == 104 and header[:8] == b'QFI\xfb\0\0\0\3' and
            not any(header[8:20]+header[32:36]+header[60:80]) and
            struct.unpack_from('>Q', header, 24)[0] > 0)


def private(directory):
    st=directory.lstat()
    require(directory.resolve(strict=True)==directory and st.st_uid==os.geteuid() and
            st.st_mode==stat.S_IFDIR|0o700)
    return st


@contextmanager
def inventory(pool, init=False):
    root=private(pool)
    folder=pool/MARKER
    if init:
        folder.mkdir(mode=0o700)
    private(folder)
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        path=folder/'inventory.json'
        def save(rows):
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as out:
                out.write((json.dumps([1,root.st_dev,root.st_ino,rows],sort_keys=True)+'\n').encode())
                out.flush();os.fsync(out.fileno())
            os.replace(out.name,path)
            os.fsync(fd)
        if init:
            save([])
        st=path.lstat()
        require(st.st_mode==stat.S_IFREG|0o600 and st.st_nlink==1 and st.st_uid==os.geteuid() and st.st_size<=4*1024**2)
        data=path.read_bytes()
        version,dev,ino,rows=json.loads(data)
        require((version,dev,ino)==(1,root.st_dev,root.st_ino) and isinstance(rows,list))
        require(data==(json.dumps([1,dev,ino,rows],sort_keys=True)+'\n').encode())
        seen=set()
        for row in rows:
            require(isinstance(row,dict) and set(row)=={'name','role','held','identity'})
            valid_name(row['name'])
            require(row['role'] in ROLES and row['name'] not in seen and type(row['held']) is bool and
                    len(row['identity'])==5 and all(type(x) is int for x in row['identity']))
            seen.add(row['name'])
        yield rows,save
    finally:
        os.close(fd)


def regular(st):
    return st.st_uid==os.geteuid() and st.st_nlink==1 and st.st_mode in (stat.S_IFREG|0o644,stat.S_IFREG|0o600)


def register(pool, rows, role, name, held):
    valid_name(name)
    require(role in ROLES and not any(row['name']==name for row in rows))
    path=pool/name
    st=path.lstat()
    require(regular(st))
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as f:
        require(standalone(f.fileno()) and identity(os.fstat(f.fileno()))==identity(st))
    rows.append(dict(name=name,role=role,identity=identity(st),held=held))


def retire(path, expected):
    # Exclusive kernel lease also protects against non-cooperating openers.
    # If the filesystem cannot prove exclusivity, leave the file in place.
    valid_name(path.name)
    st=path.lstat()
    require(regular(st) and identity(st)==expected)
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    previous=signal.signal(signal.SIGIO,signal.SIG_IGN)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_WRLCK)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN,errno.EACCES,errno.EBUSY):return False
            raise
        require(standalone(fd))
        require(identity(os.fstat(fd))==expected==identity(path.lstat()))
        if fcntl.fcntl(fd,fcntl.F_GETLEASE)!=fcntl.F_WRLCK:return False
        path.unlink()
        return True
    finally:
        os.close(fd)
        signal.signal(signal.SIGIO,previous)


def rotate(pool,rows,save,apply):
    # Order is successful enrollment, not filename, mtime or last access.
    counts=dict.fromkeys(ROLES,0)
    expired=[]
    for row in reversed(rows):
        path=pool/row['name']
        if not os.path.lexists(path):continue
        st=path.lstat()
        if not regular(st) or identity(st)!=row['identity']:
            print('protected: changed',path,file=sys.stderr)
            continue
        if row['held']:continue
        counts[row['role']]+=1
        if counts[row['role']]>KEEP:expired.append(row)
    for row in reversed(expired):
        path=pool/row['name']
        status='would prune'
        if apply:status='pruned' if retire(path,row['identity']) else 'protected: busy'
        print(status,row['role'],path,file=sys.stderr)
    if apply:save([r for r in rows if os.path.lexists(pool/r['name'])])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pool',type=Path)
    commands=parser.add_subparsers(dest='action',required=True)
    for action in ('init','plan','prune'):commands.add_parser(action)
    for action in ('hold','release','record'):
        cmd=commands.add_parser(action)
        if action=='record':
            cmd.add_argument('role',choices=ROLES)
            cmd.add_argument('--held',action='store_true')
        cmd.add_argument('name')
    args=parser.parse_args()
    pool=args.pool.absolute()
    with inventory(pool,args.action=='init') as (rows,save):
        if args.action=='init':return
        if args.action=='record':
            register(pool,rows,args.role,args.name,args.held)
            save(rows)
        if args.action in ('hold','release'):
            row,=[r for r in rows if r['name']==args.name]
            require(identity((pool/args.name).lstat())==row['identity'])
            row['held']=args.action=='hold'
            save(rows)
            if row['held']:return
        rotate(pool,rows,save,args.action!='plan')


if __name__=='__main__':main()
