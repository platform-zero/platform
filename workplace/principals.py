"""Private commissioning receipts, not a shared account service, ACL or credential store.

A trusted controller reserves an independently verified principal before the one
external create call. A missing response leaves the reservation for reconciliation.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
from urllib.parse import urlsplit

FILE='principals.json'
LIMIT=1024*1024


def require(ok):
    if not ok: raise PermissionError('invalid application binding')


def key(service,origin,principal):
    require(re.fullmatch('[a-z][a-z0-9-]{0,39}',service) and set(principal)=={'issuer','sub'})
    issuer,subject=principal['issuer'],principal['sub']
    for value in (issuer,origin):
        require(isinstance(value,str) and re.fullmatch(r'https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:/[A-Za-z0-9._~-]+)*',value))
        url=urlsplit(value)
        require(url.hostname and url.port!=443 and not any(s in ('.','..') for s in url.path.split('/')))
    require(not urlsplit(origin).path and isinstance(subject,str) and re.fullmatch(r'[^\x00-\x20\x7f]{1,255}',subject))
    return service,origin,issuer,subject


def encode(rows):
    ids=set()
    for (service,origin,issuer,subject),native in rows.items():
        key(service,origin,{'issuer':issuer,'sub':subject})
        if native is not None:
            require(isinstance(native,str) and re.fullmatch(r'[A-Za-z0-9@_.:+-]{1,255}',native))
            identity=(service,origin,native)
            require(identity not in ids)
            ids.add(identity)
    raw=json.dumps([list(k)+[rows[k]] for k in sorted(rows)],separators=(',',':')).encode()+b'\n'
    require(len(raw)<=LIMIT)
    return raw


@contextmanager
def locked(directory,*,write):
    # Lock the directory, not the snapshot inode which changes on publication.
    fd=os.open(Path(directory),os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        meta=os.fstat(fd)
        require(meta.st_uid==os.geteuid() and stat.S_IMODE(meta.st_mode)==0o700)
        fcntl.flock(fd,fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield fd
    finally:
        os.close(fd)


def load(fd):
    with os.fdopen(os.open(FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as stream:
        meta=os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_uid==os.geteuid()
                and stat.S_IMODE(meta.st_mode)==0o600 and 0<meta.st_size<=LIMIT)
        raw=stream.read(LIMIT+1)
    rows={tuple(row[:4]):row[4] for row in json.loads(raw)}
    require(encode(rows)==raw)  # includes duplicate, extra-field and truncated record rejection
    return rows


def publish(fd,rows,*,initial=False):
    raw=encode(rows)
    name=FILE if initial else '.pending-'+secrets.token_hex(16)
    with os.fdopen(os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd),'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if not initial:os.replace(name,FILE,src_dir_fd=fd,dst_dir_fd=fd)
    os.fsync(fd)


def initialize(directory):
    """First installation only. No implicit creation on a returning site."""
    with locked(directory,write=True) as fd: publish(fd,{},initial=True)


def records(directory):
    with locked(directory,write=False) as fd:
        return [(*fields,value) for fields,value in load(fd).items()]


def provision(directory,service,origin,principal,create):
    """create() must independently read back a newly created native immutable ID."""
    fields=key(service,origin,principal)
    with locked(directory,write=True) as fd:
        rows=load(fd)
        require(fields not in rows)
        rows[fields]=None
        publish(fd,rows)
    native=create()
    require(native is not None)
    with locked(directory,write=True) as fd:
        rows=load(fd)
        require(fields in rows and rows[fields] is None)
        rows[fields]=native
        publish(fd,rows)
    return native


def lookup(directory,service,origin,principal):
    fields=key(service,origin,principal)
    with locked(directory,write=False) as fd:
        value=load(fd).get(fields)
        require(value is not None)
        return value
