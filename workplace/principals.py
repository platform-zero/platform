"""Local application account receipts, not an ACL or credential store.

Use only from a trusted controller with an independently verified principal and
an approved site. Commit intent before the one external account creation call.
An uncertain response leaves a pending record for operator reconciliation.
"""
from contextlib import contextmanager, closing
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import urlsplit


def require(ok):
    if not ok: raise PermissionError('invalid application binding')


def location(directory):
    root=Path(directory)
    meta=root.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid() and not meta.st_mode&0o077)
    return root/'principals.sqlite'


def initialize(directory):
    """First installation only. No implicit creation on a returning site."""
    path=location(directory)
    os.close(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600))
    with database(directory) as db:
        db.execute('''CREATE TABLE account (
            service TEXT NOT NULL, origin TEXT NOT NULL, issuer TEXT NOT NULL,
            subject TEXT NOT NULL, native TEXT,
            PRIMARY KEY (service,origin,issuer,subject), UNIQUE (service,origin,native)
        ) WITHOUT ROWID''')


@contextmanager
def database(directory):
    path=location(directory)
    meta=path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_uid==os.geteuid()
            and stat.S_IMODE(meta.st_mode)==0o600)
    with closing(sqlite3.connect(path.absolute().as_uri()+'?mode=rw',uri=True)) as db:
        db.execute('PRAGMA synchronous=FULL')
        with db: yield db


def key(service,origin,principal):
    require(re.fullmatch('[a-z][a-z0-9-]{0,39}',service) and set(principal)=={'issuer','sub'})
    issuer,subject=principal['issuer'],principal['sub']
    for value in (issuer,origin):
        require(isinstance(value,str) and re.fullmatch(r'https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:/[A-Za-z0-9._~-]+)*',value))
        url=urlsplit(value)
        require(url.hostname and url.port!=443 and not any(s in ('.','..') for s in url.path.split('/')))
    require(not urlsplit(origin).path and isinstance(subject,str) and re.fullmatch(r'[^\x00-\x20\x7f]{1,255}',subject))
    return service,origin,issuer,subject


MATCH='service=? AND origin=? AND issuer=? AND subject=?'


def provision(directory,service,origin,principal,create):
    """create() must independently read back a newly created native immutable ID."""
    fields=key(service,origin,principal)
    with database(directory) as db:
        db.execute('INSERT INTO account VALUES (?,?,?,?,NULL)',fields)
    native=create()
    require(isinstance(native,str) and re.fullmatch(r'[A-Za-z0-9@_.:+-]{1,255}',native))
    with database(directory) as db:
        require(db.execute('UPDATE account SET native=? WHERE native IS NULL AND '+MATCH,(native,*fields)).rowcount==1)
    return native


def lookup(directory,service,origin,principal):
    fields=key(service,origin,principal)
    with database(directory) as db:
        row=db.execute('SELECT native FROM account WHERE '+MATCH,fields).fetchone()
        require(row and row[0] is not None)
        return row[0]
