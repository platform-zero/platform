"""Memcached ephemeral restart contract, only called by the disposable fresh runner."""
import secrets
import subprocess

from cache_read import NAME, isolated


def call(*args, data=None):
    return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          check=True,timeout=150).stdout


def exchange(cid, request, expected):
    answer = call('podman','exec','-i',cid,'nc','-w','3','127.0.0.1','11211',data=request+b'quit\r\n')
    if answer!=expected:
        raise RuntimeError('cache response mismatch')


def exercise(boundary=None):
    cid = isolated()
    if boundary:boundary(cid)
    key = b'p0-ca-'+secrets.token_hex(16).encode()
    value = secrets.token_hex(16).encode()
    get = b'get '+key+b'\r\n'
    exchange(cid,b'add '+key+b' 0 3600 32\r\n'+value+b'\r\n',b'STORED\r\n')
    exchange(cid,get,b'VALUE '+key+b' 0 32\r\n'+value+b'\r\nEND\r\n')
    if boundary:boundary(cid)
    call('systemctl','restart',NAME+'.service')
    replacement = isolated()
    if cid==replacement:
        raise RuntimeError('cache not replaced')
    exchange(replacement,get,b'END\r\n')
    # Distinguish a responsive empty cache from a cache that refuses all writes.
    exchange(replacement,b'add '+key+b' 0 60 32\r\n'+value+b'\r\n',b'STORED\r\n')
    exchange(replacement,b'delete '+key+b'\r\n',b'DELETED\r\n')
    return replacement
