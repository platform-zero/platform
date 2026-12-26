"""Memcached ephemeral restart contract, only called by the disposable fresh runner."""
import secrets
import subprocess

from cache_read import NAME, isolated
import provider_guard as guard


def call(*args, data=None):
    return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          check=True,timeout=guard.bound(150)).stdout


def exchange(cid, request, expected):
    answer = call('podman','exec','-i',cid,'nc','-w','3','127.0.0.1','11211',data=request+b'quit\r\n')
    if answer!=expected:
        raise RuntimeError('cache response mismatch')


def exercise(boundary=None):
    op=guard.procedure(4)
    cid=op.once('isolated',isolated)
    if boundary:boundary(cid)
    guard.publish(4,1)
    key = b'p0-ca-'+secrets.token_hex(16).encode()
    value = secrets.token_hex(16).encode()
    get = b'get '+key+b'\r\n'
    op.once('add',exchange,cid,b'add '+key+b' 0 3600 32\r\n'+value+b'\r\n',b'STORED\r\n')
    op.once('read',exchange,cid,get,b'VALUE '+key+b' 0 32\r\n'+value+b'\r\nEND\r\n')
    if boundary:boundary(cid)
    guard.publish(4,2)
    op.once('replace',call,'systemctl','restart',NAME+'.service')
    replacement = isolated()
    if cid==replacement:
        raise RuntimeError('cache not replaced')
    op.once('miss',exchange,replacement,get,b'END\r\n')
    guard.publish(4,3)
    # Distinguish a responsive empty cache from a cache that refuses all writes.
    op.once('rewrite',exchange,replacement,b'add '+key+b' 0 60 32\r\n'+value+b'\r\n',b'STORED\r\n')
    op.once('delete',exchange,replacement,b'delete '+key+b'\r\n',b'DELETED\r\n')
    op.finish()
    return replacement
