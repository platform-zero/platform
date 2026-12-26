"""AOF and list semantics on a disposable, explicitly authorized Seafile site."""
from pathlib import Path
import re
import secrets

from cache_case import call
import provider_guard as guard
from database_probe import valkey

NAME = 'p0v3-vm-valkey'
VOLUMES = Path('/var/lib/p0/volumes')
# The mounted ACL never leaves the container. Use the existing key-scoped
# principal, never an admin or a real job queue. No CLI password arguments.
CLIENT = r'''set -eu
while read -r tag user enabled password rest; do
    if [ "$tag $user $enabled" = 'user seafile on' ]; then
        case $password in '>'*) REDISCLI_AUTH=${password#?};; *) exit 1;; esac
        test "${#REDISCLI_AUTH}" = 64
        export REDISCLI_AUTH
        exec valkey-cli --raw --user seafile -h 127.0.0.1 "$@"
    fi
done </etc/valkey/users.acl
exit 1'''


def current():
    cid = call('podman','inspect','--type','container','--format','{{.Id}}',NAME).strip()
    if not re.fullmatch(rb'[a-f0-9]{64}',cid) or not valkey(VOLUMES):
        raise RuntimeError('Valkey identity or persistence policy')
    return cid.decode('ascii')


def exchange(cid, *args):
    return call('podman','exec',cid,'/bin/sh','-ec',CLIENT,'ca',*args)


def exercise(boundary=None):
    nonce = secrets.token_hex(16)
    key = 'app:seafile:p0-ca:'+nonce
    queue = key+':queue'
    cid = current()
    if boundary:boundary(cid)

    def expect(reply, *args):
        if exchange(cid,*args)!=reply.encode()+b'\n':
            raise RuntimeError('unexpected Valkey reply')

    def authorized():
        expect('PONG','PING')
        if not exchange(cid,'GET','p0:assurance:permission').startswith(b'NOPERM '):
            raise RuntimeError('missing key boundary')

    op=guard.procedure(5)
    with op.step('acl'):
        authorized()
        expect('0','EXISTS',queue)
    guard.publish(5,1)
    op.once('store',expect,'OK','SET',key,nonce,'NX','EX','900')
    with op.step('queue'):
        expect('2','RPUSH',queue,'first',nonce)
        expect('1','EXPIRE',queue,'900')
    with op.step('pop'):
        expect('first','LPOP',queue)
        expect('1','LLEN',queue)
        expect(nonce,'GET',key)
    if boundary:boundary(cid)
    guard.publish(5,2)
    op.once('replace',call,'systemctl','restart',NAME+'.service')
    original,cid = cid,current()
    if original==cid:
        raise RuntimeError('Valkey was not replaced')
    with op.step('retained'):
        authorized()
        expect(nonce,'GET',key)
        expect('1','LLEN',queue)
    with op.step('consume'):
        expect(nonce,'LPOP',queue)
        expect('0','EXISTS',queue)
    guard.publish(5,3)
    with op.step('cleanup'):
        expect('1','DEL',key)
        expect('0','EXISTS',key)
    op.finish()
    return cid
