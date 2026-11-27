#!/usr/bin/env python3
"""Disposable production-mode OpenBao Raft and off-guest unseal custody proof."""
import argparse
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import resource
import runpy
import secrets
import shutil
import signal
import socket
import time
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / 'test-cold-recovery-ovmf.py'))
boot, call, digest, need = (common[k] for k in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3


class ResponseSocket:
    def __init__(self, data):
        self.data = data

    def makefile(self, mode):
        need(mode == 'rb', 'invalid response stream')
        return io.BytesIO(self.data)


def request(wire, method, path, expected, data=None, token=None):
    payload = b'' if data is None else json.dumps(data).encode()
    headers = [f'{method} /v1/{path} HTTP/1.0', 'Host: 127.0.0.1:8200', 'Connection: close',
               f'Content-Length: {len(payload)}']
    if payload:
        headers.append('Content-Type: application/json')
    if token:
        headers.append(f'X-Vault-Token: {token}')
    wire.write(base64.b64encode('\r\n'.join(headers).encode() + b'\r\n\r\n' + payload) + b'\n')
    wire.flush()
    raw = base64.b64decode(wire.readline(43694).strip(), validate=True)
    need(0 < len(raw) <= 32768, 'invalid private TLS response size')
    response = http.client.HTTPResponse(ResponseSocket(raw))
    response.begin()
    need(response.status == expected, f'OpenBao {method} {path}: HTTP {response.status}, expected {expected}')
    content = response.read(32769)
    return json.loads(content) if content else None


def unseal(wire, shares):
    for i, key in enumerate(shares[:2]):
        reply = request(wire, 'PUT', 'sys/unseal', 200, {'key': key})
        need(reply['sealed'] == (i == 0), 'unseal threshold did not hold')
    for _ in range(10):
        if request(wire, 'GET', 'sys/leader', 200)['is_self']:
            return
        time.sleep(0.5)
    raise RuntimeError('local Raft node did not become leader')


def custody_session():
    """Returns a single disposable custodian shared by origin and restore boots."""
    witness = secrets.token_hex(32)
    witness_hash = hashlib.sha256(witness.encode()).hexdigest()
    app_token = None
    shares = None
    path = 'cubbyhole/p0-witness'

    def operate(custody, origin):
        nonlocal app_token, shares
        with socket.socket(socket.AF_UNIX) as link:
            link.settimeout(45)
            link.connect(str(custody))
            with link.makefile('rwb') as wire:
                need(wire.readline(32) == b'P0-BAO-WIRE\n', 'private custody channel did not become ready')
                status = request(wire, 'GET', 'sys/seal-status', 200)
                need(status['storage_type'] == 'raft' and status['sealed'] and
                     status['initialized'] == (not origin), 'unexpected Raft seal state')
                if origin:
                    init = request(wire, 'PUT', 'sys/init', 200, {'secret_shares': 3, 'secret_threshold': 2})
                    shares = init['keys_base64']
                    root_token = init.pop('root_token')
                    need(len(shares) == 3 and len(set(shares)) == 3, 'did not receive three distinct shares')
                    unseal(wire, shares)
                    request(wire, 'PUT', 'sys/policies/acl/p0fixture', 204,
                            {'policy': 'path "' + path + '" { capabilities = ["create", "update", "read"] }'}, root_token)
                    app_token = request(wire, 'POST', 'auth/token/create', 200,
                                        {'policies': ['p0fixture'], 'no_default_policy': True,
                                         'no_parent': True, 'ttl': '1h'}, root_token)['auth']['client_token']
                    request(wire, 'POST', 'auth/token/revoke-self', 204, {}, root_token)
                    request(wire, 'GET', 'sys/mounts', 403, token=root_token)
                    del root_token
                    request(wire, 'POST', path, 204, {'witness': witness}, app_token)
                else:
                    request(wire, 'GET', path, 503, token=app_token)
                    unseal(wire, shares)
                request(wire, 'GET', path, 403)
                request(wire, 'GET', 'sys/mounts', 403, token=app_token)
                result = request(wire, 'GET', path, 200, token=app_token)
                need(result['data']['witness'] == witness, 'unexpected scoped cubbyhole witness')
                wire.write(b'DONE\n')
                wire.flush()
                need(wire.readline(16) == b'DONE\n', 'guest did not acknowledge custody session')
        print(f"OpenBao {'initialized' if origin else 'restored'}: TLS, sealed Raft, 2-of-3 threshold, "
              f'scoped cubbyhole witness {witness_hash}, anonymous and administrative denials', flush=True)

    return operate


def proof(work, root, bundle, public_key):
    manifest = digest(bundle / 'bundle.json')
    root_hash = digest(root)
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, public_key])
    marker = f'active sequence=1 manifest={manifest}'
    operate = custody_session()
    with TemporaryDirectory(dir=work, prefix='scratch.') as temp:
        scratch = Path(temp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(str(uuid.uuid4()) + '\n')
        source, archive, restored, key = (scratch / name for name in ('source.raw', 'site.age', 'restored.raw', 'archive.key'))
        with source.open('xb') as fd:
            fd.truncate(2 * GIB)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, source])
        boot(work, root, source, 'seed', marker)

        def observe(site, phase, origin):
            custody = work / f'{phase}.custody'
            boot(work, root, site, phase, 'P0-BAO-CUSTODY ready', phase,
                 while_running=lambda: operate(custody, origin), observer=HERE / 'tests/openbao-probe.sh', custody=custody)

        observe(source, 'origin', True)
        call(['e2fsck', '-fn', source])
        source_hash = digest(source)
        call(['age-keygen', '-o', key], capture=True)
        recipient = call(['age-keygen', '-y', key], capture=True).strip()
        need(shutil.disk_usage(work).free >= 85 * GIB, 'need 85 GiB free before disposable backup')
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=300)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        need(shutil.disk_usage(work).free >= 83 * GIB, 'need 83 GiB free before disposable restore')
        call([HERE / 'cold-site.py', 'restore', archive, key, restored], timeout=300)
        need(not source.samefile(restored) and digest(restored) == source_hash, 'restore not a distinct exact copy')
        boot(work, root, restored, 'restore-release', marker)
        observe(restored, 'recover', False)
        call(['e2fsck', '-fn', restored])
        need(digest(source) == source_hash and digest(root) == root_hash, 'source or root changed')
        print(f'unchanged cold source {source_hash}; unchanged release root {root_hash}', flush=True)
    print('PASS: OpenBao native TLS/Raft, off-guest unseal, scoped cubbyhole and isolated encrypted restore (no OIDC)', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'public_key', 'work'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    work = a.work.absolute()
    root = a.root.resolve(strict=True)
    need(not any(c in str(p) for p in (root, work) for c in ',\n'), 'invalid QEMU path')
    free = shutil.disk_usage(work.parent).free
    need(free >= 88 * GIB, f'need 88 GiB available before provisioning (80 GiB reserve + 8 GiB proof); have {free} bytes')
    available = next(int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
                     if line.startswith('MemAvailable:'))
    need(available >= 6 * 1024**2, 'need at least 6 GiB available memory for 2 GiB guest')
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    work.mkdir()
    proof(work, root, a.bundle.resolve(strict=True), a.public_key.resolve(strict=True))


if __name__ == '__main__':
    main()
