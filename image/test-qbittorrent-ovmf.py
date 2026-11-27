#!/usr/bin/env python3
"""Cumulative direct seed plus native, trackerless, guest-local BitTorrent proof."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import re
import resource
import runpy
import signal
import socket
from tempfile import TemporaryDirectory
import time
import urllib.parse
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / 'test-openbao-ovmf.py'))
boot, call, digest, need, ResponseSocket = (common[k] for k in ('boot', 'call', 'digest', 'need', 'ResponseSocket'))
preflight = runpy.run_path(str(HERE / 'test-appliance-seed.py'))['preflight']
GIB = 1024**3


def bencode(value):
    if isinstance(value, bytes):
        return str(len(value)).encode() + b':' + value
    if isinstance(value, int):
        return f'i{value}e'.encode()
    return b'd' + b''.join(bencode(k) + bencode(value[k]) for k in sorted(value)) + b'e'


class Client:
    def __init__(self, wire, port):
        self.wire, self.port, self.cookie = wire, port, None

    def request(self, path, *, form=None, raw=None, mime=None, expected=200):
        origin = f'http://127.0.0.1:{self.port}'
        if form is not None:
            raw = urllib.parse.urlencode(form).encode()
            mime = 'application/x-www-form-urlencoded'
        headers = [f'{"GET" if raw is None else "POST"} /api/v2/{path} HTTP/1.1',
                   f'Host: 127.0.0.1:{self.port}', f'Origin: {origin}', f'Referer: {origin}/', 'Connection: close']
        if raw is not None:
            headers.extend([f'Content-Length: {len(raw)}', f'Content-Type: {mime}'])
        if self.cookie:
            headers.append('Cookie: ' + self.cookie)
        packet = base64.b64encode('\r\n'.join(headers).encode() + b'\r\n\r\n' + (raw or b''))
        self.wire.write(str(self.port).encode() + b' ' + packet + b'\n')
        self.wire.flush()
        reply = base64.b64decode(self.wire.readline(43694).strip(), validate=True)
        if not reply:
            raise ConnectionError('no native Web API response')
        need(len(reply) <= 32768, 'oversized Web API response')
        response = HTTPResponse(ResponseSocket(reply))
        response.begin()
        need(response.status == expected, f'qBittorrent {path}: HTTP {response.status}, expected {expected}')
        cookie = response.getheader('Set-Cookie')
        if cookie:
            sid = cookie.split(';', 1)[0]
            need(re.fullmatch(rf'QBT_SID_{self.port}=[A-Za-z0-9+/]{{32}}', sid) is not None, 'invalid native session cookie')
            self.cookie = sid
        return response.read(32769)

    def login(self, password):
        self.request('auth/login', form={'username': 'p0operator', 'password': password}, expected=204)
        need(self.cookie is not None, 'valid native login did not issue a session')
        prefs = json.loads(self.request('app/preferences'))
        need(all(prefs[k] is False for k in ('dht', 'pex', 'lsd', 'upnp', 'bypass_local_auth', 'bypass_auth_subnet_whitelist_enabled',
                                             'resolve_peer_host_names')),
             'discovery, forwarding or authentication bypass enabled')
        need(prefs['web_ui_address'] == '127.0.0.1' and prefs['web_ui_upnp'] is False and
             prefs['web_ui_host_header_validation_enabled'] is True and prefs['web_ui_csrf_protection_enabled'] is True,
             'unexpected Web UI policy')

    def add(self, torrent, info_hash):
        boundary = 'p0-closed-torrent'
        raw = (f'--{boundary}\r\nContent-Disposition: form-data; name="torrents"; filename="fixture.torrent"\r\n'
               'Content-Type: application/x-bittorrent\r\n\r\n').encode() + torrent + f'\r\n--{boundary}--\r\n'.encode()
        result = json.loads(self.request('torrents/add', raw=raw, mime='multipart/form-data; boundary=' + boundary))
        need(result == {'success_count': 1, 'failure_count': 0, 'pending_count': 0, 'added_torrent_ids': [info_hash]},
             'native API did not add exactly the fixture torrent')


def eventually(predicate, attempts=35):
    for _ in range(attempts):
        try:
            result = predicate()
            if result:
                return result
        except ConnectionError:
            pass
        time.sleep(0.5)
    raise RuntimeError('native peer condition did not converge')


@contextmanager
def session(link):
    with link.makefile('rwb') as wire:
        try:
            yield wire
        except BaseException:
            # Let the guest reap its owned peer before QMP shuts the appliance down.
            try:
                wire.write(b'ABORT -\n')
                wire.flush()
                wire.readline(16)
            except (OSError, ValueError):
                pass
            raise


def observe(path, origin):
    payload = bytes(131072)
    witness = hashlib.sha256(payload).hexdigest()
    info = {b'name': b'p0-peer.bin', b'length': len(payload), b'piece length': len(payload),
            b'pieces': hashlib.sha1(payload).digest(), b'private': 1}
    info_hash = hashlib.sha1(bencode(info)).hexdigest()
    torrent = bencode({b'info': info})
    with socket.socket(socket.AF_UNIX) as link:
        link.settimeout(15)
        link.connect(str(path))
        with session(link) as wire:
            need(wire.readline(32) == b'P0-QBIT-WIRE\n', 'missing private guest channel')
            password = wire.readline(66).strip().decode()
            need(re.fullmatch(r'[0-9a-f]{64}', password) is not None, 'invalid fixture credential')
            client = Client(wire, 8088)
            client.request('app/preferences', expected=403)
            if origin:
                client.request('auth/login', form={'username': 'p0operator', 'password': '0' * 64}, expected=401)
                need(client.cookie is None, 'wrong native password unexpectedly returned a session')
                client.request('app/preferences', expected=403)
                print('qBittorrent denied anonymous API and wrong login (403 / 401)', flush=True)
            client.login(password)
            print('qBittorrent authenticated native API and verified disabled discovery and forwarding', flush=True)

            def state(peer):
                items = json.loads(peer.request('torrents/info?hashes=' + info_hash))
                return items[0] if items else {}

            if origin:
                seeder = Client(wire, 8089)
                eventually(lambda: (seeder.login(password), True)[1], attempts=8)
                seeder.add(torrent, info_hash)
                eventually(lambda: state(seeder).get('progress') == 1)
                client.add(torrent, info_hash)
                eventually(lambda: state(client).get('progress') == 0)
                for peer in (seeder, client):
                    trackers = json.loads(peer.request('torrents/trackers?hash=' + info_hash))
                    need(all(t['url'].startswith('** [') and t['url'].endswith('] **') for t in trackers), 'non-local tracker found')
                result = json.loads(client.request('torrents/addPeers', form={'hashes': info_hash, 'peers': '127.0.0.1:16882'}))
                need(result == {info_hash: {'added': 1, 'failed': 0}}, 'native API did not add the single explicit peer')

            def transferred():
                s = state(client)
                return s and s['progress'] == 1 and max(s['downloaded'], s['downloaded_session']) >= len(payload)

            eventually(transferred)
            wire.write(f'DONE {witness}\n'.encode())
            wire.flush()
            need(wire.readline(16) == b'DONE\n', 'receiver disk digest did not match')
    print(f'qBittorrent {"transferred 131072 trackerless bytes" if origin else "retained native session and bytes"}; SHA-256 {witness}', flush=True)


def diagnostics(work, root, site):
    for origin, phase in [(True, 'qbit-origin'), (False, 'qbit-retained')]:
        custody = work / (phase + '.wire')
        try:
            boot(work, root, site, phase, 'P0-QBIT ready', phase, while_running=lambda: observe(custody, origin),
                 observer=HERE / 'tests/qbittorrent-probe.sh', memory_mib=4096, custody=custody)
        finally:
            custody.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('root', 'bundle', 'key', 'work'):
        parser.add_argument(argument, type=Path)
    a = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    root, bundle, key, work = (p.resolve() for p in (a.root, a.bundle, a.key, a.work))
    preflight(work.parent, idle_swap_mib=512, proof_gib=14)
    work.mkdir(mode=0o700)
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, key])
    manifest = digest(bundle / 'bundle.json')
    root_digest = digest(root)
    print(f'QCOW2 SHA-256 {root_digest}; sequence 9 manifest {manifest}', flush=True)
    with TemporaryDirectory(dir=work, prefix='scratch.') as tmp:
        scratch = Path(tmp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(str(uuid.uuid4()) + '\n')
        site = scratch / 'site.raw'
        with site.open('xb') as out:
            out.truncate(12 * GIB)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, site])
        boot(work, root, site, 'seed-release', f'active sequence=9 manifest={manifest}', memory_mib=4096, boot_seconds=360)
        diagnostics(work, root, site)
        call(['e2fsck', '-fn', site])
    need(root_digest == digest(root), 'immutable root changed')
    print('PASS: wave 9 cumulative admission, native qBittorrent authorization, closed transfer and retained restart', flush=True)


if __name__ == '__main__':
    main()
