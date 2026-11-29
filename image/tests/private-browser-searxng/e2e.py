"""Synthetic TLS/FTS and sandboxed Chromium only; never use guest material."""
import importlib.util
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace

import synthetic_https as synth

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'image'), str(ROOT / 'qualification/runners')]
spec = importlib.util.spec_from_file_location('transport', ROOT / 'image/test-private-browser-transport.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)
tr.admit_search_code()
import guest_searxng as app
import guest_https_relay as relay


def refused(error, action, *args):
    try:
        action(*args)
    except error:
        return
    raise AssertionError('negative case accepted')


def main():
    chrome, module = map(Path, sys.argv[1:3])
    chrome_sha = sys.argv[3]
    identity = relay.load_identity(tr.RUNNER, tr.RUNNER_SHA256)
    identity.bind_namespace()
    relay.admit_browser(chrome, chrome_sha, module)
    k = identity.browser_helper()
    with tempfile.TemporaryDirectory(dir='/tmp') as short:
        tmp = Path(short)
        pins, ctx = synth.certificates(tmp)
        owner = tmp / 'keycloak'
        owner.mkdir(mode=0o700)
        ca = (tmp / 'identity.pem').read_bytes()
        site = {'schemaVersion': 1, 'disposable': True, 'ownerLogin': identity.LOGIN, 'ownerEmail': identity.EMAIL,
                'subject': synth.SUB, 'caSha256': identity.sha(ca)}
        tr.private_file(owner / 'site.json', app.record(site))
        tr.private_file(owner / 'identity-ca.pem', ca)
        first = identity.intent_for(site, 'first-use')
        digest = k.save(owner / 'first-use.intent.json', first)
        k.save(owner / 'first-use.result.json', identity.result_for(first, digest))
        k.save(owner / 'enrolled-totp.json', {'firstUseIntentSha256': digest, 'seed': synth.SEED})
        tr.private_file(owner / 'replacement.txt', (synth.PASSWORD + '\n').encode())
        k.save(tmp / 'site-custody.json', {'site': site, 'siteId': synth.SUB, 'policySha256': '1' * 64,
                                          'leafDerSha256': pins[synth.AUTH]['leafDerSha256']})
        frame = b''.join((pins[h]['leafDerSha256'] + '\n').encode() for h in tr.SEARCH_HOSTS) + (tmp / 'caddy.pem').read_bytes()
        records = tmp / 'searxng'
        for op, sid, packet in [(b'P', 1, frame), (b'V', 0, frame), (b'P', 0, frame + b'extra'),
                                 (b'P', 0, frame[:195] + (tmp / 'caddy.key').read_bytes()),
                                 (b'P', 0, frame[:195] + (tmp / (synth.APP + '.pem')).read_bytes())]:
            refused(tr.TransportError, tr.accept_search_pins, tmp, 'first-use', op, sid, packet)
            assert not records.exists()
        tr.accept_search_pins(tmp, 'first-use', b'P', 0, frame)

        def call(op, phase, path=records, expected=0):
            lifecycle = next(p for p in tr.PHASES if tr.SEARCH_PHASE[p] == phase)
            native = tr.runner_command(SimpleNamespace(chromium_sha256=chrome_sha, playwright_module=module), chrome, lifecycle)
            cmd = tr.search_command(tmp, lifecycle, native, op)
            # Synthetic fixture only; no real enrollment or virtio alias.
            cmd[cmd.index('--fixture') + 1] = str(owner)
            cmd[cmd.index('--records') + 1] = str(path)
            proc = subprocess.run(cmd, timeout=420, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert proc.returncode == expected, (op, phase, proc.returncode)

        db = tmp / 'stored.db'
        with sqlite3.connect(db) as conn:
            conn.execute('create virtual table documents using fts5(title, url UNINDEXED)')
            conn.executemany('insert into documents values (?,?)', reversed(app.ROWS))
            conn.execute("insert into documents values ('Alpine botany', 'https://example.invalid/alpine')")
        server, events, fault, errors = synth.serve(ctx, db, k)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            authorities = {a: (tmp / (a + '.pem')).read_bytes() for a in ('identity', 'caddy')}
            trust_dir = tmp / 'trust'
            trust_dir.mkdir()
            for wrong in ({**pins[synth.APP], 'leafDerSha256': pins[synth.EDGE]['leafDerSha256']},
                          {**pins[synth.APP], 'authority': 'identity', 'caSha256': identity.sha(ca)}):
                refused((ValueError, OSError), relay.relay_trust, identity, trust_dir,
                        {**pins, synth.APP: wrong}, authorities)
            print('PASS negative: malformed frame, wrong served leaf and wrong CA', flush=True)
            for lifecycle, phase in tr.SEARCH_PHASE.items():
                if phase != 'install':
                    for changed in (b'2' * 64 + frame[64:], frame[:65] + b'2' * 64 + frame[129:],
                                    frame[:130] + b'2' * 64 + frame[194:], frame[:195] + ca):
                        refused(tr.TransportError, tr.accept_search_pins, tmp, lifecycle, b'P', 0, changed)
                    tr.accept_search_pins(tmp, lifecycle, b'P', 0, frame)
                call('run', phase)
                call('check', phase)
                print(f'PASS {phase}: sandboxed Chromium / synthetic TLS and FTS / checked records', flush=True)
                assert not any(e[-1] for e in events), 'unexpected referrer'
            first_bytes = (records / 'source-oracle.json').read_bytes()
            assert b'https://' not in first_bytes
            call('run', 'install', expected=1)
            assert (records / 'source-oracle.json').read_bytes() == first_bytes
            call('check', 'restore')
            check_path = tmp / 'tampered-record'
            check_path.mkdir(mode=0o700)
            for source in records.iterdir():
                tr.private_file(check_path / source.name, source.read_bytes())
            check_result = check_path / 'reboot.result.json'
            check_result.write_bytes(check_result.read_bytes().replace(b'not-established', b'established'))
            call('check', 'restore', path=check_path, expected=1)
            print('PASS negative: changed pins, tampered result and replay refused', flush=True)
            for scenario, failure in [('foreign-callback', 'edge-login'), ('foreign-form', 'edge-login'),
                                      ('bad-scope', 'edge-login'), ('bad-pkce', 'edge-login'),
                                      ('post-redirect', 'edge-otp'), ('wrong-state', 'edge-callback'),
                                      ('callback-500', 'edge-callback-http-500'), ('callback-403','edge-callback-refused'),
                                      ('app-unavailable','edge-return-unavailable'), ('app-forbidden','edge-return-forbidden'),
                                      ('otp-rejected','edge-otp-no-redirect'),
                                      ('csv', 'csv-get-refusal'), ('csv-post', 'csv-post-refusal'),
                                      ('account-state', 'issuer-sso'), ('account-verifier', 'issuer-sso'),
                                      ('wrong-subject', 'original-owner-userinfo'),
                                      ('anonymous-leak', 'anonymous-search'), ('changed-rows', 'original-search-oracle')]:
                path = tmp / scenario
                path.mkdir(mode=0o700)
                for name in ('caddy-ca.pem', 'relay-origins.json'):
                    tr.private_file(path / name, (records / name).read_bytes())
                phase = 'install'
                if scenario == 'changed-rows':
                    phase = 'reboot'
                    for name in ('source-oracle.json', 'install.intent.json', 'install.result.json'):
                        tr.private_file(path / name, (records / name).read_bytes())
                    with sqlite3.connect(db) as conn:
                        conn.execute("update documents set url='https://example.invalid/incorrect' where title='Otter habitat'")
                fault[0] = scenario
                offset = len(events)
                # No genuine preceding Keycloak witness in synthetic faults.
                app.wait_new_totp_step = lambda: None
                args = SimpleNamespace(phase=phase, records=path, chromium=chrome,
                                       chromium_sha256=chrome_sha, playwright_module=module)
                stage = ['custody']
                with identity.fixture(owner) as ofd, identity.fixture(path) as fd:
                    refused(Exception, app.execute, args, identity, fd, ofd, stage)
                assert stage[0] == failure, (scenario, stage[0], failure)
                assert not (path / (phase + '.result.json')).exists()
                if phase == 'reboot':
                    assert (path / 'source-oracle.json').read_bytes() == first_bytes
                if scenario in ('account-state','account-verifier'):
                    assert all(e[1] != '/realms/p0v3/protocol/openid-connect/token' for e in events[offset:])
                if scenario == 'post-redirect':
                    assert all(not (e[0] == synth.APP and e[2] == 'POST') for e in events[offset:])
                if scenario == 'wrong-state':
                    assert all(e[1] != '/oauth2/callback' for e in events[offset:])
                print(f'PASS negative: {scenario}', flush=True)
            assert all(not bearer or (host == synth.AUTH and path.endswith('/userinfo')) for host, path, _, bearer, _ in events)
            assert not any(e[-1] for e in events), 'unexpected referrer'
            assert not errors, 'synthetic fixture handler failure'
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except AssertionError as exc:
        sys.exit(f'Synthetic browser test refused: {exc}')
    except (Exception, KeyboardInterrupt):
        sys.exit('Synthetic browser test failed at setup or I/O')
