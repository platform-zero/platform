"""Offline opt-in boundary tests. No guest, real credentials or external sockets."""
import asyncio
from contextlib import asynccontextmanager
import importlib.util
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import tty
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'image'))
spec = importlib.util.spec_from_file_location('transport', ROOT / 'image/test-private-browser-transport.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)


class Integration(unittest.TestCase):
    def test_single_state_bound_account_readback_and_pkce_exchange(self):
        subprocess.run(['/usr/bin/node', Path(__file__).with_name('test-account-sso.cjs')], check=True)

    def test_requires_lifecycle_before_touching_inputs(self):
        child = subprocess.run([sys.executable, '-B', tr.__file__, 'unused', 'unused', '--searxng',
                                '--planka-notice', 'unused', '--browser', 'unused', '--', '/usr/bin/true'],
                               capture_output=True)
        self.assertEqual(child.returncode, 1)
        self.assertIn(b'SearXNG requires --lifecycle', child.stderr)
        self.assertEqual(child.stdout, b'')

    def test_private_mail_requires_versioned_policy_and_linked_single_use_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); note = root/'notice'; note.write_text('owner-mail=private-delivery\n')
            self.assertTrue(tr.policy(note).startswith(b'P0-COMMISSION-V1\n'))
            self.assertEqual(tr.policy(note, True).splitlines()[4:], [b'owner-mail=private-delivery']*2)
            site = {'subject':'fixture'}; first = b'first'; pins = {'caSha256':'a'*64, 'leafSha256':'b'*64}
            intent = tr.record(dict(action='receive-and-redeem-once', ownerSubject=site['subject'],
                                    firstUseIntentSha256=tr.sha(first), **pins))
            result = tr.record(dict(intentSha256=tr.sha(intent), ownerInboxVerificationRedeemed=True, sameSubjectNativeAccountReturn=True))
            for name, data in [('site.json',tr.record(site)),('first-use.intent.json',first),('owner-mail.intent.json',intent),('owner-mail.result.json',result)]:
                tr.private_file(root/name, data)
            self.assertEqual(tr.checked_delivery(root, pins), tr.sha(result))
            with self.assertRaises(tr.TransportError): tr.checked_delivery(root, dict(pins, leafSha256='c'*64))
            tr.private_file(root/'owner-mail.handoff', b'fixture')
            with self.assertRaises(tr.TransportError): tr.checked_delivery(root, pins)

    def test_search_wait_observes_serving_jobs_on_every_handoff_mail_only_on_first_use(self):
        script = tr.GUEST.read_text(); fn = 'await_search_services() {' + script.split('await_search_services() {',1)[1].split('\n}',1)[0] + '\n}'
        self.assertLess(script.index('await_search_services "$6"'), script.index('owner-access mail "$private/mail-owner"'))
        self.assertIn('[[ $phase == first-use && $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]]',script)
        test = fn + '\ndeadline=0\ntimeout() { printf "%s\\n" "$*"; [[ $5 != "${unready:-}" ]]; }\nawait_search_services "$1"'
        prefix='5 systemctl is-active --quiet p0v3-vm-'; services=['auth-gateway','searxng','searxng-web']
        for mode, units in [('searxng',services), ('searxng-mail',services+['mail'])]:
            out = subprocess.run(['bash','-eu','-c',test,'--',mode], check=True, capture_output=True, text=True)
            self.assertEqual(out.stdout.splitlines(), [prefix+name+'.service' for name in units])
        out = subprocess.run(['bash','-eu','-c','unready=p0v3-vm-searxng.service\n'+test,'--','searxng'],capture_output=True,text=True)
        self.assertNotEqual(out.returncode,0); self.assertEqual(len(out.stdout.splitlines()),2)

    def test_actual_compiler_adapter_authorities_and_group(self):
        base = ROOT / 'graph/resources/fragments/v3/canonical/r10'
        config = json.loads((base / 'generated-caddy.json').read_bytes())['apps']
        internal, mounted = config['tls']['automation']['policies']
        self.assertEqual(internal['issuers'], [{'module': 'internal'}])
        for label in ('keycloak-auth', 'websearch'):
            self.assertIn(label + '.datamancy.net', internal['subjects'])
            self.assertNotIn(label + '.datamancy.net', mounted['subjects'])
        self.assertIn('auth.datamancy.net', mounted['subjects'])
        self.assertIn('/run/secrets/identity-web.pem',
                      [cert['certificate'] for cert in config['tls']['certificates']['load_files']])
        # This manifest is JSON-compatible; no external YAML dependency.
        manifest = json.loads((base / 'manifest.yaml').read_bytes())
        [route] = [r for m in manifest['integratedReference']['modules'] for r in m.get('privateRoutes', [])
                   if r['host'] == 'websearch.datamancy.net']
        self.assertEqual((route['policy'], route['groups'], route['process']), ('GROUP', 'admins|operators|agents', 'searxng-web'))

    def test_every_first_party_executable_is_pinned(self):
        tr.admit_search_code()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for source in (tr.RUNNER, *(tr.SEARCH_RUNNER.with_name(n) for n in tr.SEARCH_CODE)):
                (root / source.name).write_bytes(source.read_bytes())
            with patch.object(tr, 'RUNNER', root / tr.RUNNER.name), patch.object(tr, 'SEARCH_RUNNER', root / tr.SEARCH_RUNNER.name):
                tr.admit_search_code()
                for name in (tr.RUNNER.name, *tr.SEARCH_CODE):
                    path = root / name
                    raw = path.read_bytes()
                    path.write_bytes(raw + b'\n')
                    with self.assertRaisesRegex(tr.TransportError, 'pinned SearXNG runner closure'):
                        tr.admit_search_code()
                    path.write_bytes(raw)
                    alias = path.with_suffix('.real')
                    path.rename(alias)
                    path.symlink_to(alias)
                    with self.assertRaises(tr.TransportError):
                        tr.admit_search_code()
                    path.unlink()
                    alias.rename(path)

    def test_default_wire_has_no_prelude_opt_in_appends_after_I_or_V(self):
        script = tr.GUEST.read_bytes().split(b"<<'PERL'\n", 1)[1].rsplit(b'\nPERL\n', 1)[0]
        cert = b'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n'
        subject = b'12345678-1234-4abc-abcd-123456789abc\n'
        pin = b'a' * 64 + b'\n'
        prelude = pin * 3 + cert
        for phase in tr.HANDOFF:
            kind = tr.HANDOFF[phase]
            if phase == 'legacy':
                payload = pin + subject + cert
            else:
                payload = (pin if phase == 'first-use' else b'') + subject + pin * 2 + subject + cert
            choices = [(False,False), (True,False)] + ([(True,True)] if phase == 'first-use' else [])
            for opted, mail in choices:
                with self.subTest(phase=phase, opted=opted, mail=mail), tempfile.TemporaryDirectory() as directory:
                    handoff = Path(directory) / 'handoff'
                    handoff.write_bytes(payload)
                    pins = Path(directory) / 'pins'
                    pins.write_bytes(prelude)
                    expected = tr.HEADER.pack(kind, 0, len(payload)) + payload
                    if opted and phase != 'legacy':
                        expected += tr.HEADER.pack(b'P', 0, len(prelude)) + prelude
                    mail_path = Path(directory) / 'mail-handoff'
                    if mail:
                        mail_payload = pin * 2 + cert
                        mail_path.write_bytes(mail_payload)
                        expected += tr.HEADER.pack(b'A', 0, len(mail_payload)) + mail_payload
                    master, slave = pty.openpty()
                    try:
                        tty.setraw(slave)
                        with subprocess.Popen(['perl', '-', os.ttyname(slave), '127.0.0.1', handoff, kind.decode(),
                                               *([pins] if opted else []), *(['127.0.0.1', mail_path] if mail else [])], stdin=subprocess.PIPE,
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
                            try:
                                child.stdin.write(script)
                                child.stdin.close()
                                got = b''
                                while len(got) < len(expected):
                                    self.assertTrue(select.select([master], [], [], 2)[0])
                                    got += os.read(master, 16384)
                                self.assertEqual(got, expected)
                                self.assertFalse(select.select([master], [], [], 0.05)[0])
                                if not mail and phase in tr.PHASES:
                                    os.write(master, tr.HEADER.pack(b'M', 1, 0))
                                    self.assertNotEqual(child.wait(timeout=2), 0)
                                if mail:
                                    self.assertFalse(mail_path.exists())
                                if opted and phase == 'legacy':
                                    self.assertNotEqual(child.wait(timeout=2), 0)
                            finally:
                                child.kill()
                                child.wait()
                    finally:
                        os.close(master)
                        os.close(slave)


class WorkerOrder(unittest.IsolatedAsyncioTestCase):
    async def test_search_only_after_checked_named_witness(self):
        for opted, checked, strict in [(False, False, False), (True, False, False), (True, True, False),
                                      (True, False, True), (True, True, True)]:
            with self.subTest(opted=opted, checked=checked, strict=strict), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                (work / 'keycloak').mkdir()
                (work / 'keycloak/initial.txt').touch()
                events = []
                native, extra = ['/native'] + ([tr.ACCOUNT_UI] if strict else []), ['/extra']
                failure = asyncio.get_running_loop().create_future()
                async def receive():
                    await asyncio.Future()

                bridge = SimpleNamespace(failure=failure, close=AsyncMock(), accept=Mock(), receive=receive)

                @asynccontextmanager
                async def listener(*_, **__):
                    yield SimpleNamespace(sockets=[SimpleNamespace(getsockname=lambda: (tr.LOOP, tr.PORT))])

                def verify(*_, account_ui):
                    self.assertIs(account_ui, strict)
                    events.append('verified')
                    self.assertFalse((work / 'keycloak/initial.txt').exists())
                    if not checked:
                        raise tr.TransportError('named witness rejected')

                async def spawn(*argv, **_):
                    actual = list(argv[argv.index('--') + 1:])
                    self.assertIn(actual, (native, extra))
                    events.append(actual[0])
                    return SimpleNamespace(wait=AsyncMock(return_value=0))

                wire = AsyncMock(side_effect=[(b'I', 0, b''), (b'P', 0, b'')])
                with patch.multiple(tr, namespace_setup=Mock(), connect=AsyncMock(return_value=(None, None)),
                                    Bridge=Mock(return_value=bridge), frame=wire, handoff=Mock(),
                                    runner_env=Mock(return_value={}), private_read=Mock(return_value=b''),
                                    fixture_fingerprints=Mock(return_value=()), search_fingerprints=Mock(return_value=()),
                                    accept_search_pins=Mock(), search_command=Mock(return_value=extra),
                                    checked_witness=Mock(side_effect=verify)), \
                     patch.object(tr.asyncio, 'start_server', AsyncMock(side_effect=listener)), patch.object(tr.asyncio, 'create_subprocess_exec', spawn):
                    result = tr.isolated(work, 'unused', work / 'unused', 2, 2, native,
                                         custody_root=work, phase='first-use', searxng=opted)
                    if opted and not checked:
                        with self.assertRaisesRegex(tr.TransportError, 'named witness rejected'):
                            await result
                    else:
                        await result
                    self.assertEqual(wire.await_count, 1 + opted)
                    self.assertEqual(events, ['/native'] + (['verified'] if opted else []) + (['/extra'] if checked else []))


if __name__ == '__main__':
    unittest.main()
