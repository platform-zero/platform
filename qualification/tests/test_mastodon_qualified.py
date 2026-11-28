"""Native Mastodon original-47 and one-shot social regression source; NOT executed."""
import errno
import importlib.util
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

MODULE = Path(__file__).resolve().parents[1] / 'runners' / 'mastodon-native.py'
spec = importlib.util.spec_from_file_location('mastodon_original_native', MODULE)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


WRITER = Path(__file__).resolve().parents[2] / 'scripts' / 'mastodon_original_adoption.py'
writer_spec = importlib.util.spec_from_file_location('mastodon_source_copy_export', WRITER)
writer = importlib.util.module_from_spec(writer_spec)
writer_spec.loader.exec_module(writer)


class MastodonOriginalSourceTest(TestCase):
    def test_canonical_browser_login_is_journaled_and_does_not_retry_real_code(self):
        java = (Path(__file__).resolve().parents[1] / 'scripts/MastodonBrowserProbe.java').read_text()
        self.assertIn("if(!canonical){", java)  # Legacy V1 alone probes a KNOWN consumed code.
        self.assertIn('if(canonical)body.addProperty("code","invalid-original-browser-code")', java)
        self.assertIn('body.addProperty("code",params.get("code"))', java)
        self.assertNotIn('for(int attempt=0;attempt<2;attempt++)', java)
        self.assertIn('require(loginResponse.status()!=429', java)
        # Selected Chromium uses a UI form, not the historical Java OAuth code flow.
        login = runpy.run_path(str(MODULE.with_name('mastodon-browser.py')))['login']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            for role in ('owner', 'reader'):
                with self.subTest(role=role):
                    browser = Mock()
                    page = browser.new_page.return_value
                    marker = root / f'mastodon-{role}-browser-login.intent.json'
                    def goto(*args, **kwargs):
                        self.assertEqual(json.loads(native.private(marker)), {
                            'role': role, 'phase': 'RESTORE', 'action': 'ORIGINAL_UI_LOGIN_NO_PUBLICATION'})
                        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                    page.goto.side_effect = goto
                    button = page.locator.return_value.first
                    button.click.side_effect = TimeoutError('submit acknowledgement lost')
                    with self.assertRaisesRegex(TimeoutError, 'acknowledgement lost'):
                        login(browser, role, 'a' * 64, root, 'RESTORE')
                    saved = native.private(marker)
                    with self.assertRaises(FileExistsError):
                        login(browser, role, 'b' * 64, root, 'RESTORE')
                    page.goto.assert_called_once()
                    button.click.assert_called_once()
                    self.assertEqual(native.private(marker), saved)
                    # Fresh case: the same UI can succeed once when the matching account is visible.
                    fresh = root / (role + '-fresh'); fresh.mkdir(mode=0o700)
                    marker = fresh / marker.name
                    page.reset_mock()
                    button.click.side_effect = None
                    page.goto.side_effect = goto
                    page.url = 'https://social.datamancy.net/home'
                    profile = Mock()
                    profile.count.return_value = 1
                    page.locator.side_effect = lambda selector: (profile if selector == f'a[href="/@{role}"]'
                                                                 else page.locator.return_value)
                    self.assertIs(login(browser, role, 'a' * 64, fresh, 'RESTORE'), page)
                    profile.count.assert_called_once_with()
                    button.click.assert_called_once()

    def test_official_android_adapter_pins_reviewed_installed_apk_and_signer(self):
        catalog = json.loads((Path(__file__).resolve().parents[1] / 'cases/android-apps.json').read_text())
        entry = next(item for item in catalog['apps'] if 'mastodon' in item['serviceIds'])
        source = MODULE.with_name('mastodon-android.py')
        selected = runpy.run_path(str(source))
        official = selected['official']
        common = selected['common']
        self.assertEqual((selected['PACKAGE'], selected['APK_SHA256'], selected['SIGNER_SHA256']),
                         (entry['packageName'], entry['sha256'], entry['signerSha256']))
        self.assertNotIn('androidGuestCaReceiptFile', source.read_text())
        package = entry['packageName']
        guest_path = '/data/app/fixture/official/base.apk'
        payload = b'synthetic APK bytes only' * 64
        fixture_sha = common.digest(payload)
        signer_sha = entry['signerSha256']
        for api in ('34', '36'):
            for drift in (None, 'path', 'guest-digest', 'pulled-bytes', 'signer', 'foreground'):
                with self.subTest(api=api, drift=drift), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory); root.chmod(0o700)
                    android = dict(packageName=package, serial='emulator-5554')
                    for name in ('adb', 'apksigner'):
                        path = root / name
                        android[name] = str(path)
                        android[name + 'Sha256'] = common.save(path, b'never executed')
                    marker = root / 'mastodon-android-launch.intent.json'
                    launch = ('shell', 'monkey', '-p', package, '-c', 'android.intent.category.LAUNCHER', '1')
                    device_calls = []
                    def device(target, *args):
                        self.assertIs(target, android)
                        device_calls.append(args)
                        if args == ('shell', 'getprop', 'ro.build.version.sdk'):
                            return api.encode()
                        if args == ('shell', 'pm', 'path', package):
                            return ('package:' + (guest_path if drift != 'path' else '/sdcard/base.apk')).encode()
                        if args == ('shell', 'sha256sum', guest_path):
                            return ((fixture_sha if drift != 'guest-digest' else '0' * 64) + '  ' + guest_path).encode()
                        if args == launch:
                            self.assertEqual(json.loads(native.private(marker))['installedApkSha256'], fixture_sha)
                            return b''
                        if args == ('shell', 'dumpsys', 'activity', 'activities'):
                            return ('topResumedActivity ' + (package if drift != 'foreground' else 'com.android.chrome')).encode()
                        self.fail(f'unexpected device action: {args}')
                    pulled = root / (package + '-installed.tmp.apk')
                    def child(command, **kwargs):
                        if command == [android['adb'], '-s', android['serial'], 'pull', guest_path, str(pulled)]:
                            pulled.write_bytes(payload if drift != 'pulled-bytes' else b'x' * len(payload))
                            return SimpleNamespace(returncode=0, stdout=b'')
                        self.assertEqual(command, [android['apksigner'], 'verify', '--print-certs', str(pulled)])
                        self.assertEqual(pulled.read_bytes(), payload)
                        signer = signer_sha if drift != 'signer' else '0' * 64
                        return SimpleNamespace(returncode=0, stdout=f'Signer #1 certificate SHA-256 digest: {signer}\n'.encode())
                    # Catalog pins are checked above. Substitute only the APK pin so synthetic
                    # pulled bytes can exercise the real digest and installed-signer checker.
                    with patch.dict(official.__globals__, APK_SHA256=fixture_sha), \
                         patch.object(common, 'device', side_effect=device), \
                         patch.object(common.subprocess, 'run', side_effect=child):
                        if drift is None:
                            self.assertEqual(official(android, api, root), dict(
                                package=package, apkSha256=fixture_sha, signerSha256=signer_sha))
                        else:
                            with self.assertRaises(ValueError):
                                official(android, api, root)
                    self.assertEqual(device_calls.count(launch), int(drift in (None, 'foreground')))
                    self.assertFalse(pulled.exists())

    def test_official_android_guest_gate_checks_owner_digest_and_current_netns(self):
        execute = runpy.run_path(str(MODULE.with_name('mastodon-android.py')))['execute']
        selected = execute.__globals__
        social, common = selected['social'], selected['common']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            ca = root / 'ca.pem'; ca.write_bytes(b'synthetic CA'); ca.chmod(0o600)
            original = {'originalLeafSha256': 'a' * 64, 'sourceGenerationId': 'q-' + '0' * 12}
            identity = dict(sourceGenerationId='q-' + 'b' * 12, clientContainerId='c' * 64)
            oracle, users = root / 'oracle.json', root / 'ui-users.json'
            common.save(oracle, original)
            common.save(users, dict(owner='a' * 64, reader='b' * 64))
            actor = dict(packageName=selected['PACKAGE'])
            request = dict(schemaVersion=1, url='https://social.datamancy.net/', artifactDirectory=directory,
                           sourceOracle=original, invocation=dict(invocationId='synthetic', serviceId='mastodon',
                           surface='ANDROID', variant='API36', journey='workflow',
                           binding=dict(phase='RESTORE', generationId=identity['sourceGenerationId']),
                           requiredAssertions=sorted(selected['ASSERTIONS'] | selected['RESTORE'])), context=dict(
                           caFile=str(ca), caSha256=social.sha(ca.read_bytes()), sourceLeafSha256=original['originalLeafSha256'],
                           originalSocialOracleFile=str(oracle), mastodonUiUsersFile=str(users), android=actor,
                           sourceOracleFile=str(oracle), restoreStartupReceiptFile=str(root / 'startup.json')))
            receipt = dict(invocationId='synthetic', generationId=identity['sourceGenerationId'],
                           containerId=identity['clientContainerId'], ownerBridgeSha256='d' * 64,
                           nativeContainerPid=42, ownerEmulatorHostPid=43, nativeContainerNetnsInode=12345,
                           ownerEmulatorHostNetnsInode=12345, originalHost='social.datamancy.net',
                           originalCaSha256=request['context']['caSha256'], originalLeafSha256=original['originalLeafSha256'],
                           nftPolicySha256='e' * 64, nativeNftReadbackSha256='f' * 64, guestTrustSha256='1' * 64)
            receipt_path = '/case/qualification-guest-gate.json'
            raw = json.dumps(receipt).encode()
            real_private = social.private
            def read(path, *args):
                return raw if path == receipt_path else real_private(path, *args)
            def stat(path):
                self.assertEqual(path, '/proc/self/ns/net')
                return SimpleNamespace(st_ino=12345)
            namespace = SimpleNamespace(environ={'P0V3_QGUEST_GATE_SHA256': social.sha(raw)}, stat=stat)
            official = Mock(side_effect=RuntimeError('reached official app verification'))
            with patch.object(social, 'private', side_effect=read), patch('a08_collaboration.startup'), \
                 patch.object(selected['feature'], 'observed', return_value=identity), \
                 patch.dict(selected, os=namespace, official=official):
                with self.assertRaisesRegex(RuntimeError, 'reached official app verification'):
                    execute(request)
                official.assert_called_once_with(actor, '36', root)
                official.reset_mock()
                raw = json.dumps(dict(receipt, nativeContainerPid=44)).encode()
                with self.assertRaisesRegex(ValueError, 'private CA adoption/bridge'):
                    execute(request)
                raw = json.dumps(dict(receipt, ownerEmulatorHostNetnsInode=54321)).encode()
                namespace.environ['P0V3_QGUEST_GATE_SHA256'] = social.sha(raw)
                with self.assertRaisesRegex(ValueError, 'private CA adoption/bridge'):
                    execute(request)
                official.assert_not_called()

    def test_original47_census_uses_native_ids_and_never_posts_or_reissues(self):
        rows = [{'account': 'rss_account_' + str(i), 'accountId': str(i + 100),
                 'feedId': 'feed-' + str(i), 'pack': 'pack', 'token': 'old-token-' + str(i)}
                for i in range(47)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'original-47.json'
            path.write_text(json.dumps({'schemaVersion': 1, 'publicationEnabled': False,
                                        'accounts': rows}))
            path.chmod(0o600)
            observed = []
            def http(_identity, _context, method, endpoint, token=None, **_):
                self.assertEqual(method, 'GET')
                self.assertEqual(endpoint, '/api/v1/accounts/verify_credentials')
                row = next(item for item in rows if item['token'] == token)
                observed.append(token)
                return 200, json.dumps({'id': row['accountId'], 'username': row['account'],
                                        'bot': True, 'acct': row['account']}).encode()
            with patch.object(native, 'api', side_effect=http):
                census = native.selection({'originalRssTokensFile': str(path)}, {})
            self.assertEqual(len(observed), 47)
            self.assertEqual(set(observed), {item['token'] for item in rows})
            self.assertRegex(census, r'^[a-f0-9]{64}$')
            rows[2]['accountId'] = '9999'
            path.write_text(json.dumps({'schemaVersion': 1, 'publicationEnabled': False,
                                        'accounts': rows})); path.chmod(0o600)
            def drift(_identity, _context, method, endpoint, token=None):
                item = next(row for row in rows if row['token'] == token)
                actual_id = '102' if item['account'] == 'rss_account_2' else item['accountId']
                return 200, json.dumps({'id': actual_id, 'username': item['account'],
                                        'bot': True, 'acct': item['account']}).encode()
            with patch.object(native, 'api', side_effect=drift):
                with self.assertRaises(ValueError):
                    native.selection({'originalRssTokensFile': str(path)}, {})

    def test_lost_status_ack_keeps_original_media_and_status_intents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            one = root / 'social-media-intent.json'; two = root / 'social-status-intent.json'
            media_hash = native.save(one, {'ownerId': '42', 'mediaSha256': 'a' * 64})
            status_hash = native.save(two, {'ownerId': '42', 'statusId': None})
            with patch.object(native, 'api', side_effect=AssertionError('replayed remote POST')) as client:
                with self.assertRaises(FileExistsError):
                    native.save(one, {'ownerId': '42', 'mediaSha256': 'b' * 64})
                with self.assertRaises(FileExistsError):
                    native.save(two, {'ownerId': '42', 'statusId': '999'})
                client.assert_not_called()
            self.assertEqual(native.digest(native.private(one)), media_hash)
            self.assertEqual(native.digest(native.private(two)), status_hash)

    def test_imported_copy_sql_readback_requires_all_original_ids_tokens_and_scopes(self):
        custody = {'accounts': [{'account': 'rss_' + str(i).zfill(3), 'accountId': str(100 + i),
            'token': format(i + 1, '064x')} for i in range(47)]}
        rows = [f"{item['account']}\t{item['accountId']}\t{200+i}\tt\tt\tt\t{item['token']}\tread:accounts write:statuses\tt"
                for i, item in enumerate(custody['accounts'])]
        rows += ['owner\t1\t2\tf\tt\tt\t\t\t', 'reader\t3\t4\tf\tt\tt\t\t\t']
        query = lambda data: __import__('subprocess').CompletedProcess([], 0, ('\n'.join(data) + '\n').encode(), b'')
        imported_id = 'a' * 64
        with patch.object(writer.subprocess, 'run', return_value=query(rows)) as native:
            observed = writer.sql_readback(imported_id, 'b' * 64, custody)
            self.assertEqual((observed['ownerId'], observed['readerId']), ('1', '3'))
            self.assertRegex(observed['original47SqlSha256'], r'^[a-f0-9]{64}$')
            self.assertIn(imported_id, native.call_args.args[0])
            self.assertIn('--root=/mnt/media/p0-v3/release-runtime/graph', native.call_args.args[0])
            self.assertNotIn('p0v3-live-original-source-postgres', native.call_args.args[0])
        rows[0] = rows[0].replace('read:accounts write:statuses', 'read:accounts')
        with patch.object(writer.subprocess, 'run', return_value=query(rows)):
            with self.assertRaises(ValueError):
                writer.sql_readback(imported_id, 'b' * 64, custody)
        with patch.object(writer.subprocess, 'run', return_value=query(rows[1:])):
            with self.assertRaises(ValueError):
                writer.sql_readback(imported_id, 'b' * 64, custody)

    def test_original_source_export_never_execs_original_and_refuses_forged_copy_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'schemaVersion': 1, 'sourceGenerationId': 'q-' + 'a' * 12,
                       'targetGenerationId': 'q-' + 'b' * 12,
                       'sourceMember': 'q-' + 'a' * 12 + '-mastodon',
                       'sourceBundleSha256': 'c' * 64,
                       'sourceManifestPath': str(root / 'missing-spec.json'),
                       'sourceManifestSha256': 'd' * 64,
                       'sourceInputDirectory': str(root / 'inputs'), 'sourceInputHashes': {},
                       'copyPostgresContainerId': 'e' * 64,
                       'copyReceiptFile': str(root / 'forged-copy-receipt.json'),
                       'originalTokenCustodyFile': str(root / 'imported-rss-tokens.json'),
                       'originalTokenCustodySha256': '0' * 64,
                       'sourceArchiveHashes': {key: 'f' * 64 for key in
                           ('postgres', 'valkey', 'uploads', 'bootstrap')},
                       'kopiaSnapshotId': 'kopia-immutable-source', 'kopiaReceiptSha256': '1' * 64,
                       'stagingDirectory': str(root), 'maximumDumpBytes': 1048576,
                       'maximumDumpSeconds': 120}
            with patch.object(writer.subprocess, 'Popen',
                              side_effect=AssertionError('original source executed')) as executed:
                with self.assertRaises((ValueError, FileNotFoundError)):
                    writer.export(request)
                executed.assert_not_called()
            self.assertFalse((root / 'mastodon-original-export.intent.json').exists())
            self.assertFalse((root / 'original-mastodon.dump').exists())

    def test_source_oracle_private_symlink_and_world_reader_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            target = root / 'source.json'; target.write_text('{}'); target.chmod(0o600)
            link = root / 'forged.json'; link.symlink_to(target)
            self.assertEqual(native.private(target), b'{}')
            with self.assertRaises(OSError) as refusal:
                native.private(link)
            self.assertEqual(refusal.exception.errno, errno.ELOOP)
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                native.private(target)
