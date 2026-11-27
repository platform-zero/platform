import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('private_boot', Path(__file__).with_name('install-private-boot-units.py'))
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


class PrivateBootUnitsTest(unittest.TestCase):
    def fixture(self, root):
        (root / 'bin').mkdir()
        (root / 'lib').mkdir()
        (root / 'bin/p0-v3-platform').write_bytes(b'unit-only-controller')
        (root / 'lib/unit.jar').write_bytes(b'unit-only-jar')

    def test_distribution_identity_binds_paths_bytes_and_installed_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            digest, files, descriptor = boot.distribution(root)
            self.assertEqual(len(digest), 64)
            self.assertEqual(files['bin/p0-v3-platform'][0], 0o755)
            self.assertEqual(files['lib/unit.jar'][0], 0o644)
            self.assertEqual(boot.distribution(root), (digest, files, descriptor))
            (root / 'lib/unit.jar').write_bytes(b'different')
            self.assertNotEqual(boot.distribution(root)[0], digest)
            (root / 'lib/unit.jar').rename(root / 'lib/other.jar')
            self.assertNotEqual(boot.distribution(root)[0], digest)

    def test_original_signed_input_asset_is_part_of_platform_descriptor_without_reencoding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            original = b'{"schemaVersion":2,"body":{"original":"synthetic fixture only"}}'
            (root / 'lib/qualification-inputs-v2.json').write_bytes(original)
            digest, files, descriptor = boot.distribution(root)
            self.assertEqual(files['lib/qualification-inputs-v2.json'], (0o644, original))
            self.assertIn(b'qualification-inputs-v2.json', descriptor)
            (root / 'lib/qualification-inputs-v2.json').write_bytes(original + b' ')
            self.assertNotEqual(boot.distribution(root)[0], digest)

    def test_distribution_rejects_symlinks_extra_directories_and_missing_launcher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            link = root / 'lib/link.jar'
            link.symlink_to(root / 'lib/unit.jar')
            with self.assertRaises(AssertionError):
                boot.distribution(root)
            link.unlink()
            (root / 'extra').mkdir()
            with self.assertRaises(AssertionError):
                boot.distribution(root)
            (root / 'extra').rmdir()
            (root / 'bin/p0-v3-platform').unlink()
            with self.assertRaises(AssertionError):
                boot.distribution(root)

    def test_existing_unit_never_silently_changes_content_owner_or_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit'
            self.assertFalse(boot.same_root_file(path, b'unit', 0o644))
            path.write_bytes(b'unit')
            with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)):
                self.assertTrue(boot.same_root_file(path, b'unit', 0o644))
                with self.assertRaises(AssertionError):
                    boot.same_root_file(path, b'changed', 0o644)
            for mode, uid in [(stat.S_IFREG | 0o666, 0), (stat.S_IFREG | 0o644, 1000), (stat.S_IFLNK | 0o777, 0)]:
                with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=mode, st_uid=uid)):
                    with self.assertRaises(AssertionError):
                        boot.same_root_file(path, b'unit', 0o644)

    def test_commands_and_root_install_fail_closed(self):
        with patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'ok')):
            self.assertEqual(boot.call(['unit-only']), b'ok')
        with patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout=b'')):
            with self.assertRaises(AssertionError):
                boot.call(['unit-only'])
        with patch.object(boot, 'same_root_file', side_effect=[False, True]), patch.object(boot, 'call') as command:
            boot.install_file(Path('/unit-source'), Path('/unit-destination'), b'unit', 0o644)
            self.assertIn('root', command.call_args.args[0])
        with patch.object(boot, 'same_root_file', return_value=True), patch.object(boot, 'call') as command:
            boot.install_file(Path('/unit-source'), Path('/unit-destination'), b'unit', 0o644)
            command.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'root-directory'
            with patch.object(boot, 'call') as command, patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)):
                boot.root_directory(path)
                self.assertIn('--mode=0755', command.call_args.args[0])
            path.mkdir()
            with patch.object(boot, 'call') as command, patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)):
                with self.assertRaises(AssertionError):
                    boot.root_directory(path)
                command.assert_not_called()

    def test_qualification_publisher_is_disjoint_from_boot_changes_and_uses_pinned_root_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'dist'
            dist.mkdir()
            self.fixture(dist)
            digest, files, descriptor = boot.distribution(dist)
            release = root / 'supervision/releases' / digest
            calls = []
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot, 'call', side_effect=lambda args: calls.append(args) or b'{"path":"unit-only"}'), \
                 patch.object(sys, 'argv', ['unit-only', '--qualification-publish',
                     '/mnt/media/p0-v3/qualification-publication/artifacts.request.json']):
                boot.main()
            self.assertEqual(calls, [['sudo', '-n', str(release / 'bin/p0-v3-platform'),
                'qualification', 'publish-artifacts',
                '/mnt/media/p0-v3/qualification-publication/artifacts.request.json']])
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), patch.object(boot, 'call') as command, \
                 patch.object(sys, 'argv', ['unit-only', '--qualification-publish',
                     '/mnt/media/p0-v3/qualification-publication/artifacts.request.json', 'unit']):
                with self.assertRaises(AssertionError):
                    boot.main()
                command.assert_not_called()

    def test_controller_only_preserves_original_intent_and_never_installs_or_starts_units(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'dist'; dist.mkdir()
            self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            supervision = root / 'supervision'
            calls = []
            def command(args, **kwargs):
                calls.append(args)
                self.assertEqual(args[:5], ['sudo', '-n', '/usr/bin/python3', '-I', '-c'])
                source, destination = Path(args[6]), Path(args[7])
                destination.write_bytes(source.read_bytes())
                destination.chmod(int(args[9], 8))
                return SimpleNamespace(returncode=0, stdout=b'')
            def same(path, content, mode):
                self.assertEqual(path.read_bytes(), content)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                return True
            with patch.object(boot, 'DIST', dist), patch.object(boot.subprocess, 'run', side_effect=command), \
                 patch.object(boot, 'root_directory', side_effect=lambda path, command: path.mkdir(mode=0o755, exist_ok=True)), \
                 patch.object(boot, 'same_root_file', side_effect=same), patch('builtins.print'):
                boot.stage_controller_only(receipts, supervision)
                with self.assertRaises(AssertionError):
                    boot.stage_controller_only(receipts, supervision)
            self.assertTrue(calls)
            self.assertTrue(all('systemctl' not in str(args) for args in calls))
            evidence = list(receipts.glob('quadlet-controller-*'))
            self.assertEqual(len(evidence), 1)
            self.assertTrue((evidence[0] / 'stage.intent.json').exists())
            self.assertTrue((evidence[0] / 'stage.result.json').exists())
            acks = sorted(evidence[0].glob('command-*.ack.json'))
            intents = sorted(evidence[0].glob('command-*.intent.json'))
            self.assertEqual(len(acks), len(calls))
            self.assertEqual(len(intents), len(calls))
            self.assertTrue(all(json.loads(p.read_text())['actualExit'] == 0 for p in acks))
            self.assertTrue(all(json.loads(p.read_text())['scope'] == 'platform-controller-copy-only' for p in intents))

    def test_platform_copy_failure_retains_actual_exit_ack_without_stage_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            supervision = root / 'supervision'
            with patch.object(boot, 'DIST', dist), \
                 patch.object(boot, 'root_directory', side_effect=lambda path, command: path.mkdir(mode=0o755, exist_ok=True)), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout=b'')):
                with self.assertRaisesRegex(AssertionError, 'preserve actual ACK'):
                    boot.stage_controller_only(receipts, supervision)
            evidence = list(receipts.glob('quadlet-controller-*'))
            self.assertEqual(len(evidence), 1)
            self.assertEqual(json.loads((evidence[0] / 'command-0001.ack.json').read_text())['actualExit'], 1)
            self.assertTrue((evidence[0] / 'command-0001.intent.json').exists())
            self.assertFalse((evidence[0] / 'stage.result.json').exists())

    def test_root_selection_directory_creation_is_explicit_mode_under_restrictive_umask(self):
        # Execute the EXACT embedded root helper against owned temporary directories;
        # do not run sudo, alter trust paths, or relax an existing directory.
        tree = ast.parse(Path(boot.__file__).read_text())
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
            and node.name == 'publish_reviewed_metadata_selection')
        embedded = next(node.value.value for node in ast.walk(function) if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == 'root_publish' for target in node.targets))
        helper = next(node for node in ast.parse(embedded).body if isinstance(node, ast.FunctionDef)
            and node.name == 'ensure_directory')
        scope = {'os': os, 'stat': stat}
        exec(compile(ast.Module(body=[helper], type_ignores=[]), '<root-directory-helper>', 'exec'), scope)
        with tempfile.TemporaryDirectory() as directory:
            created = Path(directory) / 'new-trust'
            unchanged = Path(directory) / 'existing-private'; unchanged.mkdir(mode=0o700)
            previous = os.umask(0o077)
            try:
                scope['ensure_directory'](created, os.getuid())
                self.assertEqual(stat.S_IMODE(created.stat().st_mode), 0o755)
                with self.assertRaises(AssertionError):
                    scope['ensure_directory'](unchanged, os.getuid())
                self.assertEqual(stat.S_IMODE(unchanged.stat().st_mode), 0o700)
            finally: os.umask(previous)

    def test_metadata_selection_publisher_is_one_exact_content_addressed_reviewed_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            selection = {'schemaVersion': 1, 'purpose': 'OFFICIAL_QCLIENT_INPUTS',
                'sdkLicenseReviewed': False, 'sdkLicenseSha256': '',
                'mode': 'METADATA_OBSERVATION', 'contextFiles': [], 'preliminaryDebMembers': [],
                'reviewedLicenseText': '', 'derivedClosureSha256': '',
                'jdkParentPinnedImage': '', 'jdkParentReference': '',
                'assets': [{'id': 'donetick-release',
                    'url': 'https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74',
                    'expectedSha256': '', 'expectedBytes': 0, 'category': 'DONETICK_RELEASE_METADATA',
                    'publishedSha1': '', 'reviewedMetadataSha256': '', 'androidPackagePath': '',
                    'packageName': '', 'androidArchiveRoot': ''}]}
            data = json.dumps(selection, sort_keys=True, separators=(',', ':')).encode()
            sha = hashlib.sha256(data).hexdigest()
            source = receipts / ('selection-review-' + sha + '.json')
            fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream: stream.write(data)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha, receipts)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(sha, receipts)
                bad = dict(selection); bad['assets'] = [dict(selection['assets'][0], url='https://foreign.example/not-official')]
                invalid = json.dumps(bad, sort_keys=True, separators=(',', ':')).encode()
                invalid_sha = hashlib.sha256(invalid).hexdigest()
                (receipts / ('selection-review-' + invalid_sha + '.json')).write_bytes(invalid)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(invalid_sha, receipts)
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0][:5], ['sudo', '-n', '/usr/bin/python3', '-I', '-c'])
            self.assertEqual(command.call_args.args[0][-2:], [sha, str(os.getuid())])
            result = receipts / ('selection-publish-' + sha[:16])
            self.assertEqual(json.loads((result / 'command-0001.ack.json').read_text())['actualExit'], 0)
            self.assertEqual(json.loads((result / 'stage.result.json').read_text())['sdkLicenseReviewed'], False)

    def test_fixed_google_adoptium_debian_batch_and_metadata_bound_apk_selections(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            def asset(id, url, kind, digest='', size=0):
                return {'id': id, 'url': url, 'category': kind, 'expectedSha256': digest,
                    'expectedBytes': size, 'publishedSha1': '', 'reviewedMetadataSha256': '',
                    'androidPackagePath': '', 'packageName': '', 'androidArchiveRoot': ''}
            batch = [asset(id, url, kind) for id, url, kind in (
                ('google-repository', 'https://dl.google.com/android/repository/repository2-3.xml', 'ANDROID_REPOSITORY_METADATA'),
                ('google-images', 'https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml', 'ANDROID_SYSTEM_IMAGE_METADATA'),
                ('temurin-jdk', 'https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux', 'JDK_UPSTREAM_METADATA'),
                ('seafile-inrelease', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/InRelease', 'SEAFILE_DEBIAN_INRELEASE'),
                ('seafile-sources', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/source/Sources.gz', 'SEAFILE_DEBIAN_SOURCES'),
                ('seafile-packages', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/binary-amd64/Packages.gz', 'SEAFILE_DEBIAN_PACKAGES'))]
            apk = [asset('donetick-release', 'https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74',
                'DONETICK_RELEASE_METADATA', 'ee943de3142027aa76e472ddf8b9c74fc71f9d687e71af1ef10ca64ec66a31a5', 15399),
                asset('donetick-apk', 'https://github.com/donetick/donetick/releases/download/v0.1.74/app-release.apk',
                'DONETICK_APK', '05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920', 38951580)]
            base = {'schemaVersion': 1, 'purpose': 'OFFICIAL_QCLIENT_INPUTS', 'sdkLicenseReviewed': False,
                'sdkLicenseSha256': '', 'contextFiles': [], 'preliminaryDebMembers': [],
                'reviewedLicenseText': '', 'derivedClosureSha256': '', 'jdkParentPinnedImage': '',
                'jdkParentReference': ''}
            def candidate(mode, assets):
                data = json.dumps({**base, 'mode': mode, 'assets': assets}, sort_keys=True, separators=(',', ':')).encode()
                sha = hashlib.sha256(data).hexdigest()
                p = receipts / ('selection-review-' + sha + '.json')
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as stream: stream.write(data)
                return sha
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'')) as command, \
                 patch('builtins.print'):
                batch_sha = candidate('METADATA_OBSERVATION', batch)
                apk_sha = candidate('DONETICK_APK_VERIFICATION', apk)
                boot.publish_reviewed_metadata_selection(batch_sha, receipts)
                boot.publish_reviewed_metadata_selection(apk_sha, receipts)
                self.assertEqual(command.call_count, 2)
                self.assertTrue((receipts / ('selection-publish-' + apk_sha[:16]) / 'command-0001.ack.json').exists())
                assert_embedded = command.call_args.args[0][5]
                self.assertIn("qca-819a7f5e9f6a/donetick-release.original", assert_embedded)
                self.assertIn("original.read_bytes()", assert_embedded)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(candidate('METADATA_OBSERVATION', batch[:-1]), receipts)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(candidate('DONETICK_APK_VERIFICATION',
                        [apk[0], dict(apk[1], expectedSha256='f' * 64)]), receipts)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(candidate('DONETICK_APK_VERIFICATION',
                        apk + [asset('sdk', 'https://dl.google.com/android/repository/repository2-3.xml',
                            'ANDROID_REPOSITORY_METADATA')]), receipts)

    def test_exact_accepted_license_and_google_index_bind_one_tool_archive_selection(self):
        # Selected source-integration fixture: the observed licence must already exist;
        # no SDK archive GET, acceptance invention or root operation occurs here.
        original = Path('/mnt/media/p0-v3/image-acquisition-receipts/android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt')
        text = original.read_bytes()
        self.assertEqual(hashlib.sha256(text).hexdigest(),
            '1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            licence = receipts / original.name
            fd = os.open(licence, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream: stream.write(text)
            def asset(id, url, kind, digest, size):
                return {'id': id, 'url': url, 'category': kind, 'expectedSha256': digest,
                    'expectedBytes': size, 'publishedSha1': '', 'reviewedMetadataSha256': '',
                    'androidPackagePath': '', 'packageName': '', 'androidArchiveRoot': ''}
            google = asset('google-repository', 'https://dl.google.com/android/repository/repository2-3.xml',
                'ANDROID_REPOSITORY_METADATA', '8db7cc1bd65bf8c9dffc3678a70d6dc98b02781a24d1ef0d31ecf111a55cc2d5', 436016)
            tool = asset('google-build-tools-36', 'https://dl.google.com/android/repository/build-tools_r36_linux.zip',
                'ANDROID_SDK_ARCHIVE', '', 63737259)
            tool.update(publishedSha1='b0b6376977657e8ad9b969bacf4093601da2c6fb',
                reviewedMetadataSha256=google['expectedSha256'], androidPackagePath='build-tools;36.0.0')
            body = {'schemaVersion': 1, 'purpose': 'OFFICIAL_QCLIENT_INPUTS', 'sdkLicenseReviewed': True,
                'sdkLicenseSha256': hashlib.sha256(text).hexdigest(), 'mode': 'VERIFIED_ORIGINALS',
                'contextFiles': [], 'preliminaryDebMembers': [], 'reviewedLicenseText': text.decode(),
                'derivedClosureSha256': '', 'jdkParentPinnedImage': '', 'jdkParentReference': '',
                'assets': [google, tool]}
            def source(value):
                raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
                sha = hashlib.sha256(raw).hexdigest()
                fd = os.open(receipts / ('selection-review-' + sha + '.json'),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as stream: stream.write(raw)
                return sha
            sha = source(body)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha, receipts)
                self.assertEqual(command.call_count, 1)
                self.assertIn('qca-7f17d57210f2/google-repository.original', command.call_args.args[0][5])
                self.assertTrue(json.loads((receipts / ('selection-publish-' + sha[:16]) /
                    'stage.result.json').read_text())['sdkLicenseReviewed'])
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(source({**body,
                        'reviewedLicenseText': text.decode() + 'not accepted'}), receipts)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(source({**body,
                        'assets': [google, dict(tool, url='https://foreign.example/sdk.zip')]}), receipts)
                sid_root = 'https://snapshot.debian.org/archive/debian/20250813T120000Z/'
                sid = [asset('seafile-inrelease', sid_root + 'dists/sid/InRelease',
                    'SEAFILE_DEBIAN_INRELEASE', '95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9', 215815),
                    asset('seafile-sources', sid_root + 'dists/sid/main/source/Sources.gz',
                    'SEAFILE_DEBIAN_SOURCES', '32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3', 14778590),
                    asset('seafile-packages', sid_root + 'dists/sid/main/binary-amd64/Packages.gz',
                    'SEAFILE_DEBIAN_PACKAGES', 'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209', 14017282),
                    asset('seafile-original-tar', sid_root + 'pool/main/s/seafile/seafile_9.0.15.orig.tar.gz',
                    'SEAFILE_ORIGINAL_TAR', '7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf', 770548)]
                combined = source({**body, 'assets': [google, tool] + sid})
                boot.publish_reviewed_metadata_selection(combined, receipts)
                self.assertEqual(command.call_count, 2)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(source({**body,
                        'assets': [google, tool] + sid[:-1] + [dict(sid[-1],
                            expectedSha256='0' * 64)]}), receipts)

    def test_exact_locally_measured_chromium_original_pin_is_not_vendor_checksum(self):
        sha='d516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(18717,sha))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            for name,data in (('selection-review-'+sha+'.json',raw),
                ('android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt',
                    (observed/'android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt').read_bytes())):
                path=receipts/name;path.write_bytes(data);path.chmod(0o600)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('chromium_measured',command.call_args.args[0][5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((receipt/'stage.result.json').read_bytes())['httpAttempted'])

    def test_independently_reviewed_seafile_public_fingerprint_only_no_sign(self):
        sha='a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d'
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_seafile_key(sha,receipts)
                self.assertEqual(command.call_count,1)
                command_args=command.call_args.args[0]
                self.assertIn('FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY',command_args[5])
                self.assertNotIn('signVerifiedSourceForOwnedIntent',command_args[5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_seafile_key(sha,receipts)
                with self.assertRaises(AssertionError):boot.publish_reviewed_seafile_key('0'*64,receipts)
            evidence=receipts/('seafile-key-enroll-'+sha[:16])
            self.assertEqual(json.loads((evidence/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((evidence/'stage.result.json').read_bytes())['signedClosure'])

    def test_exact_immutable_chromium_index_selection_is_metadata_only(self):
        sha='cc1e140ea7fa8a23fec956f0c9f85a3adb31460476acdccca034593c1dcf143b'
        raw=(Path('/mnt/media/p0-v3/image-acquisition-receipts')/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(663,sha))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            path=receipts/('selection-review-'+sha+'.json');path.write_bytes(raw);path.chmod(0o600)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('chromium_only',command.call_args.args[0][5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            result=json.loads((receipt/'stage.result.json').read_bytes())
            self.assertFalse(result['httpAttempted'] or result['sdkLicenseReviewed'])

    def test_approved_fourteen_seafile_members_only_add_six_python_imports(self):
        sha='cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(56007,sha))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            for name,data in (('selection-review-'+sha+'.json',raw),
                ('android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt',
                    (observed/'android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt').read_bytes()),
                ('historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json',
                    (observed/'historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json').read_bytes())):
                fd=os.open(receipts/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d',command.call_args.args[0][5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((receipt/'stage.result.json').read_bytes())['httpAttempted'])

    def test_exact_stable_sdk_and_retained_adoptium_selection_copies_without_http(self):
        sha='6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(22453,sha))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            for name,data in (('selection-review-'+sha+'.json',raw),
                ('selection-review-44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json',
                    (observed/'selection-review-44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json').read_bytes()),
                ('android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt',
                    (observed/'android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt').read_bytes())):
                fd=os.open(receipts/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('qca-a1f38c9e06c5',command.call_args.args[0][5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            evidence=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((evidence/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((evidence/'stage.result.json').read_bytes())['httpAttempted'])

    def test_exact_full180_combined_selection_is_one_bounded_root_copy_without_get(self):
        sha='01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('combined-full-context-review-'+sha+'.json')).read_bytes()
        self.assertEqual(len(raw),1209220)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),sha)
        selected=json.loads(raw)
        self.assertEqual((len(selected['assets']),len(selected['contextFiles'])),(180,3071))
        self.assertEqual(selected['derivedClosureSha256'],
            '1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            path=receipts/('selection-review-'+sha+'.json')
            for name in ('android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt',
                    'historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json',
                    'combined-derived-context-review-4bcf2ad814db36020642bb6d8736d0aa4182801795d261eaadd4a00555a4c012.json',
                    'selection-review-1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59.json'):
                (receipts/name).write_bytes((observed/name).read_bytes());os.chmod(receipts/name,0o600)
            ack=receipts/'seafile-derived-publish-1082c65d41b3a782';ack.mkdir(mode=0o700)
            (ack/'command-0001.ack.json').write_bytes((observed/ack.name/'command-0001.ack.json').read_bytes())
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                for changed in (raw[:-1],raw+b' ',raw.replace(b'"VERIFIED_ORIGINALS"',b'"METADATA_OBSERVATION"')):
                    path.write_bytes(changed);os.chmod(path,0o600)
                    with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
                    self.assertEqual(command.call_count,0)
                path.write_bytes(raw);os.chmod(path,0o600)
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                embedded=command.call_args.args[0][5]
                self.assertIn('len(rows)==3071',embedded)
                self.assertIn('AVD_GENERATED',embedded)
                self.assertIn('seafile-derived-closures/1082c65d41b3a782',embedded)
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((receipt/'stage.result.json').read_bytes())['httpAttempted'])

    def test_one_approved_atk_bridge_delta_has_exact_bound_and_one_root_copy(self):
        sha='1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual(len(raw),87727)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),sha)
        old=json.loads((observed/'selection-review-2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35.json').read_bytes())
        selected=json.loads(raw)
        self.assertTrue(all(row in selected['assets'] for row in old['assets']))
        self.assertEqual([row['packageName'] for row in selected['assets'] if row['id'] not in
            {a['id'] for a in old['assets']}],['libatk-bridge2.0-0t64'])
        self.assertEqual(selected['contextFiles'],[])
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            license_name='android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt'
            historic='historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json'
            for name in (license_name,historic):
                (receipts/name).write_bytes((observed/name).read_bytes());os.chmod(receipts/name,0o600)
            path=receipts/('selection-review-'+sha+'.json')
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                for changed in (raw[:-1],raw+b' ',raw.replace(b'"VERIFIED_ORIGINALS"',b'"METADATA_OBSERVATION"')):
                    path.write_bytes(changed);os.chmod(path,0o600)
                    with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
                    self.assertEqual(command.call_count,0)
                path.write_bytes(raw);os.chmod(path,0o600)
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('libatk-bridge2.0-0t64_2.57.1-1_amd64.deb',command.call_args.args[0][5])
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((receipt/'stage.result.json').read_bytes())['httpAttempted'])

    def test_exact_combined161_deb_selection_bounds_and_schema_before_one_root_copy(self):
        sha='2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual(len(raw),87276)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),sha)
        selected=json.loads(raw)
        self.assertEqual(len(selected['assets']),166)
        prior=json.loads((observed/'selection-review-5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725.json').read_bytes())
        old_ids={a['id'] for a in prior['assets']}
        self.assertTrue(all(a in selected['assets'] for a in prior['assets']))
        added=[a for a in selected['assets'] if a['id'] not in old_ids]
        self.assertEqual(len(added),83)
        self.assertEqual(sum(a['expectedBytes'] for a in added),65404460)
        self.assertEqual(selected['contextFiles'],[])
        self.assertEqual(selected['preliminaryDebMembers'],[])
        self.assertEqual(selected['derivedClosureSha256'],'')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            path=receipts/('selection-review-'+sha+'.json')
            license_name='android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt'
            (receipts/license_name).write_bytes((observed/license_name).read_bytes())
            os.chmod(receipts/license_name,0o600)
            historic='historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json'
            (receipts/historic).write_bytes((observed/historic).read_bytes())
            os.chmod(receipts/historic,0o600)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                for changed in (raw[:-1],raw+b' ',raw.replace(b'"VERIFIED_ORIGINALS"',
                        b'"METADATA_OBSERVATION"')):
                    path.write_bytes(changed);os.chmod(path,0o600)
                    with self.assertRaises(AssertionError):
                        boot.publish_reviewed_metadata_selection(sha,receipts)
                    self.assertEqual(command.call_count,0)
                    self.assertFalse((receipts/('selection-publish-'+sha[:16])).exists())
                path.write_bytes(raw);os.chmod(path,0o600)
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('sum(a[\'expectedBytes\'] for a in added)==65404460',
                    command.call_args.args[0][5])
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_metadata_selection(sha,receipts)
            receipt=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((receipt/'command-0001.ack.json').read_bytes())['actualExit'],0)
            self.assertFalse(json.loads((receipt/'stage.result.json').read_bytes())['httpAttempted'])

    def test_exact_reviewed_78_deb_selection_is_a_fixed_copy_without_get(self):
        sha='5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725'
        observed=Path('/mnt/media/p0-v3/image-acquisition-receipts')
        raw=(observed/('selection-review-'+sha+'.json')).read_bytes()
        self.assertEqual(len(raw),52322)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),sha)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);dist=root/'dist';dist.mkdir();self.fixture(dist)
            receipts=root/'receipts';receipts.mkdir(mode=0o700)
            prelim='312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d'
            prelim_bytes=(observed/('selection-review-'+prelim+'.json')).read_bytes()
            self.assertEqual(len(prelim_bytes),54378)
            self.assertEqual(hashlib.sha256(prelim_bytes).hexdigest(),prelim)
            for name,data in (('selection-review-'+sha+'.json',raw),
                ('selection-review-'+prelim+'.json',prelim_bytes),
                ('android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt',
                    (observed/'android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt').read_bytes()),
                ('historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json',
                    (observed/'historical-sid-review-f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json').read_bytes())):
                fd=os.open(receipts/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
            with patch.object(boot,'DIST',dist),patch.object(boot,'SUPERVISION',root/'supervision'), \
                 patch.object(boot,'same_root_file',return_value=True), \
                 patch.object(boot.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_metadata_selection(sha,receipts)
                self.assertEqual(command.call_count,1)
                self.assertIn('seafile-packages.original',command.call_args.args[0][5])
                boot.publish_reviewed_metadata_selection(prelim,receipts)
                self.assertEqual(command.call_count,2)
                self.assertEqual(json.loads((receipts/('selection-publish-'+prelim[:16])/
                    'command-0001.ack.json').read_bytes())['actualExit'],0)
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(sha,receipts)
                with self.assertRaises(AssertionError):boot.publish_reviewed_metadata_selection(prelim,receipts)
            published=receipts/('selection-publish-'+sha[:16])
            self.assertEqual(json.loads((published/'command-0001.ack.json').read_text())['actualExit'],0)
            self.assertFalse(json.loads((published/'stage.result.json').read_text())['httpAttempted'])

    def test_historical_sid_publisher_requires_one_exact_reviewed_payload_and_retains_exit_ack(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            body = {'schemaVersion': 1, 'scope': 'EXACT_HISTORICAL_SID_20250813_EXPIRED_REVIEW',
                'signedInReleaseSha256': '95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',
                'signedSourceIndexSha256': '32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',
                'signedPackagesGzSha256': 'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',
                'signedValidUntil': 'Wed, 20 Aug 2025 08:14:41 UTC',
                'archiveKeyringSha256': '506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'}
            def review(value):
                raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
                sha = hashlib.sha256(raw).hexdigest()
                fd = os.open(receipts / ('historical-sid-review-' + sha + '.json'),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as stream: stream.write(raw)
                return sha
            sha = review(body)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'')) as command, \
                 patch('builtins.print'):
                boot.publish_reviewed_historical_sid(sha, receipts)
                self.assertEqual(command.call_count, 1)
                self.assertIn("seafile-historical-sid-20250813.json", command.call_args.args[0][5])
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_historical_sid(sha, receipts)
                with self.assertRaises(AssertionError):
                    boot.publish_reviewed_historical_sid(review({**body,
                        'signedValidUntil': 'Wed, 19 Aug 2025 08:14:41 UTC'}), receipts)
            record = receipts / ('historical-sid-publish-' + sha[:16])
            self.assertEqual(json.loads((record / 'command-0001.ack.json').read_text())['actualExit'], 0)
            self.assertFalse(json.loads((record / 'stage.result.json').read_text())['globalFreshnessBypass'])

    def test_historical_sid_failed_root_copy_keeps_command_ack_without_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            body = {'schemaVersion': 1, 'scope': 'EXACT_HISTORICAL_SID_20250813_EXPIRED_REVIEW',
                'signedInReleaseSha256': '95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',
                'signedSourceIndexSha256': '32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',
                'signedPackagesGzSha256': 'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',
                'signedValidUntil': 'Wed, 20 Aug 2025 08:14:41 UTC',
                'archiveKeyringSha256': '506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'}
            raw = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
            sha = hashlib.sha256(raw).hexdigest()
            fd = os.open(receipts / ('historical-sid-review-' + sha + '.json'),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream: stream.write(raw)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout=b'')):
                with self.assertRaisesRegex(AssertionError, 'preserve actual ACK'):
                    boot.publish_reviewed_historical_sid(sha, receipts)
            record = receipts / ('historical-sid-publish-' + sha[:16])
            self.assertEqual(json.loads((record / 'command-0001.ack.json').read_text())['actualExit'], 1)
            self.assertTrue((record / 'stage.intent.json').exists())
            self.assertFalse((record / 'stage.result.json').exists())

    def test_metadata_selection_failed_copy_retains_actual_exit_and_original_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dist = root / 'dist'; dist.mkdir(); self.fixture(dist)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            source = {'schemaVersion': 1, 'purpose': 'OFFICIAL_QCLIENT_INPUTS', 'mode': 'METADATA_OBSERVATION',
                'sdkLicenseReviewed': False, 'sdkLicenseSha256': '', 'contextFiles': [],
                'preliminaryDebMembers': [], 'reviewedLicenseText': '', 'derivedClosureSha256': '',
                'jdkParentPinnedImage': '', 'jdkParentReference': '', 'assets': [
                    {'id': 'donetick-release', 'url': 'https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74',
                     'expectedSha256': '', 'expectedBytes': 0, 'category': 'DONETICK_RELEASE_METADATA',
                     'publishedSha1': '', 'reviewedMetadataSha256': '', 'androidPackagePath': '',
                     'packageName': '', 'androidArchiveRoot': ''}]}
            data = json.dumps(source, sort_keys=True, separators=(',', ':')).encode()
            sha = hashlib.sha256(data).hexdigest()
            path = receipts / ('selection-review-' + sha + '.json')
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream: stream.write(data)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'SUPERVISION', root / 'supervision'), \
                 patch.object(boot, 'same_root_file', return_value=True), \
                 patch.object(boot.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout=b'')):
                with self.assertRaisesRegex(AssertionError, 'preserve actual ACK'):
                    boot.publish_reviewed_metadata_selection(sha, receipts)
            result = receipts / ('selection-publish-' + sha[:16])
            self.assertEqual(json.loads((result / 'command-0001.ack.json').read_text())['actualExit'], 1)
            self.assertTrue((result / 'stage.intent.json').exists())
            self.assertFalse((result / 'stage.result.json').exists())

    def test_acceptance_controller_only_is_separate_fixed_bin_lib_tree_with_exit_acks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'acceptance-dist'; dist.mkdir()
            (dist / 'bin').mkdir(); (dist / 'lib').mkdir()
            (dist / 'bin/p0-v3-acceptance').write_bytes(b'unit-only-acceptance-entry')
            (dist / 'lib/acceptance.jar').write_bytes(b'unit-only-acceptance-code')
            self.assertEqual(boot.distribution(dist, 'p0-v3-acceptance')[1]['bin/p0-v3-acceptance'][0], 0o755)
            (dist / 'bin/p0-v3-acceptance').unlink()
            with self.assertRaises(AssertionError):
                boot.distribution(dist, 'p0-v3-acceptance')
            (dist / 'bin/p0-v3-acceptance').write_bytes(b'unit-only-acceptance-entry')
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            supervision = root / 'supervision'
            commands = []
            def native(args, **_):
                commands.append(args)
                source, dest = Path(args[6]), Path(args[7])
                dest.write_bytes(source.read_bytes())
                dest.chmod(int(args[9], 8))
                return SimpleNamespace(returncode=0, stdout=b'')
            def owned(path, data, mode):
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                return True
            with patch.object(boot, 'ACCEPTANCE_DIST', dist), \
                 patch.object(boot, 'root_directory', side_effect=lambda path, command: path.mkdir(mode=0o755, exist_ok=True)), \
                 patch.object(boot, 'same_root_file', side_effect=owned), \
                 patch.object(boot.subprocess, 'run', side_effect=native), patch('builtins.print'):
                boot.stage_controller_only(receipts, supervision, kind='acceptance')
                with self.assertRaises(AssertionError):
                    boot.stage_controller_only(receipts, supervision, kind='acceptance')
            evidence = list(receipts.glob('acceptance-controller-*'))
            self.assertEqual(len(evidence), 1)
            self.assertEqual(len(list(evidence[0].glob('command-*.ack.json'))), len(commands))
            self.assertTrue((evidence[0] / 'stage.result.json').exists())
            self.assertFalse((supervision / 'releases').exists())
            self.assertEqual(len(list((supervision / 'acceptance-releases').glob('*/bin/p0-v3-acceptance'))), 1)
            self.assertTrue(all('systemctl' not in str(command) for command in commands))

    def test_optimized_interpreter_is_rejected_before_effects(self):
        result = subprocess.run([sys.executable, '-O', str(Path(boot.__file__)), '--help'], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Optimized Python', result.stderr)

    def test_main_with_fake_effects_stages_verifies_and_activates_only_named_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'distribution'
            dist.mkdir()
            self.fixture(dist)
            base = root / 'manifests'
            base.mkdir(mode=0o700)
            manifest = base / 'unit.json'
            manifest.write_text('{"name":"unit","processes":[{"id":"app"}]}')
            manifest.chmod(0o600)
            systemd = root / 'systemd'
            systemd.mkdir()
            calls = []
            unit = b'# Managed by p0v3-private-boot-v1; unit-only\n'
            def command(args, **kwargs):
                calls.append(args)
                if 'status-private' in args:
                    return b'[{"id":"app","state":"running"}]\n'
                if 'boot-unit' in args:
                    return unit
                if 'is-active' in args:
                    return b'active\n'
                if 'is-enabled' in args:
                    return b'enabled\n'
                return b''
            def install(source, destination, content, mode):
                destination.write_bytes(content)
                destination.chmod(mode)
            with patch.object(boot, 'DIST', dist), patch.object(boot, 'BASE', base), patch.object(boot, 'SYSTEMD', systemd), \
                 patch.object(boot, 'SUPERVISION', root / 'supervision'), patch.object(boot, 'call', side_effect=command), \
                 patch.object(boot, 'root_directory', side_effect=lambda p: p.mkdir(mode=0o755, exist_ok=True)), \
                 patch.object(boot, 'same_root_file', return_value=False), patch.object(boot, 'install_file', side_effect=install), \
                 patch.object(sys, 'argv', ['unit-only', '--activate', 'unit']), patch('builtins.print'):
                boot.main()
            self.assertEqual((systemd / 'p0v3-private-unit.service').read_bytes(), unit)
            self.assertTrue(any(c[0] == 'systemd-analyze' for c in calls))
            self.assertIn(['sudo', '-n', 'systemctl', 'enable', '--now', 'p0v3-private-unit.service'], calls)


if __name__ == '__main__':
    unittest.main()
