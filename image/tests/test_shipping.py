"""Offline image boundary tests. No VM, credentials, mounts or release pins."""
import hashlib
import io
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

IMAGE = Path(__file__).resolve().parents[1]
layout = runpy.run_path(str(IMAGE/'guest_layout.py'))
check = runpy.run_path(str(IMAGE/'check-payload.py'))['check']
records = runpy.run_path(str(IMAGE/'inspect-shipping.py'))['root_records']


class Shipping(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bundle = b = Path(scratch.name)
        for folder in ('units', 'images', 'site-templates', 'release-inputs'):
            (b/folder).mkdir()
        for name in ('inputs.tsv', 'site-render.tsv', 'site-pki.tsv'):
            (b/name).touch()
        (b/'services.list').write_text('p0v3-vm-app.service\n')
        (b/'units/p0v3-vm-app.container').write_text('Network=p0v3-vm-net-app.network:alias=app\n')
        (b/'units/p0v3-vm-net-app.network').touch()
        (b/'images.tsv').write_text('app.oci\t'+'1'*64+'\n')
        (b/'images/app.oci').touch()

    def test_exact_set_and_regular_members(self):
        check(self.bundle)
        for path in ('images/extra.oci', 'units/extra.container', 'units/p0v3-vm-net-extra.network'):
            extra = self.bundle/path
            extra.touch()
            with self.assertRaises(ValueError):
                check(self.bundle)
            extra.unlink()
        for path in ('images/app.oci', 'units/p0v3-vm-app.container', 'units/p0v3-vm-net-app.network'):
            original = self.bundle/path
            saved = original.rename(self.bundle/'outside')
            with self.assertRaises(ValueError):
                check(self.bundle)
            original.symlink_to(saved)
            with self.assertRaises(ValueError):
                check(self.bundle)
            saved.replace(original)

    def test_installed_bindings_and_unplanned_overrides(self):
        b = self.bundle
        root = b/'root'
        units = root/'etc/containers/systemd'
        system = root/'etc/systemd/system'
        system.mkdir(parents=True)
        for name in ('p0-appliance', 'p0-site-prepare', 'p0-rtc-media', 'p0-rtc-media-prepare'):
            (system/(name+'.service')).touch()
        payload = root/'usr/share/p0'
        payload.mkdir(parents=True)
        (b/'volumes.tsv').write_text('app-data\t1000\t1000\n')
        with (b/'units/p0v3-vm-app.container').open('a') as f:
            f.write('Volume=/var/lib/p0/volumes/app-data:/data:rw,rprivate\n')
        for name in ('initializers.tsv', 'site-policy.list'):
            (b/name).touch()
        with (b/'services.list').open('a') as services:
            for name in ('homeassistant', 'caddy', 'guard-decisions', 'rtc-authorizer', 'livekit'):
                services.write('p0v3-vm-'+name+'.service\n')
                (b/'units'/('p0v3-vm-'+name+'.container')).write_text('Network=none\n')
        for file in b.iterdir():
            if file.is_file():
                shutil.copy(file, payload)
        shutil.copytree(b/'units', units)
        helpers = root/'usr/libexec/p0'
        helpers.mkdir(parents=True)
        review = layout['review']
        with self.assertRaisesRegex(ValueError, 'missing installed helper'):
            review(b, root, install=True)
        for name in ('guard-decisions', 'rtc-edge-ca', 'rtc-private-media'):
            (helpers/name).touch(mode=0o755)
        result = review(b, root, install=True)
        self.assertEqual(result, review(b, root))
        self.assertFalse(result['runtimeObserved'])
        self.assertEqual(result['volumes']['app-data']['readers'], ['p0v3-vm-app.container'])
        facts = result['units']
        self.assertIn('p0-rtc-media.service', facts['p0-appliance.service']['Requires'])
        (system/'p0-rtc-media.service').unlink()
        with self.assertRaisesRegex(ValueError, 'missing service binding'):
            review(b, root)
        (system/'p0-rtc-media.service').touch()
        self.assertEqual(facts['p0v3-vm-caddy.container']['Volume'], ['/run/p0-decisions:/run/p0-decisions:ro,rprivate'])
        self.assertIn('/run/p0-decisions:/run/p0-decisions:rw,rprivate', facts['p0v3-vm-guard-decisions.container']['Volume'])
        self.assertIn('p0v3-vm-caddy.service', facts['p0v3-vm-rtc-authorizer.container']['Requires'])
        self.assertEqual(facts['p0v3-vm-livekit.container']['EnvironmentFile'], ['/run/p0-rtc-media/sfu.env'])
        self.assertEqual(facts['p0v3-vm-net-app.network']['Requires'], ['p0-site-prepare.service'])
        self.assertEqual(facts['p0v3-vm-homeassistant.container']['Volume'],
                         ['/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate'])
        for path in (units/'p0v3-vm-app.container', payload/'volumes.tsv',
                     units/'p0v3-vm-caddy.container.d/20-decisions.conf'):
            original = path.read_bytes()
            path.write_bytes(original+b'Network=p0v3-vm-net-db-admin.network\n')
            with self.assertRaises(ValueError):
                review(b, root)
            path.write_bytes(original)
        (units/'p0v3-vm-caddy.container.d/99-extra.conf').write_text('Volume=/unexpected:/run/secrets\n')
        with self.assertRaisesRegex(ValueError, 'unplanned'):
            review(b, root)

    def test_helper_authority_is_not_file_presence(self):
        b = self.bundle
        root = b/'root'
        helpers = root/'usr/libexec/p0'
        helpers.mkdir(parents=True)
        (helpers/'kopia-verify').touch(mode=0o755)
        select = layout['helper_bindings']
        self.assertEqual(select(b, root), set())
        auth = b/'auth-plan.json'
        auth.write_text('{"mode":"sso", "journeys":{"v3/kopia/r1": "scoped_operator_sso"}}')
        with self.assertRaises(ValueError):
            select(b, root)
        (b/'tasks').mkdir()
        (b/'tasks/kopia.json').touch()
        self.assertEqual(select(b, root), {'kopia-verify'})
        auth.write_text(auth.read_text().replace('"sso"', '"direct"'))
        with self.assertRaises(ValueError):
            select(b, root)

    def test_inventory_duplicate_and_partial_row(self):
        for name in ('images.tsv', 'services.list'):
            path = self.bundle/name
            original = path.read_bytes()
            for invalid in (original*2, original[:-1]):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    check(self.bundle)
            path.write_bytes(original)

    def test_optimized_python_still_checks_input_bindings(self):
        command = [sys.executable, '-IBO', IMAGE/'check-input-bindings.py', self.bundle]
        subprocess.run(command, check=True, capture_output=True)
        (self.bundle/'release-inputs/extra').touch()
        failed = subprocess.run(command, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b'inconsistent guest input bindings: release-inputs', failed.stderr)

    def test_inventory_preserves_metadata_and_detects_truncation(self):
        header = (b'a\\ b R 1 644 0 42 3 0 0\nlink S 1 777 0 0 a b\n'
                  b'#\n# START OF DATA - DO NOT MODIFY\n#\n')
        file, link = records(io.BytesIO(header+b'abc'))
        self.assertEqual(file['sha256'], hashlib.sha256(b'abc').hexdigest())
        self.assertIn('644 0 42', file['root'])
        self.assertEqual(link, {'root':'link S 1 777 0 0 a b'})
        for data in (b'ab', b'abcd'):
            with self.assertRaises(ValueError):
                list(records(io.BytesIO(header+data)))
