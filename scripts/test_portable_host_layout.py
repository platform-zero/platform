import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


boot = module('private_boot_portable_test', 'install-private-boot-units.py')
store = module('store_portable_test', 'prepare-canonical-store.py')


class PortableHostLayoutTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / 'authority'
        self.base.mkdir(mode=0o700)
        self.policy = dict(schemaVersion=1, siteId='west', profile='private-native-bao-principals-v2',
                           privateDomain='west.test', publicActivation=False, rssPublication=False)
        self.create_site('west', 1850, 1851)

    def create_site(self, name, uid, gid):
        site = self.base / name
        site.mkdir(mode=0o700)
        policy = {**self.policy, 'siteId': name, 'privateDomain': name + '.test'}
        policy_bytes = boot.portable_canonical(policy)
        self.write_private(site / 'policy.json', policy_bytes)
        location = self.root / name
        location.mkdir(mode=0o700)
        release = location / 'distribution'
        release.mkdir(mode=0o700)
        manifest = b'detached test release bytes, no claim of production artifact'
        self.write_private(release / 'portable-release.json', manifest)
        tools = {role: {'path': str(location / 'tools' / role), 'sha256': 'a' * 64}
                 for role in ('java', 'podman', 'sudo', 'setpriv', 'systemctl', 'platform-controller', 'quadlet-generator')}
        tools['java']['path'] = str(location / 'java/bin/java')
        tools['platform-controller']['path'] = str(release / 'controller/bin/p0-v3-platform')
        value = dict(schemaVersion=1, siteId=name, sitePolicySha256=hashlib.sha256(policy_bytes).hexdigest(),
                     releaseManifestSha256=hashlib.sha256(manifest).hexdigest(), ownerUid=uid, ownerGid=gid,
                     dataRoot=str(location / 'state'), runtimeRoot=str(location / 'run'), releaseRoot=str(release), tools=tools)
        self.write_private(site / 'bootstrap.json', boot.portable_canonical(value))
        return value

    @staticmethod
    def write_private(path, content):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(content)

    def plan(self, name='west', uid=None):
        return boot.portable_host_plan(name, self.base, anchor=self.root, authority_uid=os.getuid() if uid is None else uid)

    def test_two_layouts_keep_root_writes_outside_owner_roots(self):
        east = self.create_site('east', 2050, 2060)
        west = self.plan()
        other = self.plan('east')
        self.assertEqual((west['ownerUid'], west['ownerGid']), (1850, 1851))
        self.assertNotEqual(west['module'], other['module'])
        self.assertFalse(Path(other['module']).is_relative_to(east['dataRoot']))
        self.assertFalse(Path(other['run']).is_relative_to(east['runtimeRoot']))
        self.assertEqual(west['unitRoot'], '/etc/systemd/system')
        for result in (west, other):
            self.assertEqual(result['ready'], hashlib.sha256(result['configuration'].encode()).hexdigest() + '\n')
            self.assertIn('lock_type = "file"', result['configuration'])
            self.assertNotIn('/mnt/media/p0-v3', str(result))

    def test_authority_requires_exact_owner_regular_single_link_and_hash(self):
        with self.assertRaises(ValueError):
            self.plan(uid=os.getuid() + 1)
        path = self.base / 'west/bootstrap.json'
        original = path.read_bytes()
        external = self.root / 'duplicate'
        os.link(path, external)
        with self.assertRaises(ValueError):
            self.plan()
        external.unlink()
        path.rename(external)
        path.symlink_to(external)
        with self.assertRaises(OSError):
            self.plan()
        path.unlink()
        self.write_private(path, original)
        bootdoc = boot.portable_doc(original)
        (Path(bootdoc['releaseRoot']) / 'portable-release.json').write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            self.plan()

    def test_bootstrap_refuses_injection_alias_and_overlap(self):
        path = self.base / 'west/bootstrap.json'
        original = boot.portable_doc(path.read_bytes())
        for bad in ('/etc', f'{self.root}//x', '/x/../escape', '/tmp/a\nExecStart=/bin/sh', original['releaseRoot']):
            path.write_bytes(boot.portable_canonical({**original, 'dataRoot': bad}))
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.plan()
        with self.assertRaises(ValueError):
            boot.portable_doc(b'{"ownerUid":1,"ownerUid":2}')
        with self.assertRaises(ValueError):
            self.plan('../west')

    def test_portable_entrypoints_do_not_enter_historical_effects(self):
        for main, args in ((boot.main, ['--portable-plan', 'west', '--activate']),
                           (store.main, ['--portable-plan', 'west', 'q-000000000001', 'a' * 64])):
            with patch.object(sys, 'argv', ['program', *args]), self.assertRaises(ValueError):
                main()


if __name__ == '__main__':
    unittest.main()
