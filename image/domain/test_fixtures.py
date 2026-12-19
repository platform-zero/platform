"""Exercise the data split without manufacturing a release lock."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import fixtures


class ExternalTemplates(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bundle = b = Path(scratch.name)
        (b/'site-policy.list').write_text('full-stack-sso-roster\n')
        for name in ('site-templates', 'site-full-sso-templates', 'site-operator-sso-templates', 'units'):
            (b/name).mkdir()
            (b/name/'identity-realm.json').write_text(name)

    def test_digest_binds_only_disposable_data(self):
        b = self.bundle
        payload = b/'root'
        payload.mkdir()
        fixtures.stage(b, payload)
        data, targets = fixtures.pack(b)
        self.assertEqual((payload/'site-policy.list').read_bytes(), b'operator-only-sso-v1\n')
        self.assertEqual((payload/'qualification.sha256').read_text(), hashlib.sha256(data).hexdigest()+'\n')
        self.assertEqual(set(targets), {'site-templates', 'site-full-sso-templates'})
        for target in targets:
            self.assertEqual(list((payload/target).iterdir()), [])
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.getnames()), {'site-policy.list', 'site-templates/identity-realm.json',
                                                       'site-full-sso-templates/identity-realm.json'})
            self.assertTrue(all(m.isfile() and m.mode == 0o444 for m in archive))
        member = b/'site-templates/identity-realm.json'
        member.touch()
        self.assertEqual(fixtures.pack(b)[0], data)
        member.write_text('changed')
        self.assertNotEqual(fixtures.pack(b)[0], data)

    def test_no_indirect_sources(self):
        member = self.bundle/'site-templates/identity-realm.json'
        member.unlink()
        member.symlink_to(self.bundle/'site-policy.list')
        with self.assertRaises((OSError, ValueError)):
            fixtures.pack(self.bundle)
