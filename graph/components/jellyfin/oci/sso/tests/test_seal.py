import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest

from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
seal = SimpleNamespace(**runpy.run_path(str(HERE.parent/'seal-full.py')))
ROOT = HERE.parents[5]


class SealTests(unittest.TestCase):
    def test_only_media_guard_changes_and_scoped_retains_old_exact_pair(self):
        original = (ROOT/seal.CODE).read_text()
        manifest, config = 'a'*64, 'b'*64
        result = seal.update_compiler(original, manifest, config)
        self.assertIn(f'"{config}" to "{manifest}"', result)
        self.assertIn(f'else "{seal.SCOPED_CONFIG}" to "{seal.SCOPED_MANIFEST}"', result)
        self.assertIn('else GuestJellyfinPlayback.requireCandidate(media)', result)
        self.assertEqual(original[:original.index('            if (boot.any { it.product == "jellyfin" })')],
                         result[:result.index('            if (boot.any { it.product == "jellyfin" })')])
        self.assertEqual(original.split('            if (boot.any { GuestChoreAuth', 1)[1],
                         result.split('            if (boot.any { GuestChoreAuth', 1)[1])
        for a, b in [(seal.SCOPED_MANIFEST, config), (manifest, seal.SCOPED_CONFIG), ('z'*64, config)]:
            with self.assertRaises(ValueError):
                seal.update_compiler(original, a, b)
        with self.assertRaises(ValueError):
            seal.update_compiler(original.replace('Wrong Jellyfin SSO image', 'Unknown pin'), manifest, config)

    def test_rejects_incomplete_conflicting_tampered_and_symlinked_abi_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            d = p/'plugin'; d.mkdir()
            a = d/seal.ADAPTER; b = d/'fixed.dll'; log = p/'abi.log'
            a.write_bytes(b'new adapter bytes'); b.write_bytes(b'pinned dependencies')
            sha, fixed = hashlib.sha256(a.read_bytes()).hexdigest(), hashlib.sha256(b.read_bytes()).hexdigest()
            pins = {a.name:'0'*64,b.name:fixed}
            one = f'{sha} {a.name}\n'; two = f'{fixed} {b.name}\n'
            log.write_text('Build succeeded.\n'+one+two)
            self.assertEqual(seal.abi_receipt(log,d,pins), {a.name:sha,b.name:fixed})
            for bad in (one, one+one+two, one+two+f'{fixed} foreign.dll\n'):
                log.write_text(bad)
                with self.assertRaises(ValueError):
                    seal.abi_receipt(log,d,pins)
            log.write_text(one+two)
            b.write_bytes(b'not the pinned dependencies')
            with self.assertRaises(ValueError):
                seal.abi_receipt(log,d,pins)
            b.unlink(); (p/'outside').write_bytes(b'pinned dependencies'); b.symlink_to(p/'outside')
            with self.assertRaises(ValueError):
                seal.abi_receipt(log,d,pins)


if __name__ == '__main__':
    unittest.main()
