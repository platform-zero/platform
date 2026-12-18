import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest

from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
seal = SimpleNamespace(**runpy.run_path(str(HERE.parent/'seal-full.py')))
ROOT = HERE.parents[5]
FULL_CONFIG = 'd7770624addca31d82d7509f28ca12c494fde0511fed6ece8ebc952398b99ce0'
FULL_MANIFEST = 'cf102548a5c48f0e2e84bec8facc9f5cb707fab41a8df4157503a9eaa1c266a2'
UNSEALED = 'error("Full-stack Jellyfin candidate is unsealed; see graph/components/jellyfin/oci/sso/README.md")'


class SealTests(unittest.TestCase):
    def test_reviewed_compiler_is_sealed_and_cannot_be_resealed(self):
        current = (ROOT/seal.CODE).read_text()
        pair = f'"{FULL_CONFIG}" to "{FULL_MANIFEST}"'
        self.assertEqual(current.count(pair), 1)
        self.assertNotIn(UNSEALED, current)
        with self.assertRaisesRegex(ValueError, 'unrecognized Jellyfin compiler guard'):
            seal.update_compiler(current, 'a'*64, 'b'*64)
        # Reconstruct only the exact reviewed pre-seal state, in memory.
        candidate = current.replace(pair, UNSEALED)
        self.assertEqual(seal.update_compiler(candidate, FULL_MANIFEST, FULL_CONFIG), current)

    def test_only_media_guard_changes_and_scoped_retains_old_exact_pair(self):
        original = f'''                    val (config, manifest) = if (selected.fullStack)
                        {UNSEALED}
                    else "{seal.SCOPED_CONFIG}" to "{seal.SCOPED_MANIFEST}"
                    require(media.matchesGuestPin(config, manifest)) {{ "Wrong Jellyfin SSO image" }}
                }} else GuestJellyfinPlayback.requireCandidate(media)'''
        manifest, config = 'a'*64, 'b'*64
        result = seal.update_compiler(original, manifest, config)
        self.assertEqual(result, original.replace(UNSEALED, f'"{config}" to "{manifest}"'))
        self.assertIn(f'else "{seal.SCOPED_CONFIG}" to "{seal.SCOPED_MANIFEST}"', result)
        self.assertIn('else GuestJellyfinPlayback.requireCandidate(media)', result)
        with self.assertRaises(ValueError):
            seal.update_compiler(original + '\n' + UNSEALED, manifest, config)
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
