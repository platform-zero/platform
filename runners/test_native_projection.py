"""Synthetic owner-native copies only; no actual OpenSearch service/receipt."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import native_projection as projection
from native_projection import originals

OP = 'nq-' + 'a' * 12


def sha(value): return hashlib.sha256(value).hexdigest()


class ProjectionReaderTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='native-projection-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)
        self.directory = self.root / 'owner-native'; self.directory.mkdir(mode=0o700)
        self.raw_request = b'{"operation":"' + OP.encode() + b'"}'
        self.body = b'{"_id":"original-private-event"}'
        self.raw_result = json.dumps({'requestSha256': sha(self.raw_request),
            'responseSha256': sha(self.body)}, separators=(',', ':')).encode()
        self.raw = {'nativeRequest': self.raw_request, 'nativeResult': self.raw_result,
                    'response': self.body}
        self.names = {'nativeRequest': OP + '.request.json', 'nativeResult': OP + '.result.json',
                      'response': OP + '.response'}
        self.pins = {'schemaVersion': 2}
        for name, value in self.raw.items():
            path = self.directory / self.names[name]
            path.write_bytes(value); path.chmod(0o600)
            self.pins[name] = {'relativePath': 'owner-native/' + self.names[name], 'sha256': sha(value)}

    def test_exact_original_bytes_and_two_native_hash_links(self):
        request, result, response = originals(self.root, OP, self.pins)
        self.assertEqual(request['operation'], OP)
        self.assertEqual(result['requestSha256'], sha(self.raw_request))
        self.assertEqual(response, self.body)
        self.assertNotEqual(sha(self.raw_request), sha(json.dumps({'action': 'DOCUMENT'}).encode()))
        # Empty denied HTTP body is legitimate only when hash matches its original bytes.
        (self.directory / self.names['response']).write_bytes(b'')
        self.pins['response']['sha256'] = sha(b'')
        self.raw_result = json.dumps({'requestSha256': sha(self.raw_request),
            'responseSha256': sha(b'')}, separators=(',', ':')).encode()
        (self.directory / self.names['nativeResult']).write_bytes(self.raw_result)
        self.pins['nativeResult']['sha256'] = sha(self.raw_result)
        self.assertEqual(originals(self.root, OP, self.pins)[2], b'')

    def test_missing_partial_symlink_foreign_and_mutated_files_refuse(self):
        result = self.directory / self.names['nativeResult']
        result.unlink()
        with self.assertRaises((ValueError, FileNotFoundError)): originals(self.root, OP, self.pins)
        result.write_bytes(b'{'); result.chmod(0o600)
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        result.unlink(); result.symlink_to(self.directory / self.names['nativeRequest'])
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        result.unlink(); result.write_bytes(self.raw_result); result.chmod(0o600)
        altered = json.loads(json.dumps(self.pins))
        altered['response']['relativePath'] = '/mnt/media/p0-v3/release-generations/foreign.response'
        with self.assertRaises(ValueError): originals(self.root, OP, altered)
        altered['response']['relativePath'] = 'owner-native/' + self.names['nativeRequest']
        with self.assertRaises(ValueError): originals(self.root, OP, altered)
        (self.directory / self.names['response']).write_bytes(b'changed native body')
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)

    def test_byte_identical_parent_symlink_swap_between_check_and_first_open_refuses(self):
        # Replace the checked parent AFTER both directory descriptors were pinned.
        foreign = self.root / 'identical-foreign'
        foreign.mkdir(mode=0o700)
        for name, raw in self.raw.items():
            path = foreign / self.names[name]
            path.write_bytes(raw); path.chmod(0o600)
        original_read = projection._read
        detached = self.root / 'detached-native'
        swapped = False
        def swap(*args, **kwargs):
            nonlocal swapped
            if not swapped:
                swapped = True
                self.directory.rename(detached)
                self.directory.symlink_to(foreign, target_is_directory=True)
            return original_read(*args, **kwargs)
        try:
            with mock.patch.object(projection, '_read', side_effect=swap):
                with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
            self.assertTrue(swapped)
        finally:
            if self.directory.is_symlink(): self.directory.unlink()
            if detached.exists(): detached.rename(self.directory)

    def test_byte_identical_root_symlink_replacement_refuses(self):
        original_read = projection._read
        detached = self.root.with_name(self.root.name + '-detached')
        swapped = False
        def swap(*args, **kwargs):
            nonlocal swapped
            if not swapped:
                swapped = True
                self.root.rename(detached)
                self.root.symlink_to(detached, target_is_directory=True)
            return original_read(*args, **kwargs)
        try:
            with mock.patch.object(projection, '_read', side_effect=swap):
                with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
            self.assertTrue(swapped)
        finally:
            if self.root.is_symlink(): self.root.unlink()
            if detached.exists(): detached.rename(self.root)

    def test_bounded_object_shape_duplicates_nonfinite_and_linked_response_refuse(self):
        path = self.directory / self.names['response']
        with path.open('wb') as output: output.truncate(1048577)
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        path.write_bytes(self.body)
        self.pins['nativeRequest']['sha256'] = sha(b'{}')
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        self.pins['nativeRequest']['sha256'] = sha(self.raw_request)
        request = self.directory / self.names['nativeRequest']
        request.write_bytes(b'{"operation":1,"operation":2}')
        self.pins['nativeRequest']['sha256'] = sha(request.read_bytes())
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        request.write_bytes(b'{"operation":NaN}')
        self.pins['nativeRequest']['sha256'] = sha(request.read_bytes())
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)
        request.write_bytes(self.raw_request)
        self.pins['nativeRequest']['sha256'] = sha(self.raw_request)
        alias = self.directory / 'linked'; os.link(path, alias)
        with self.assertRaises(ValueError): originals(self.root, OP, self.pins)


if __name__ == '__main__': unittest.main()
