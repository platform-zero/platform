#!/usr/bin/env python3
import gzip
import hashlib
import io
import json
from pathlib import Path
from runpy import run_path
import tarfile
from tempfile import TemporaryDirectory
import unittest

import compare


def sha(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.recipe = self.tmp / 'recipe'
        self.recipe.mkdir()
        for filename in compare.RECIPE_FILES:
            (self.recipe / filename).write_text(filename)
        self.lock = {'sourceDateEpoch': 123, 'buildahVersion': '1.39.3', 'files': [],
                     'images': {'postgres': {'layers': [self.descriptor(b'base')], 'diffIds': [sha(b'base')]}}}
        (self.recipe / 'inputs.lock.json').write_text(json.dumps(self.lock))

    @staticmethod
    def descriptor(data):
        return {'digest': sha(data), 'size': len(data)}

    def fixture(self, worker, *, extension=b'extension', boot=None, compressed=False, wrong_diff=False):
        root = self.tmp / worker
        root.mkdir()
        base = b'base'
        config = json.dumps({'os': 'linux', 'architecture': 'amd64', 'config': {'Labels': compare.LABELS},
                             'rootfs': {'diff_ids': [sha(base), sha(b'fabricated' if wrong_diff else extension)]}}).encode()
        if compressed:
            base = gzip.compress(base, mtime=0)
        media = 'application/vnd.oci.image.layer.v1.tar'
        manifest = json.dumps({'schemaVersion': 2, 'config': self.descriptor(config), 'layers': [
            {**self.descriptor(base), 'mediaType': media + ('+gzip' if compressed else '')},
            {**self.descriptor(extension), 'mediaType': media}]}).encode()
        with tarfile.open(root / 'postgres-timescale.oci', 'w') as tar:
            entries = {'oci-layout': b'{"imageLayoutVersion":"1.0.0"}',
                       'index.json': json.dumps({'manifests': [self.descriptor(manifest)]}).encode()}
            entries.update({'blobs/' + sha(b).replace(':', '/'): b for b in (base, extension, manifest, config)})
            for name, data in entries.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        (root / 'worker-environment.json').write_text(json.dumps({'worker': worker, 'bootId': boot or 'a'*35 + worker[-1],
           'osReleaseSha256': 'b'*64, 'packagesSha256': 'c'*64, 'kernel': 'fixture'}))
        (root / 'buildah.version').write_text('buildah version 1.39.3 (fixture)\n')
        (root / 'manifest.digest').write_text(sha(manifest))
        (root / 'build.log').write_bytes(b'build log\n')
        (root / 'context.sha256').write_text(''.join(f'{compare.digest(self.recipe/n)}  {n}\n'
                                                    for n in ('Containerfile', 'smoke.sh', 'inputs.lock.json')))
        receipt = compare.inventory(root, worker, self.recipe)
        (root / 'provenance.json').write_text(json.dumps(receipt))
        return root

    def load(self, root):
        return compare.load(root, root.name, self.recipe)

    def test_worker_output_requires_the_artifact_not_its_evidence(self):
        unpack = run_path(str(Path(__file__).with_name('run-worker.py')))['unpack_candidate']
        tar_path = self.tmp / 'candidate.tar'
        for idx, names in enumerate([['./postgres-timescale.oci', './extra-note'], ['./build.log']]):
            with tarfile.open(tar_path, 'w') as tar:
                for name in names:
                    payload = b'fixture'
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    tar.addfile(member, io.BytesIO(payload))
            out = self.tmp / f'output-{idx}'
            if idx == 0:
                unpack(tar_path, out)
                self.assertEqual([out / 'postgres-timescale.oci'], list(out.iterdir()))
                self.assertEqual(payload, (out / 'postgres-timescale.oci').read_bytes())
            else:
                with self.assertRaisesRegex(SystemExit, 'no OCI archive'):
                    unpack(tar_path, out)

    def test_publish_requires_bound_witness_and_does_not_overwrite(self):
        root = self.fixture('worker-a')
        out = self.tmp / 'oci'
        out.mkdir()
        log = root / 'sql-restore.log'
        marker = ('P0_R1_SQL_RESTORE_PASS: Apache hypertable, privilege and feature denials, '
                  'fresh logical restore\n')
        log.write_text(f"{'a'*64}  postgres-timescale.oci\n{marker}")
        with self.assertRaisesRegex(SystemExit, 'no successful SQL/restore witness'):
            compare.publish(root, 'worker-a', out, self.recipe)
        archive = root / 'postgres-timescale.oci'
        log.write_text(f'{compare.digest(archive)}  postgres-timescale.oci\n{marker}')
        dest = out / archive.name
        dest.write_bytes(b'untouched')
        with self.assertRaises(FileExistsError):
            compare.publish(root, 'worker-a', out, self.recipe)
        self.assertEqual(dest.read_bytes(), b'untouched')
        dest.unlink()
        self.assertEqual(compare.publish(root, 'worker-a', out, self.recipe), dest)
        self.assertEqual(compare.digest(archive), compare.digest(dest))

    def test_matching_candidate_never_admits(self):
        result = compare.compare(self.load(self.fixture('worker-a')), self.load(self.fixture('worker-b')))
        self.assertTrue(result['matchingImage'])
        self.assertFalse(result['admitted'])

    def test_independent_output_difference_reported(self):
        a = self.load(self.fixture('worker-a'))
        b = self.load(self.fixture('worker-b', extension=b'other extension'))
        self.assertEqual({'manifest', 'config', 'layers'}, compare.compare(a, b)['differences'].keys())

    def test_recompressed_base_verified_but_not_bit_identical(self):
        a = self.load(self.fixture('worker-a'))
        b = self.load(self.fixture('worker-b', compressed=True))
        self.assertEqual({'manifest', 'layers'}, compare.compare(a, b)['differences'].keys())

    def test_refuse_fabricated_diff_id(self):
        with self.assertRaisesRegex(SystemExit, 'diff ID mismatch'):
            self.fixture('worker-a', wrong_diff=True)

    def test_refuse_duplicate_boot_or_worker(self):
        a = self.load(self.fixture('worker-a'))
        b = self.load(self.fixture('worker-b', boot=a['worker']['bootId']))
        for other in (a, b):
            with self.assertRaisesRegex(SystemExit, 'distinct'):
                compare.compare(a, other)

    def test_refuse_changed_context_log_and_receipt(self):
        root = self.fixture('worker-a')
        for filename, changed, error in [('context.sha256', b'wrong', 'wrong build context'),
                                         ('build.log', b'changed build log', 'worker receipt'),
                                         ('provenance.json', b'{}', 'worker receipt')]:
            with self.subTest(filename=filename, error=error):
                path = root / filename
                saved = path.read_bytes()
                path.write_bytes(changed)
                with self.assertRaisesRegex(SystemExit, error):
                    self.load(root)
                path.write_bytes(saved)

    def test_refuse_changed_blob_and_wrong_worker(self):
        root = self.fixture('worker-a')
        with self.assertRaisesRegex(SystemExit, 'worker environment'):
            compare.load(root, 'worker-b', self.recipe)
        path = root / 'postgres-timescale.oci'
        with tarfile.open(path) as tar:
            offset = tar.getmember('blobs/'+sha(b'extension').replace(':', '/')).offset_data
        with path.open('r+b') as f:
            f.seek(offset)
            f.write(b'X')
        with self.assertRaisesRegex(SystemExit, 'wrong blob'):
            self.load(root)


if __name__ == '__main__':
    unittest.main()
