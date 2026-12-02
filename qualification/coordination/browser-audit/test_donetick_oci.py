"""Synthetic metadata controls; neither a live image nor a qualification receipt."""
import hashlib
import io
import json
import tarfile
import unittest

from check_donetick_oci import compare, inventory_review, CONFIG, MANIFEST


def fixture(corrupt=None):
    def descriptor(data, media):
        return {'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'size': len(data), 'mediaType': media}

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w:') as tar:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

        def blob(data, media):
            desc = descriptor(data, media)
            add('blobs/sha256/' + desc['digest'][7:], data if corrupt != media else data[:-1] + b'!')
            return desc

        # Put the layer first, larger than one block, so scanning bodies would fail.
        layer = b'x' * 2049
        ld = blob(layer, 'application/vnd.oci.image.layer.v1.tar+gzip')
        cd = blob(b'{"architecture":"amd64","os":"linux","config":{}}', CONFIG)
        md = blob(json.dumps({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': cd,
                              'layers': [ld]}).encode(), MANIFEST)
        add('index.json', json.dumps({'schemaVersion': 2, 'manifests': [md]}).encode())
        add('oci-layout', b'{"imageLayoutVersion":"1.0.0"}')

    class MetadataOnly(io.BytesIO):
        def read(self, size=-1):
            if size < 0 or self.tell() < 512 + len(layer) and self.tell() + size > 512:
                raise AssertionError('unbounded read or layer payload access')
            return super().read(size)

    record = {'imageId': cd['digest'][7:], 'selectedManifestDigest': md['digest'],
              'os': 'linux', 'architecture': 'amd64'}
    return MetadataOnly(raw.getvalue()), 'donetick.oci\t' + record['imageId'], record


class Controls(unittest.TestCase):
    def test_inventory_only_distinguishes_final_base_from_built_output(self):
        _, _, record = fixture()
        ref = 'docker.io/donetick/donetick@' + record['selectedManifestDigest']
        record.update(product='donetick', pinnedImage=ref)
        recipe = f'FROM build AS build\nFROM {ref}\nCOPY --from=build /donetick /donetick\n'
        reviewed = inventory_review(record, recipe)
        self.assertTrue(reviewed['matchesRecipeFinalBase'])
        self.assertFalse(reviewed['localPatchedOutputEstablished'])
        self.assertFalse(reviewed['liveAdmission'])
        self.assertEqual(reviewed['unpinnedBuildStages'],['build'])
        pinned_recipe=recipe.replace('FROM build AS', 'FROM build@sha256:'+'d'*64+' AS')
        pinned=inventory_review(record,pinned_recipe)
        self.assertEqual(pinned['unpinnedBuildStages'],[])
        self.assertFalse(pinned['localPatchedOutputEstablished'])
        for altered in (recipe.replace(ref, 'docker.io/donetick/donetick:latest'), recipe.replace('COPY --from=build', 'RUN')):
            with self.assertRaises(ValueError): inventory_review(record, altered)
        with self.assertRaises(ValueError): inventory_review(dict(record,pinnedImage='foreign:latest'), recipe)

    def test_metadata_chain_without_layer_reads(self):
        stream, table, record = fixture()
        self.assertEqual(compare(stream, table, record)['manifest'], record['selectedManifestDigest'])

    def test_blob_names_cannot_vouch_for_bytes(self):
        for media in (MANIFEST, CONFIG):
            with self.subTest(media=media), self.assertRaisesRegex(ValueError, 'digest mismatch'):
                compare(*fixture(corrupt=media))

    def test_bundle_row_must_select_original_config(self):
        stream, table, record = fixture()
        with self.assertRaisesRegex(ValueError, 'bundle selection'):
            compare(stream, table.replace(record['imageId'], 'f' * 64), record)


if __name__ == '__main__':
    unittest.main()
