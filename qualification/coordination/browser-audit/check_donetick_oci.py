"""Compare DoneTick OCI *metadata* to the acquisition record. No engine or layer reads."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[3]
INVENTORY = ROOT / 'release/downloaded-candidate-inventory.json'
RECIPE = ROOT / 'graph/components/donetick/oci/Containerfile'
HEX = r'[0-9a-f]{64}'
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
CONFIG = 'application/vnd.oci.image.config.v1+json'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def public_file(path, limit):
    require(path == path.resolve() and path.is_file() and 0 < path.stat().st_size <= limit,
            'expected a bounded regular public input, without symlinks')
    return path


def headers(stream):
    # This bundle uses plain tar with short names. Skip payload *and* padding by
    # seeking to the next header. Reject extended formats rather than decoding them.
    size = stream.seek(0, 2)
    offset = 0
    entries = {}
    for _ in range(64):
        stream.seek(offset)
        raw = stream.read(512)
        if raw == bytes(512):
            return entries
        info = tarfile.TarInfo.frombuf(raw, 'ascii', 'strict')
        require(info.name not in entries and info.size >= 0 and
                (info.type == tarfile.DIRTYPE and info.size == 0 and info.name in ('blobs', 'blobs/sha256') or
                 info.type == tarfile.REGTYPE and
                 (info.name in ('oci-layout', 'index.json') or re.fullmatch('blobs/sha256/' + HEX, info.name))),
                'unexpected or duplicate OCI tar member')
        entries[info.name] = (offset + 512, info.size)
        offset += 512 + ((info.size + 511) // 512) * 512
        require(offset + 512 <= size, 'truncated OCI tar')
    raise ValueError('too many OCI tar headers')


def compare(stream, table, record):
    rows = [s.split('\t') for s in table.splitlines() if s.split('\t', 1)[0] == 'donetick.oci']
    require(rows == [['donetick.oci', record['imageId']]], 'bundle selection differs from inventory config')
    entries = headers(stream)

    def metadata(name):
        offset, size = entries[name]
        require(0 < size <= 65536, 'oversized or empty OCI metadata')
        stream.seek(offset)
        data = stream.read(size)
        require(len(data) == size, 'truncated OCI metadata')
        return data

    def verified(descriptor, expected, media_type):
        require(re.fullmatch('sha256:' + HEX, expected) and descriptor['digest'] == expected and
                descriptor['mediaType'] == media_type, 'descriptor does not select acquired bytes')
        data = metadata('blobs/sha256/' + expected[7:])
        require(len(data) == descriptor['size'] and hashlib.sha256(data).hexdigest() == expected[7:],
                'metadata blob size or digest mismatch')
        return json.loads(data)

    require(json.loads(metadata('oci-layout')) == {'imageLayoutVersion': '1.0.0'}, 'unsupported layout')
    index = json.loads(metadata('index.json'))
    require(index['schemaVersion'] == 2 and len(index['manifests']) == 1, 'ambiguous OCI index')
    pin = record['selectedManifestDigest']
    manifest = verified(index['manifests'][0], pin, MANIFEST)
    require(manifest['schemaVersion'] == 2 and manifest['mediaType'] == MANIFEST, 'unexpected manifest')
    config_pin = 'sha256:' + record['imageId']
    config = verified(manifest['config'], config_pin, CONFIG)
    require(config['os'] == record['os'] == 'linux' and config['architecture'] == record['architecture'] == 'amd64',
            'platform mismatch')
    return {'manifest': pin, 'config': config_pin, 'platform': 'linux/amd64',
            'layerDescriptors': len(manifest['layers']), 'layersRead': False,
            'configHasRevisionLabel': 'org.opencontainers.image.revision' in config['config'].get('Labels', {})}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path, help='canonical absolute public bundle directory')
    bundle = parser.parse_args().bundle
    inventory = json.loads(public_file(INVENTORY, 1 << 20).read_bytes())
    record, = (r for r in inventory['images'] if r['product'] == 'donetick')
    table = public_file(bundle / 'images.tsv', 65536).read_text(encoding='ascii')
    with public_file(bundle / 'images/donetick.oci', 128 << 20).open('rb', buffering=0) as stream:
        result = compare(stream, table, record)
    # Compare the digest on the final FROM, not a revision string in a build stage.
    stages = re.findall(r'^FROM (\S+)', public_file(RECIPE, 65536).read_text(), re.MULTILINE)
    require(stages and stages[-1] == 'docker.io/donetick/donetick@' + result['manifest'],
            'selected upstream manifest no longer matches the local recipe final base')
    print(json.dumps({**result, 'matchesRecipeFinalBase': True}, sort_keys=True))
