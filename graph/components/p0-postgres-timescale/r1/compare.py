#!/usr/bin/env python3
"""Offline integrity/provenance consistency check, not worker attestation or admission."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import tarfile

from acquire import GIB, RECIPE, check_oci, require

WORKER_ID = re.compile(r'[a-z][a-z0-9-]{0,47}')
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
SMOKE = b'P0_R1_BUILD_SMOKE: PG17/Timescale hypertable write/read and wrong-role denial'
RECIPE_FILES = ('Containerfile', 'smoke.sh', 'inputs.lock.json', 'product.json', 'acquire.py',
                'build-on-worker.sh', 'compare.py', 'orchestrate.py', 'worker-media.lock.json',
                'run-worker.py', 'worker-guest.sh')
LABELS = {'io.p0.appliance.product': 'p0-postgres-timescale', 'io.p0.appliance.revision': '1',
          'io.p0.appliance.admission': 'not-qualified'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def bounded_file(path, max_size):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= max_size,
            f'invalid file or size: {path.name}')
    return path


def unique_json(raw):
    def pairs(items):
        obj = dict(items)
        require(len(obj) == len(items), 'duplicate JSON key')
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


def check_diff_ids(archive, layers, expected):
    # Storage/export may recompress base layers. Verify the uncompressed bytes, not
    # just the config's claimed diff IDs, while reporting compressed identity separately.
    remaining = 3 * GIB
    with tarfile.open(archive, 'r:') as tar:
        for layer, wanted in zip(layers, expected, strict=True):
            media = layer['mediaType']
            require(media in ('application/vnd.oci.image.layer.v1.tar', 'application/vnd.oci.image.layer.v1.tar+gzip'),
                    'unsupported candidate layer media type')
            blob = tar.extractfile('blobs/' + layer['digest'].replace(':', '/', 1))
            with blob, (gzip.GzipFile(fileobj=blob) if media.endswith('+gzip') else blob) as stream:
                h = hashlib.sha256()
                while chunk := stream.read(1 << 20):
                    remaining -= len(chunk)
                    require(remaining >= 0, 'candidate exceeds expanded verification budget')
                    h.update(chunk)
            require('sha256:' + h.hexdigest() == wanted, 'candidate layer diff ID mismatch')


def inventory(directory, worker, recipe=RECIPE):
    require(WORKER_ID.fullmatch(worker), 'invalid independently assigned worker ID')
    lock = unique_json((recipe / 'inputs.lock.json').read_bytes())
    base = lock['images']['postgres']['diffIds']
    archive = bounded_file(directory / 'postgres-timescale.oci', 1536 * (1 << 20))
    log = bounded_file(directory / 'build.log', 4 * (1 << 20))
    require(log.read_bytes().splitlines().count(SMOKE) == 1, 'missing or ambiguous build SQL witness')
    assembler = bounded_file(directory / 'buildah.version', 1024).read_text().strip()
    require(assembler.startswith('buildah version ' + lock['buildahVersion'] + ' '), 'wrong assembler version')
    worker_environment = unique_json(bounded_file(directory / 'worker-environment.json', 8192).read_bytes())
    require(set(worker_environment) == {'worker', 'bootId', 'osReleaseSha256', 'packagesSha256', 'kernel'} and
            worker_environment['worker'] == worker and
            re.fullmatch(r'[a-f0-9-]{36}', worker_environment['bootId']) and
            all(re.fullmatch(r'[a-f0-9]{64}', worker_environment[k]) for k in ('osReleaseSha256', 'packagesSha256')) and
            0 < len(worker_environment['kernel']) < 256, 'invalid worker environment receipt')
    manifest_digest = bounded_file(directory / 'manifest.digest', 128).read_text().strip()
    require(DIGEST.fullmatch(manifest_digest), 'invalid candidate digest')
    with tarfile.open(archive, 'r:') as tar:
        raw = None
        for i, member in enumerate(tar):
            require(i < 128, 'oversized archive inventory')
            if member.name == 'blobs/' + manifest_digest.replace(':', '/', 1):
                require(member.isfile() and 0 < member.size <= 65536, 'invalid candidate manifest')
                raw = tar.extractfile(member).read()
                break
        require(raw is not None, 'missing candidate manifest')
    require('sha256:' + hashlib.sha256(raw).hexdigest() == manifest_digest, 'manifest digest mismatch')
    manifest = unique_json(raw)
    layers = [{k: x[k] for k in ('digest', 'size')} for x in manifest['layers']]
    config_digest = manifest['config']['digest']
    require(DIGEST.fullmatch(config_digest) and len(base) < len(layers) <= 64 and
            all(DIGEST.fullmatch(x['digest']) and type(x['size']) is int and x['size'] > 0 for x in layers),
            'invalid candidate descriptors')
    _, config = check_oci(archive, {'ref': '@' + manifest_digest, 'config': config_digest, 'layers': layers})
    diff_ids = config['rootfs']['diff_ids']
    require(len(diff_ids) == len(layers) and diff_ids[:len(base)] == base,
            'candidate does not retain the locked PostgreSQL base diff IDs')
    check_diff_ids(archive, manifest['layers'], diff_ids)
    require(all(config.get('config', {}).get('Labels', {}).get(k) == v for k, v in LABELS.items()),
            'wrong candidate labels')
    expected_context = {name: digest(recipe / name) for name in ('Containerfile', 'smoke.sh', 'inputs.lock.json')}
    expected_context.update({f['name']: f['sha256'] for f in lock['files']})
    context = bounded_file(directory / 'context.sha256', 8192).read_text().splitlines()
    require(len(context) == len(expected_context) and set(context) == {f'{h}  {f}' for f, h in expected_context.items()},
            'wrong build context')
    return {'schemaVersion': 1, 'product': 'p0-postgres-timescale/r1', 'epoch': lock['sourceDateEpoch'],
            'worker': worker_environment, 'assembler': assembler,
            'recipe': {name: digest(recipe / name) for name in RECIPE_FILES}, 'context': expected_context,
            'inputs': lock['images'], 'buildLogSha256': digest(log), 'archiveSha256': digest(archive),
            'manifest': manifest_digest, 'config': config_digest, 'layers': layers}


def load(directory, worker, recipe=RECIPE):
    actual = inventory(directory, worker, recipe)
    receipt = unique_json(bounded_file(directory / 'provenance.json', 65536).read_bytes())
    require(receipt == actual, 'candidate or provenance differs from worker receipt')
    return actual


def compare(a, b):
    require(a['worker']['worker'] != b['worker']['worker'] and a['worker']['bootId'] != b['worker']['bootId'],
            'need distinct workers and boots')
    fields = ('manifest', 'config', 'layers')
    differences = {k: [a[k], b[k]] for k in fields if a[k] != b[k]}
    return {'matchingImage': not differences, 'admitted': False, 'differences': differences,
            'manifests': [a['manifest'], b['manifest']], 'configDigests': [a['config'], b['config']],
            'archiveDigests': [a['archiveSha256'], b['archiveSha256']],
            'workers': [a['worker'], b['worker']]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    record = sub.add_parser('record')
    record.add_argument('directory', type=Path)
    record.add_argument('worker')
    check = sub.add_parser('compare')
    for i in ('a', 'b'):
        check.add_argument('directory_' + i, type=Path)
        check.add_argument('worker_' + i)
    args = p.parse_args()
    if args.command == 'record':
        receipt = inventory(args.directory, args.worker)
        with (args.directory / 'provenance.json').open('x') as f:
            json.dump(receipt, f, indent=2)
            f.write('\n')
    else:
        result = compare(load(args.directory_a, args.worker_a), load(args.directory_b, args.worker_b))
        print(json.dumps(result, indent=2))
        if not result['matchingImage']:
            raise SystemExit(1)


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, KeyError, ValueError, TypeError, tarfile.TarError) as exc:
        raise SystemExit(f'candidate verification failed: {exc}') from None
