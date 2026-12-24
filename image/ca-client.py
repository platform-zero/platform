"""Build a local OCI archive from a pinned Debian tar and the public CA tree.

Do not extract the base, import a host container store, or depend on a registry.
The uncompressed tar digest is the OCI diff ID, not the compressed blob ID.
"""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile

MEDIA = 'application/vnd.oci.image.'


def descriptor(kind, data):
    return dict(mediaType=MEDIA+kind, digest='sha256:'+sha256(data).hexdigest(), size=len(data))


def encode(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


def layer(blobs, path, expected=None):
    raw = sha256()
    temp = blobs/'layer'
    with path.open('rb') as source, temp.open('xb') as output, \
         gzip.GzipFile(filename='',mode='wb',fileobj=output,compresslevel=1,mtime=0) as compressed:
        while chunk := source.read(1<<20):
            raw.update(chunk)
            compressed.write(chunk)
    if expected is not None and raw.hexdigest()!=expected:
        raise ValueError('wrong CA client base digest')
    digest = sha256()
    with temp.open('rb') as data:
        while chunk := data.read(1<<20):
            digest.update(chunk)
    blob = blobs/digest.hexdigest()
    temp.rename(blob)
    return ('sha256:'+raw.hexdigest(),dict(mediaType=MEDIA+'layer.v1.tar+gzip',
            size=blob.stat().st_size,digest='sha256:'+blob.name))


def build(base, expected, source, archive):
    runner = (source/'runner.sha256').read_text().strip()
    if not re.fullmatch('[a-f0-9]{64}', runner) or not re.fullmatch('[a-f0-9]{64}', expected):
        raise ValueError('invalid client revision')
    def metadata(member):
        member.uid = member.gid = member.mtime = 0
        member.uname = member.gname = ''
        member.pax_headers = {}
        return member
    with tempfile.TemporaryDirectory(dir=archive.parent) as temp:
        work = Path(temp)
        blobs = work/'blobs/sha256'
        blobs.mkdir(parents=True)
        def publish(kind, value):
            data = encode(value)
            blob = descriptor(kind,data)
            (blobs/blob['digest'][7:]).write_bytes(data)
            return blob
        drivers = work/'drivers.tar'
        with tarfile.open(drivers,'x') as tar:
            tar.add(source,arcname='opt/ca',filter=metadata)
        root, runtime = layer(blobs,base,expected)
        tree, clients = layer(blobs,drivers)
        config = publish('config.v1+json',dict(architecture='amd64',os='linux',
            rootfs=dict(type='layers',diff_ids=[root,tree]),
            config=dict(User='65534:65534',WorkingDir='/opt/ca',
                Env=['PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LANG=C.UTF-8'],
                Labels={'org.opencontainers.image.revision':runner,'p0.ca.base':expected})))
        manifest = publish('manifest.v1+json',dict(schemaVersion=2,mediaType=MEDIA+'manifest.v1+json',
                           config=config,layers=[runtime,clients]))
        (work/'index.json').write_bytes(encode(dict(schemaVersion=2,manifests=[manifest])))
        (work/'oci-layout').write_bytes(encode(dict(imageLayoutVersion='1.0.0')))
        with tarfile.open(archive,'x') as tar:
            for name in ('oci-layout','index.json','blobs'):
                tar.add(work/name,arcname=name,filter=metadata)
        return config['digest'][7:]


if __name__=='__main__':
    base, pin, tree, output = sys.argv[1:]
    print(build(Path(base),pin,Path(tree),Path(output)))
