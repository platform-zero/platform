"""Translate one pinned OCI archive to an OCI directory without unpacking layers."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile


def require(condition):
    if not condition:
        raise ValueError('unsupported OCI layout')


def unpack(archive,root):
    blobs=root/'blobs/sha256'
    blobs.mkdir(parents=True,mode=0o700)
    seen=set()
    total=0
    with tarfile.open(archive,'r|') as tar:
        for index,item in enumerate(tar):
            name=item.name
            duplicate=name in seen
            require(index<1024 and (not duplicate or re.fullmatch('blobs/sha256/[a-f0-9]{64}',name)))
            seen.add(name)
            if item.isdir():
                require(name in ('blobs','blobs/sha256'))
                continue
            require(item.isfile() and item.sparse is None and not item.linkname)
            blob=re.fullmatch('blobs/sha256/([a-f0-9]{64})',name)
            require(blob or (name in ('index.json','oci-layout') and item.size<=1048576))
            total+=item.size
            require(0<=item.size and total<=16*1024**3)
            digest=hashlib.sha256()
            # An OCI archive may repeat an identical content-addressed layer.
            # Require byte equality, never overwrite or accept duplicate metadata.
            with tar.extractfile(item) as source,(root/name).open('rb' if duplicate else 'xb') as dest:
                while chunk:=source.read(1024*1024):
                    digest.update(chunk)
                    if duplicate:
                        require(dest.read(len(chunk))==chunk)
                    else:
                        dest.write(chunk)
                require(dest.tell()==item.size and (not blob or digest.hexdigest()==blob[1]))
                require(not duplicate or not dest.read(1))
    require(json.loads((root/'oci-layout').read_bytes())=={'imageLayoutVersion':'1.0.0'})
    def resolve(ref):
        require(re.fullmatch(r'sha256:[a-f0-9]{64}',ref['digest']))
        path=blobs/ref['digest'][7:]
        require(path.stat().st_size==ref['size'])
        return path
    entry,=json.loads((root/'index.json').read_bytes())['manifests']
    manifest=resolve(entry)
    require(entry['size']<=1048576)
    doc=json.loads(manifest.read_bytes())
    require(doc['schemaVersion']==2 and doc['layers'])
    selected={manifest,resolve(doc['config']),*map(resolve,doc['layers'])}
    require(set(blobs.iterdir())==selected)


if __name__=='__main__':
    unpack(Path(sys.argv[1]),Path(sys.argv[2]))
