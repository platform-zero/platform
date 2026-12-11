#!/usr/bin/env python3
"""Rebuild the scoped DoneTick candidate offline, retaining the pinned binary's static web assets."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
BASE = 'a1e0a69634b1f8ca83a4a62a00e8187003ac2ce64a3e73dea6e7aba1e77a025d'
CONFIG = '2affe46e11129417c5ec88225e4295c5c313fe419b99de53e0ddf569745e13f7'
STOCK = '137eee09c11fe9633ee13e278dd4f26f18d23aa7eacb074eaa9992cffe66fe47'
ASSETS = '97149a1297323b77f06ef09b1fa53eaa63e28f6faedc6e24da7f129249440c15'
SOURCE = '23603105fb1c9feef4b0175813651c68f771086ca5ce6b9e804e69f93847cf4a'
SDK = '1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730'
PATCHED = '43e2c4cefbcd4895afd21fd5c0ebab94e2b044cfa796f34bc1c1fd994279a0ea'
BINARY = '4fa2db46afb43b4b778c2e70cc92a198f1abafa59e8cd7f66a6ec7fe79e358c3'
CANDIDATE = 'a5a7c4d97fe1eb35c4157bae03af89bbd333ce73506b3d01b5f63e58ae443032'


def require(ok, reason):
    if not ok: raise ValueError(reason)


def sha(data): return hashlib.sha256(data).hexdigest()


def encode(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def unpack(path, digest, destination):
    with path.open('rb') as f:
        require(hashlib.file_digest(f,'sha256').hexdigest()==digest, 'unexpected '+path.name)
        f.seek(0)
        with tarfile.open(fileobj=f,mode='r:gz') as archive: archive.extractall(destination,filter='data')


def web_assets(binary, directory, *, expected_binary=STOCK, expected_assets=ASSETS, file_count=245):
    # This table layout and load offset apply *only* to the exact Go linux/amd64
    # release binary. Check the entire recovered asset set; never run the server.
    require(sha(binary)==expected_binary,'wrong shipped executable')
    base=0x400000; anchor=b'dist/index.html'; positions=[]; p=binary.find(anchor)
    while p>=0:
        offset=binary.find(struct.pack('<QQ',base+p,len(anchor)))
        if offset>=0: positions.append(offset)
        p=binary.find(anchor,p+1)
    require(len(positions)==1,'ambiguous embedded web index')
    def entry(i):
        a,n,v,m=struct.unpack_from('<QQQQ',binary,i); a-=base; v-=base
        if not (5<=n<=256 and 0<a<a+n<len(binary)): return None
        name=binary[a:a+n]
        if not name.startswith(b'dist/') or not name.isascii() or (m and not 0<v<v+m<=len(binary)): return None
        require('..' not in Path(name.decode()).parts,'invalid embedded asset')
        return name.decode(), binary[v:v+m] if m else b''
    i=positions[0]
    while entry(i-48): i-=48
    files={}; proof=hashlib.sha256()
    while (item:=entry(i)):
        name,data=item; i+=48
        if name.endswith('/'): continue
        require(name not in files,'duplicate embedded asset'); files[name]=data
        proof.update((name+' '+sha(data)+'\n').encode())
    require(len(files)==file_count and proof.hexdigest()==expected_assets,'wrong public frontend files')
    for name,data in files.items():
        target=directory/name; target.parent.mkdir(exist_ok=True,parents=True); target.write_bytes(data)


def build(work,source,sdk,modules,stock,sso=None):
    unpack(source,SOURCE,work/'source'); unpack(sdk,SDK,work/'compiler'); src=work/'source/donetick-0.1.85'
    for patch in ('get-chore-not-found','circle-detail-not-found'):
        subprocess.run(['patch','--batch','--forward','--fuzz=0','-p1','-i',HERE/(patch+'.patch')],cwd=src,check=True)
    require(sha((src/'internal/chore/handler.go').read_bytes())==PATCHED,'unexpected patched source')
    if sso:
        subprocess.run(['patch','--batch','--forward','--fuzz=0','-p1','-i',HERE/'sso/subject.patch'],cwd=src,check=True)
        for name in ('subject.go','subject_test.go'):
            (src/'internal/user'/name).write_bytes((HERE/'sso'/name).read_bytes())
    web_assets(stock,src/'frontend'); go=work/'compiler/go/bin/go'; output=work/'server'
    env={'PATH':str(go.parent)+':/usr/bin:/bin','HOME':str(work),'GOPROXY':'off','GOTOOLCHAIN':'local',
         'GOMODCACHE':str(modules.resolve(strict=True)),'GOCACHE':str(work/'cache'),'CGO_ENABLED':'0','GOOS':'linux','GOARCH':'amd64'}
    subprocess.run([go,'mod','verify'],cwd=src,env=env,check=True)
    if sso:
        subprocess.run([go,'test','-p','4','-mod=readonly','-run','^TestSiteIdentityBelongsToOriginalAccount$','./internal/user'],cwd=src,env=env,check=True)
    subprocess.run([go,'build','-p','4','-trimpath','-mod=readonly','-buildvcs=false',
        '-ldflags=-s -w -X donetick.com/core/config.Version=v0.1.85-p0.'+('subject' if sso else 'circle')+' -X donetick.com/core/config.Commit=9706cbd -X donetick.com/core/config.BuildDate=2026-10-30T04:51:15Z',
        '-o',output,'.'],cwd=src,env=env,check=True)
    result=output.read_bytes(); require(sha(result)==(sso['binary'] if sso else BINARY),'compiled backend differs'); return result


def put(t,name,data,mode=0o644):
    info=tarfile.TarInfo(name); info.mode=mode; info.size=len(data); info.mtime=1780000000; t.addfile(info,io.BytesIO(data))


def derive(base,source,sdk,modules,output,subject_sso=False):
    sso=json.loads((HERE/'sso/pin.json').read_text()) if subject_sso else None
    require(not output.exists() and not output.is_symlink(),'output must be new')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp, tarfile.open(base,'r:') as t:
        work=Path(tmp).resolve()
        def read(desc):
            digest=desc['digest'].removeprefix('sha256:'); data=t.extractfile('blobs/sha256/'+digest).read()
            require(sha(data)==digest and len(data)==desc['size'],'OCI digest or length mismatch'); return data
        idx=json.load(t.extractfile('index.json')); md,=idx['manifests']; require(md['digest']=='sha256:'+BASE,'wrong base manifest')
        mf=json.loads(read(md)); require(mf['config']['digest']=='sha256:'+CONFIG,'wrong base config'); cfg=json.loads(read(mf['config']))
        require((cfg['os'],cfg['architecture'])==('linux','amd64'),'wrong platform'); original=mf['layers'][:]; servers=[]
        for desc in original:
            with tarfile.open(fileobj=io.BytesIO(read(desc)),mode='r:gz') as layer:
                for e in layer:
                    if e.name in ('donetick','./donetick') and e.isfile(): servers.append(layer.extractfile(e).read())
        require(len(servers)==1,'ambiguous original server'); binary=build(work,source,sdk,modules,servers.pop(),sso)
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as layer: put(layer,'donetick',binary,0o755)
        raw=buf.getvalue(); packed=gzip.compress(raw,mtime=0)
        cfg['rootfs']['diff_ids'].append('sha256:'+sha(raw)); cfg['history'].append({'created_by':'P0 subject-bound DoneTick OIDC callback and circle-scoped not-found responses' if sso else 'P0 typed not-found response for circle-scoped chore lookups'})
        cfg['config'].setdefault('Labels',{}).update({'org.opencontainers.image.base.digest':md['digest'],'net.datamancy.donetick.backend.sha256':sha(binary)})
        c=encode(cfg); mf['config'].update(size=len(c),digest='sha256:'+sha(c)); mf['layers'].append(dict(mediaType=original[-1]['mediaType'],size=len(packed),digest='sha256:'+sha(packed)))
        m=encode(mf); require(sha(m)==(sso['manifest'] if sso else CANDIDATE),'unexpected derived manifest'); md.update(size=len(m),digest='sha256:'+sha(m))
        staged=work/'candidate.oci'
        with tarfile.open(staged,'w:',format=tarfile.USTAR_FORMAT) as out:
            for name in ('blobs','blobs/sha256'):
                info=tarfile.TarInfo(name); info.type=tarfile.DIRTYPE; info.mode=0o755; out.addfile(info)
            put(out,'oci-layout',encode({'imageLayoutVersion':'1.0.0'})); put(out,'index.json',encode(idx))
            for desc in original: put(out,'blobs/sha256/'+desc['digest'][7:],read(desc))
            for blob in (packed,c,m): put(out,'blobs/sha256/'+sha(blob),blob)
        os.link(staged,output); return {'config':sha(c),'manifest':sha(m),'binary':sha(binary)}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('base','source','sdk','modules','output'): p.add_argument(key,type=Path)
    p.add_argument('--subject-sso',action='store_true',help='build the SSO-only pinned backend, never the direct image')
    os.umask(0o077); print(json.dumps(derive(**vars(p.parse_args())),sort_keys=True))
