#!/usr/bin/python3 -IB
"""Assemble approved local runtime files. Never fetch, boot or execute SDK input."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'qualification/journey_core'))
from android_media import MAX
from journey_registry import apk_names,unique
from signed_android import APK_DIGESTS,BROWSER,BROWSER_APK,BROWSER_SHA256,IMAGE,WEBVIEW

TOOLS={'emulator/emulator','emulator/qemu/linux-x86_64/qemu-system-x86_64-headless',
       'platform-tools/adb','build-tools/36.0.0/apksigner'}
REQUIRED=TOOLS|{BROWSER_APK,'build-tools/36.0.0/lib/apksigner.jar','emulator/lib/emulator_controller.proto'}|{
    IMAGE+name for name in ('system.img','vendor.img','ramdisk.img','kernel-ranchu','userdata.img','source.properties')}


def inputs(raw,pin):
    if not 0<len(raw)<=2**20 or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError('unreviewed runtime index')
    data=json.loads(raw,object_pairs_hook=unique)
    files=data['files']
    if (type(data['schema']) is not int or data!=dict(schema=1,image=IMAGE,browser=BROWSER,webview=WEBVIEW,files=files)
            or not isinstance(files,dict) or not REQUIRED<=files.keys() or len(files)>4096):
        raise ValueError('incomplete Android runtime')
    for path,item in files.items():
        if path==BROWSER_APK:
            if item!=dict(sha256=BROWSER_SHA256,executable=False) or item['executable'] is not False:
                raise ValueError('unexpected Chromium artifact')
            continue
        if (not path.startswith(('emulator/','platform-tools/','build-tools/36.0.0/',IMAGE)) or len(path)>512 or
                not all(re.fullmatch('[a-zA-Z0-9_+@-][a-zA-Z0-9_.+@-]{0,159}',part) for part in path.split('/')) or
                path.endswith(('.apk','.key','.pem','.p12','.jks','.keystore')) or
                not isinstance(item,dict) or set(item)!={'sha256','executable'} or
                not re.fullmatch('[0-9a-f]{64}',item['sha256']) or type(item['executable']) is not bool or
                (path in TOOLS and not item['executable']) or (path.startswith(IMAGE) and item['executable'])):
            raise ValueError('unexpected runtime file')
    return files


def copy(root,path,target,item,remaining):
    # Open the indexed path component by component. Only verified, regular
    # bytes enter a new staging directory, never the SDK tree or AVD state.
    with ExitStack() as stack:
        parent=None
        for component in (root,*Path(path).parts[:-1]):
            parent=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            stack.callback(os.close,parent)
        fd=os.open(Path(path).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        source=stack.enter_context(os.fdopen(fd,'rb'))
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_size>remaining:
            raise ValueError('invalid runtime input')
        target.parent.mkdir(parents=True,exist_ok=True)
        h=hashlib.sha256();size=0
        with target.open('xb') as out:
            while chunk:=source.read(1024*1024):
                size+=len(chunk)
                if size>meta.st_size:raise ValueError('growing SDK input')
                h.update(chunk);out.write(chunk)
            os.fchmod(out.fileno(),0o555 if item['executable'] else 0o444)
        if size!=meta.st_size or h.hexdigest()!=item['sha256'] or (path in REQUIRED and not size):
            raise ValueError('changed or incomplete runtime file')
    return size


def applications():
    names=apk_names()
    if (set(names)!=set(APK_DIGESTS)|{'livekit'} or names['livekit']!=names['element'] or
            len(set(names.values()))!=5):raise ValueError('phone catalog changed')
    return {names[key]:dict(sha256=digest,executable=False) for key,digest in APK_DIGESTS.items()}


def build(sdk,apks,manifest,pin,output):
    parent=output.parent
    if (os.path.lexists(output) or parent.resolve()!=parent.absolute() or
            parent.stat().st_uid!=os.getuid() or parent.stat().st_mode&0o077):
        raise PermissionError('new output in a private directory required')
    with os.fdopen(os.open(manifest,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):raise ValueError('regular index required')
        files=inputs(stream.read(2**20+1),pin)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        root=Path(tmp)/'runtime';image=Path(tmp)/'media';budget=2*MAX
        for source,dest,index in ((sdk,'sdk',files),(apks,'apks',applications())):
            for name,item in sorted(index.items()):
                budget-=copy(source,name,root/dest/name,item,budget)
        properties=root/'sdk'/IMAGE/'source.properties'
        if properties.stat().st_size>65536:raise ValueError('invalid image descriptor')
        lines=properties.read_text('utf-8').splitlines()
        for key,value in [('SystemImage.TagId','default'),('AndroidVersion.ApiLevel','34'),('SystemImage.Abi','x86_64')]:
            if [line.strip() for line in lines if line.partition('=')[0].strip()==key]!=[key+'='+value]:
                raise ValueError('not the default AOSP Android 14 x86-64 image')
        for directory,_,_ in os.walk(root):os.chmod(directory,0o755)
        sp.run(['/usr/bin/mksquashfs',root,image,'-noappend','-reproducible','-mkfs-time','0','-all-time','0',
                '-all-root','-no-xattrs','-no-exports','-exit-on-error','-comp','zstd','-processors','2','-no-progress'],
               check=True,timeout=3600,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=sp.DEVNULL,stdout=sp.DEVNULL)
        if not 0<image.stat().st_size<=MAX or image.stat().st_size%4096:raise ValueError('invalid Android media size')
        with image.open('rb') as stream:
            os.fchmod(stream.fileno(),0o400);os.fsync(stream.fileno())
            digest=hashlib.file_digest(stream,'sha256').hexdigest()
        os.link(image,output)
        image.unlink()
        fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    return digest


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('sdk','apks','manifest','output'):parser.add_argument(arg,type=Path)
    parser.add_argument('--manifest-sha256',dest='pin',required=True)
    print(build(**vars(parser.parse_args())))
