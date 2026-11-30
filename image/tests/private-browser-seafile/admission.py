"""Read-only admission. Seeks in uncompressed OCI archives; never extracts a layer."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import struct
import subprocess
import tarfile

REPO = Path(__file__).resolve().parents[3]
BUNDLE = '35102c631b7bbc8e9ddbef7ebf3e0b075406d50f5b378417677e2ee2de6b02f7'
IMAGES = '1f0614acb559bad0fdea14396950006c587a7f60ebdfd83c968bb844d9af4387'
CHROME = Path('/usr/lib/chromium/chromium')
ELF = '8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764'
ORDER = ('postgres-init','postgres','mail-init','mail','identity-db-init','identity-realm-init','identity-db-finalize',
         'keycloak','caddy','valkey','auth-gateway','mariadb-init','mariadb','seafile-schema-init','seafile-server',
         'seafile-users-init','seafile-backend','seafile-files')
IM = {'postgres-timescale','keycloak','valkey','keycloak-auth-gateway','caddy','mariadb','mailserver-adapted','mail-bootstrap-adapted','seafile'}
PREFIX = 'p0v3-vm-'
GIB = 2**30
DISK = 56*GIB
RAM = 14*GIB
RUNNERS = ('guest_seafile_identity.py','guest_owner_mail.py','guest_https_relay.py','guest_keycloak_browser.py','keykeeper-browser.py',
           'guest_multi_origin.cjs','guest_searxng.cjs',*('guest_seafile_'+k+'.cjs' for k in ('contract','driver','ui','phase','journal','identity')))


class Refusal(ValueError):
    """Only fixed source-owned labels may leave the controller."""


def need(ok, label):
    if not ok:
        raise Refusal(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def source_closure():
    # Shared helper pins are for coordinator main 9933c23; service driver pins
    # are for the composed revision. Never load a predecessor on pin failure.
    here=Path(__file__).resolve().parent
    paths={'qualification/runners/'+n for n in (*RUNNERS,'appliance_keycloak_case.py')}
    paths|={'image/guest/'+n for n in ('site-commission.sh','site-identity.sh','owner-access.sh','site-vapid.sh',
        'site-render.sh','site-pki.sh','initializer.sh','retired-bootstrap','site-password.c')}
    paths.add('image/tests/private-browser-seafile/worker.py')
    lines=(here/'source-pins.tsv').read_text('ascii').splitlines()
    need(len(lines)==len(paths),'component-code-closure')
    for line in lines:
        path,pin=line.split('\t');need(path in paths and re.fullmatch('[0-9a-f]{64}',pin),'component-code-closure')
        f=REPO/path;need(f.resolve(strict=True)==f and f.stat().st_size<=256*1024 and digest(f)==pin,'component-code-pin')
        paths.remove(path)


def public_tree(bundle):
    rows = []
    for p in bundle.rglob('*'):
        need(not p.is_symlink(), 'bundle-symlink')
        if p.is_dir() or p.relative_to(bundle).parts[0] == 'images': continue
        need(p.is_file() and p.stat().st_size < 16*2**20, 'bundle-file')
        rows.append(f'{p.relative_to(bundle)}\t{digest(p)}\n')
    need(len(rows)==399 and sha(''.join(sorted(rows)).encode())==BUNDLE and digest(bundle/'images.tsv')==IMAGES,'bundle-pin')


def words(text):
    out = []
    while text:
        v,i = json.JSONDecoder().raw_decode(text); need(isinstance(v,str),'unit-argv')
        out.append(v.replace('$$','$').replace('%%','%')); text=text[i:].lstrip()
    return out


def unit(bundle,name):
    c={}
    for line in (bundle/'units'/(PREFIX+name+'.container')).read_text().splitlines():
        if line and not line.startswith(('[','#')):
            k,v=line.split('=',1); c.setdefault(k,[]).append(v)
    need(c['ContainerName']==[PREFIX+name] and all(c[k]==[v] for k,v in [('ReadOnly','true'),('NoNewPrivileges','true'),
         ('DropCapability','all'),('Pull','never'),('Restart','no')]),'unit-boundary')
    # Quadlet's After-only start-window hints are not required services. Every
    # actual Requires must be present and already started in the component.
    need(all(r in {PREFIX+n+'.service' for n in ORDER[:ORDER.index(name)]} for r in c.get('Requires',[])),'unit-dependency')
    mounts=[v.split(':',1)[0] for v in c.get('Volume',[]) if not v.startswith('/var/lib/p0/volumes/')]
    for f in set(c.get('AssertPathExists',[]) + c.get('EnvironmentFile',[]) + mounts):
        base,n=f.rsplit('/',1)
        if base=='/var/lib/p0/inputs':
            need(any(row.split('\t')[0]==n and name in row.split('\t')[3].split(',') and row.split('\t')[4] in ('site-render','site-pki','fresh-env')
                     for row in (bundle/'inputs.tsv').read_text().splitlines()),'input-binding')
        else: need(base=='/usr/share/p0/release-inputs' and (bundle/'release-inputs'/n).is_file(),'release-input')
    return c


def archive(path, key, full=True, diffids=False):
    # No general extraction or tar paths. Content identity is the pinned config
    # digest, including its ordered uncompressed diff_ids. Check descriptors and
    # sizes and stream compressed bytes without unpacking; the native image
    # loader verifies/decompresses, then we check its actual ID AND RootFS layers.
    need(path.resolve(strict=True)==path and path.is_file(),'image-file')
    with tarfile.open(path,'r:') as t:
        members={}
        for item in t:
            need(item.name not in members and len(members)<512 and (item.isfile() or item.isdir()) and
                 re.fullmatch(r'(index\.json|oci-layout|blobs(?:/sha256(?:/[a-f0-9]{64})?)?)',item.name),'image-layout')
            members[item.name]=item
        def small(name):
            v=members[name];need(0<v.size<2**20,'oci-metadata');return t.extractfile(v).read()
        def blob(d):
            h=d['digest'];need(re.fullmatch('sha256:[0-9a-f]{64}',h),'blob-pin');n='blobs/sha256/'+h[7:]
            need(members[n].size==d['size'] and members[n].isfile(),'blob-size');return n
        def obj(d):
            data=small(blob(d));need('sha256:'+sha(data)==d['digest'],'blob-hash');return json.loads(data)
        idx=json.loads(small('index.json'));need(idx['schemaVersion']==2 and json.loads(small('oci-layout'))=={'imageLayoutVersion':'1.0.0'},'oci-layout')
        desc,=idx['manifests'];manifest=obj(desc);config=obj(manifest['config'])
        need(manifest['schemaVersion']==2 and config['rootfs']['type']=='layers' and
             {n for n,a in members.items() if a.isfile()}=={'oci-layout','index.json',blob(desc),blob(manifest['config']),*(blob(d) for d in manifest['layers'])},'single-image-layout')
        ids=config['rootfs']['diff_ids']; layers=manifest['layers']
        need(manifest['config']['digest']=='sha256:'+key and config['os']=='linux' and config['architecture']=='amd64' and
             len(ids)==len(layers)>0 and all(re.fullmatch('sha256:[0-9a-f]{64}',v) for v in ids),'image-identity')
        total=cost=0
        for index,layer in enumerate(layers):
            n=blob(layer);a=members[n];need(layer['mediaType'].endswith(('+gzip','.gzip')) and a.size>=20,'layer-type')
            if full:
                with t.extractfile(a) as f: need('sha256:'+hashlib.file_digest(f,'sha256').hexdigest()==layer['digest'],'compressed-layer')
            t.fileobj.seek(a.offset_data+a.size-4);size,=struct.unpack('<I',t.fileobj.read(4));total+=size;cost+=total
            if diffids:
                # The compiled pin authenticates the config, not an arbitrary
                # re-packed manifest. Independently tie real layer bytes to its
                # ordered diff_ids before engine load, without extracting a file.
                need(0<size<2*GIB,'layer-budget');h=hashlib.sha256();count=0
                with t.extractfile(a) as f,gzip.GzipFile(fileobj=f) as z:
                    while chunk:=z.read(1024*1024):
                        count+=len(chunk);need(count<=size,'layer-budget');h.update(chunk)
                need(count==size and 'sha256:'+h.hexdigest()==ids[index],'layer-diff-id')
        return ids,cost


def git(*args):
    return subprocess.check_output(['/usr/bin/git','--no-optional-locks','-C',REPO,*args],stderr=subprocess.DEVNULL).decode().strip()


def admit(b,pw,new,revision):
    need(os.getuid()!=0 and os.getuid()==os.geteuid(),'non-root')
    need(re.fullmatch('[a-f0-9]{40}',revision) and git('rev-parse','HEAD')==revision and not git('status','--porcelain'),'immutable-checkout')
    need(all(p.is_absolute() and p.resolve(strict=True)==p for p in (b,pw,new.parent)) and
         re.fullmatch(r'seafile-component-[a-z0-9-]{1,36}',new.name) and not os.path.lexists(new) and
         new.parent.stat().st_uid==os.getuid() and stat.S_IMODE(new.parent.stat().st_mode)==0o700 and
         not new.is_relative_to(b) and not new.is_relative_to(REPO) and not str(new).startswith(('/tmp/','/run/')),'fresh-work')
    source_closure();public_tree(b); units=[unit(b,n) for n in ORDER]; rows=dict(x.split('\t') for x in (b/'images.tsv').read_text().splitlines())
    need({u['Image'][0] for u in units}=={rows[n+'.oci'] for n in IM},'image-closure')
    # Bounded while another component owns the disk: seek over layer data.
    # Fresh checks each payload AND diff_id before creating original site state.
    cost=sum(archive(b/'images'/(n+'.oci'),rows[n+'.oci'],full=False)[1] for n in IM);need(cost<32*GIB,'vfs-budget')
    tool=runpy.run_path(str(REPO/'qualification/runners/appliance_keycloak_case.py'))
    need(tool['playwright_tree'](pw)==tool['PW_TREE'] and digest(CHROME)==ELF,'browser-pins')
    for name in ('systemd-run','timeout','curl','sync','umount','mountpoint','sha256sum','cmp','od','iconv','awk','sed','grep','tr','mktemp','ln','cut','podman','unshare','newuidmap','newgidmap','mount','ip','nsenter','setpriv','openssl','cc','certutil','bash','nft','node','python3','flock','rsync','findmnt'):
        need(shutil.which(name,path='/usr/sbin:/usr/bin:/sbin:/bin'),'missing-'+name)
    for p in ('/usr/lib/podman/netavark','/usr/lib/podman/aardvark-dns','/usr/bin/crun','/usr/bin/conmon','/usr/include/openssl/evp.h','/usr/include/crypt.h'):
        need(Path(p).is_file(),'engine-closure')
    import pwd
    for f in ('subuid','subgid'):
        need(any(w[0] in (pwd.getpwuid(os.getuid()).pw_name,str(os.getuid())) and int(w[2])>=65536
                 for line in Path('/etc/'+f).read_text().splitlines() if len(w:=line.split(':'))==3),'subid-range')
    typ=subprocess.check_output(['/usr/bin/findmnt','-no','FSTYPE','-T',new.parent]).strip();need(typ in (b'ext4',b'xfs',b'btrfs'),'disk-scratch')
    fs=os.statvfs(new.parent);need(not fs.f_flag & (os.ST_NOEXEC|os.ST_RDONLY) and os.access(new.parent,os.W_OK),'scratch-mount')
    need(fs.f_bavail*fs.f_frsize>=DISK and fs.f_favail>=1200000,'disk-headroom')
    avail=int(re.search(r'^MemAvailable:\s+(\d+) kB',Path('/proc/meminfo').read_text(),re.M)[1])*1024
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    while cg!=Path('/sys/fs/cgroup'):
        lim=(cg/'memory.max').read_text().strip(); avail=min(avail,int(lim)-int((cg/'memory.current').read_text())) if lim!='max' else avail
        cg=cg.parent
    need(avail>=RAM,'memory-headroom')
    return rows
