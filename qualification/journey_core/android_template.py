"""One stopped, pre-login AVD per fresh Services session. Never mount the master in a journey."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import tempfile
import provider_guard

TARGET=Path('/run/p0-ca-avd')
SETUP=Path(__file__).with_name('android_provision.py')
NAMES=('edge','identity','seafile')


def pins(home):
    return {name:hashlib.sha256((home/(name+'-ca.pem')).read_bytes()).hexdigest()
            for name in NAMES if (home/(name+'-ca.pem')).is_file()}


def inventory_of(master,uid):
    # Never follow a link or copy a device left by the provisioning container.
    # Retain identity and change times, not access times: cloning reads these
    # files, but must never change or replace even a single master entry.
    inventory={}
    for path in (master,*master.rglob('*')):
        st=path.lstat()
        inventory[path.relative_to(master)]=(st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if (st.st_uid!=uid or not (stat.S_ISDIR(st.st_mode) or
                (stat.S_ISREG(st.st_mode) and st.st_nlink==1))):
            raise PermissionError('unsafe AVD template entry')
    return inventory


def validate(master,uid,expected):
    inventory=inventory_of(master,uid)
    if (not expected.get('edge') or json.loads((master/'ready').read_bytes())!=expected or
            not (master/'base/.android/avd/p0-template.avd/userdata-qemu.img').is_file()):
        raise PermissionError('incomplete AVD template')
    return inventory


def check_copy(original,clone,uid):
    # cp must have produced the entire base tree with distinct file identities.
    # ctime changes on copy; mode, size of regular files and mtime must not.
    copied=inventory_of(clone/'base',uid)
    source={p.relative_to('base'):v for p,v in original.items() if p.is_relative_to('base')}
    def shape(row):
        return row[2],row[3] if stat.S_ISREG(row[2]) else None,row[4]
    identities={row[:2] for row in original.values()}
    if copied.keys()!=source.keys() or any(row[:2] in identities or shape(row)!=shape(source[p])
                                            for p,row in copied.items()):
        raise PermissionError('incomplete or shared Android clone')
    return copied


def drain_copy(clone,copied):
    # Do not hand gigabytes of deferred writeback to a live login. Flush
    # only the checked clone, not other guests or the entire site filesystem.
    for path,row in copied.items():
        if not stat.S_ISREG(row[2]):continue
        fd=os.open(clone/'base'/path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            if (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=row:
                raise PermissionError('changed Android clone')
            os.fdatasync(fd)
        finally:os.close(fd)


class Template:
    def __init__(self,stack,*,full=False):
        self.stack=stack
        self.full=full
        self.attempted=False
        self.retired=0
        self.master=None
        self.expected=None

    def provision(self,suite,launch):
        # Finish setup before asking the fixture for any actors or starting
        # its independent (and deliberately time-bounded) login witness.
        from disposable_vm import fixture_inputs
        names=NAMES if self.full else fixture_inputs(suite)[2]
        root=Path('/var/lib/p0')
        with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
            for name in names:
                if name not in NAMES:raise PermissionError('unexpected Android trust source')
                source=(root/'volumes/caddy-data/caddy/pki/authorities/local/root.crt' if name=='edge'
                        else root/'inputs'/(name+'-ca.pem'))
                shutil.copyfile(source,Path(tmp)/(name+'-ca.pem'))
            self.prepare(Path(tmp),launch)

    def prepare(self,home,launch):
        if self.master is not None:
            self.check(home)
            return
        if self.attempted:raise RuntimeError('incomplete AVD provisioning')
        self.attempted=True
        if shutil.disk_usage('/var/lib/p0').free < 34<<30:
            raise RuntimeError('insufficient template and clone space')
        private=Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir='/var/lib/p0',prefix='.ca-template-')))
        master=private/'master'
        master.mkdir(mode=0o700)
        # This container gets no case home, application credentials, site mounts or network.
        with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
            staging=Path(tmp)
            for name in NAMES:
                file=name+'-ca.pem'
                source=home/file
                if not self.full and not source.exists():continue
                raw=source.read_bytes()
                if not raw.startswith(b'-----BEGIN CERTIFICATE-----') or b'PRIVATE KEY' in raw:
                    raise PermissionError('expected public site authority')
                (staging/file).write_bytes(raw)
            expected=pins(staging)
            try:
                launch(['/usr/bin/python3','-IB',SETUP],env=dict(HOME=tmp,PW_SITE=tmp,PW_WEB_PORT='443',
                       PW_JOURNEY_SITE='scoped-arpa'),timeout=900,provision=master,check=True,
                       stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            except sp.CalledProcessError as exc:
                from failure_steps import DEVICE_STAGES
                marker=staging/'stage'
                if marker.exists() and stat.S_ISREG(marker.lstat().st_mode) and marker.stat().st_size<64:
                    stage=marker.read_text()
                    if stage in DEVICE_STAGES:exc.avd_stage=stage
                raise
            self.inventory=validate(master,staging.stat().st_uid,expected)
        self.expected=expected
        self.master=master
        self.check(home)

    def check(self,home):
        current=pins(home)
        if not current.get('edge') or not current.items()<=self.expected.items():
            raise PermissionError('changed Android trust anchors')

    @contextmanager
    def clone(self,home,uid):
        self.check(home)
        def unchanged():
            if validate(self.master,uid,self.expected)!=self.inventory:
                raise PermissionError('stopped Android template changed')
        unchanged()
        with tempfile.TemporaryDirectory(dir=self.master.parent,prefix='clone-') as directory:
            clone=Path(directory)
            sp.run(['cp','-a','--reflink=auto','--sparse=always','--',self.master/'base',clone],
                   check=True,timeout=provider_guard.bound(180),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            os.chown(clone,uid,-1)
            unchanged()
            copied=check_copy(self.inventory,clone,uid)
            drain_copy(clone,copied)
            if inventory_of(clone/'base',uid)!=copied:raise PermissionError('changed Android clone')
            try:
                yield clone
            finally:
                unchanged()
        # Only a normal return after the temporary directory was removed.
        self.retired+=1
