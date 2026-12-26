"""Host-side disposable site recovery helpers for the native VM tests."""
from contextlib import ExitStack, suppress
import select
import time
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys

from ovmf_test import digest

COLD_TOOL = Path(__file__).resolve().with_name('cold-site.py')

UUID = rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'


HEX = rb'[a-f0-9]{64}'


class TransportError(RuntimeError):
    pass


class MissingMediaTool(TransportError):
    """A named, fixed release readback executable could not be found."""


def require(ok, stage):
    if not ok:
        raise TransportError(stage)


def _block_device(directory):
    device = directory.stat().st_dev
    block = Path('/sys/dev/block', f'{os.major(device)}:{os.minor(device)}').resolve(strict=True)
    return block.parent if (block/'partition').exists() else block


def require_ssd(directory, *, separate_from=None):
    """Opt-in RWFS development placement. Never fall back to shared scratch."""
    require(directory.resolve(strict=True) == directory and directory.is_dir() and
            os.access(directory, os.W_OK | os.X_OK), 'need canonical writable SSD scratch')
    block = _block_device(directory)
    require((block/'queue/rotational').read_text().strip() == '0', 'need nonrotational scratch')
    if separate_from is not None:
        require(_block_device(separate_from) != block, 'need independent scratch devices')


def quiet(argv, stage, *, capture=False, timeout=60, env=None):
    result = subprocess.run(list(map(str, argv)), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout, env=env)
    require(result.returncode == 0, stage)
    return result.stdout


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_file(path, content):
    # The browser can irreversibly consume the initial password. Never hand it the
    # replacement unless both the bytes and the exclusive directory entry are durable.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    sync_directory(path.parent)


def private_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) in (0o400, 0o600) and 0 < st.st_size <= 65536,
                'unsafe fixture or witness record')
        data = f.read(65537)
        require(len(data) == st.st_size, 'fixture or witness record changed during read')
        return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def absent(path):
    return not os.path.lexists(path)


def fsck(disk):
    quiet(['/usr/sbin/e2fsck', '-fn', disk], 'disposable test disk did not pass offline filesystem check', timeout=300)


def file_identity(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def wait_cold(proc,reader,advance,stall=600):
    deadline=time.monotonic()+stall;step=high=0
    while step<2:
        remaining=deadline-time.monotonic()
        if remaining<=0 or not select.select([reader],[],[],remaining)[0]:
            raise TimeoutError('cold operation stalled')
        proof=os.read(reader,1);now=time.monotonic()
        if now>=deadline:raise TimeoutError('late cold proof')
        if not proof:
            require(proc.wait(timeout=deadline-now)!=0,'missing cold proof')
            return proc.returncode
        if proof==b'\x03':
            # The child writes each frame atomically (smaller than PIPE_BUF).
            data=os.read(reader,4);blocks=int.from_bytes(data,'big')
            require(len(data)==4 and high<blocks,'invalid cold high-water mark')
            high=blocks;deadline=now+stall;advance(((step+1)<<32)|blocks)
            continue
        require(proof==bytes([step+1]),'wrong cold transition')
        high=0;step+=1;deadline=now+stall;advance(step)
    status=proc.wait(timeout=max(0,deadline-time.monotonic()))
    require(time.monotonic()<deadline and not os.read(reader,1),'unexpected cold proof')
    return status


def cold_command(arguments, error, timeout, advance=None):
    # The helper forks age. Do not leave it holding a disk or unnamed output
    # inode on timeout/interruption. All subprocess output stays discarded.
    with ExitStack() as stack:
        knobs={}
        if advance is not None:
            reader,writer=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
            stack.callback(os.close,reader)
            sink=stack.enter_context(os.fdopen(writer,'wb'))
            knobs=dict(pass_fds=(writer,),env=dict(os.environ,P0_COLD_PROOF_FD=str(writer)))
        proc=stack.enter_context(subprocess.Popen([sys.executable, '-IB', str(COLD_TOOL), *map(str, arguments)],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=True,**knobs))
        try:
            if advance is not None:
                sink.close();rc=wait_cold(proc,reader,advance)
            else:rc = proc.wait(timeout=timeout)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        require(rc == 0, error)


RECIPIENT = re.compile(rb'age1[0-9a-z]{58}')


def recovery_store(value, run, archive_dir=None):
    require(bool(value), 'configure an independent P0SITE recovery store')
    store=Path(value)
    for path in (store, *(p for p in (run, archive_dir) if p is not None)):
        require(path.is_absolute() and path.resolve()==path, 'noncanonical recovery or run path')
    st=store.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700 and
            all(not (store.is_relative_to(p) or p.is_relative_to(store)) for p in (run,archive_dir) if p is not None),
            'recovery store must be owner-only and separate from run and archive directories')
    return store


def site_disk_uuid(source):
    raw=quiet(['/usr/sbin/blkid','-p','-s','UUID','-o','value',source], 'cannot identify P0SITE',capture=True).strip()
    require(re.fullmatch(UUID,raw), 'invalid site UUID')
    return raw.decode('ascii')


def recovery_recipient(key):
    st=key.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and
            stat.S_IMODE(st.st_mode)==0o400, 'unsafe original recovery identity')
    raw=quiet(['/usr/bin/age-keygen','-y',key], 'cannot read original recovery recipient',capture=True).strip()
    require(RECIPIENT.fullmatch(raw), 'invalid original recovery recipient')
    return raw.decode('ascii')


def provision_recovery(store, work, site):
    # Only the fresh-site launcher calls this. A durable site claim is made before
    # generation. An incomplete claim may be inspected but never regenerates a key.
    require(re.fullmatch(UUID,site.encode('ascii')), 'invalid recovery site UUID')
    store=recovery_store(store,work)
    intent=work/'recovery-intent.json'
    binding=work/'recovery-binding.json'
    fresh=absent(intent)
    if fresh:
        require(absent(binding), 'existing recovery binding without original intent')
        private_file(intent,record({'schemaVersion':2,'siteUuid':site,'claimNonce':secrets.token_hex(32)}))
    expected=private_read(intent)
    claim=json.loads(expected)
    nonce=claim.get('claimNonce')
    require(isinstance(nonce,str) and re.fullmatch(HEX,nonce.encode('ascii')) and
            expected==record({'schemaVersion':2,'siteUuid':site,'claimNonce':nonce}), 'recovery site intent changed')
    entry=store/site
    if fresh:
        entry.mkdir(mode=0o700)
        entry.chmod(0o700)
        sync_directory(store)
    key=entry/'identity.agekey'
    fd=os.open(entry,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700, 'unsafe recovery claim')
        fcntl.flock(fd,fcntl.LOCK_EX)
        store_claim=entry/'claim.json'
        if fresh:
            private_file(store_claim,expected)
        require(private_read(store_claim)==expected, 'original recovery claim does not match')
        if fresh:
            pending=entry/'identity.pending'
            require(absent(key) and absent(pending), 'recovery identity already exists')
            quiet(['/usr/bin/age-keygen','-o',pending], 'recovery key generation failed')
            pending.chmod(0o400)
            with pending.open('rb') as stream: os.fsync(stream.fileno())
            # Publish without overwriting an intervening claim. An interruption
            # leaving two links fails the single-link identity check on retry.
            os.link(pending,key,follow_symlinks=False)
            pending.unlink()
            os.fsync(fd)
        recipient=recovery_recipient(key)
        payload={'schemaVersion':1,'siteUuid':site,'recipient':recipient,'recipientSha256':sha(recipient.encode('ascii'))}
        # The intent predates key generation. It cannot identify a substituted
        # key if writing the public binding failed. Commit the original public
        # recipient in custody first; never infer a missing commitment on retry.
        committed=entry/'recipient.json'
        if fresh:
            private_file(committed,record(payload))
        publish = absent(binding)
        if publish or not absent(committed):
            require(private_read(committed)==record(payload), 'original recovery binding changed')
        if publish:
            private_file(binding,record(payload))
        require(private_read(binding)==record(payload), 'original recovery binding changed')
        return payload
    finally:
        os.close(fd)


def restore_site_archive(store, binding, archive, restored, timeout, *, expected_source, zstd_size=None, workplace=False, advance=None):
    require(isinstance(expected_source, str) and re.fullmatch('[0-9a-f]{64}',expected_source),
            'need an independent stopped-source digest')
    site, recipient=binding['siteUuid'],binding['recipient']
    require(re.fullmatch(UUID,site.encode('ascii')) and RECIPIENT.fullmatch(recipient.encode('ascii')) and
            binding['recipientSha256']==sha(recipient.encode('ascii')), 'invalid original recovery binding')
    store=recovery_store(store,restored.parent,archive.parent)
    entry=store/site
    st=entry.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,
            'unsafe original recovery claim')
    key=entry/'identity.agekey'
    require(recovery_recipient(key)==recipient, 'original recovery identity does not match the site')
    args = ['restore',archive,key,restored,'--expected-source-sha256',expected_source,'--expected-site-uuid',site]
    if workplace:
        args.append('--workplace')
    if zstd_size is not None:
        require(type(zstd_size) is int and 0 < zstd_size < 2**63, 'invalid compressed restore length')
        args.extend(['--zstd-size',zstd_size])
    cold_command(args, 'authenticated no-clobber cold restore failed',timeout,advance)


def cold_copy(work, source, timeout, *, expected_cut=None, recovery=None, compress=False, workplace=False, advance=None):
    source_id = file_identity(source)
    if expected_cut is not None:
        expected_id, expected_sha = expected_cut
        require(expected_id == source_id and re.fullmatch(r'[a-f0-9]{64}', expected_sha), 'stopped source changed before cold copy')
    archive, restored = (work / name for name in ('site.age', 'restored.raw'))
    require(all(absent(path) for path in (archive, restored)), 'cold artifact path already exists')
    # Admit both whole logical disks even when the encrypted stream uses
    # cold-site's sparse zstd mode. This is an estimate, not a reservation.
    size = source_id[2]
    require(shutil.disk_usage(work).free >= 2 * size + max(16 * 1024**2, size // 100),
            'insufficient free space for a full encrypted archive and independent restore')
    require(recovery is not None, 'site has no provisioned recovery identity')
    store,binding=recovery
    recipient=binding['recipient']
    require(site_disk_uuid(source)==binding['siteUuid'] and RECIPIENT.fullmatch(recipient.encode('ascii')) and
            binding['recipientSha256']==sha(recipient.encode('ascii')), 'cold source does not match the recovery binding')
    require(file_identity(source) == source_id, 'stopped source changed before encryption')
    source_hash = digest(source) if expected_cut is None else expected_sha
    backup = ['backup', source, recipient, archive, '--expected-source-sha256', source_hash]
    if workplace:
        backup.append('--workplace')
    if compress:
        backup.append('--zstd')
    cold_command(backup, 'encrypted cold backup failed', timeout,advance)
    if advance:advance(3)
    restore_site_archive(store,binding,archive,restored,timeout,expected_source=source_hash,
                         zstd_size=size if compress else None,workplace=workplace,
                         advance=(lambda i:advance((3<<32)+i if i>=1<<32 else 3+i)) if advance else None)
    if advance:advance(6)
    st = restored.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid() and
            stat.S_IMODE(st.st_mode) == 0o600 and not source.samefile(restored) and
            st.st_size == source_id[2] and
            (digest(restored,advance=lambda blocks:advance((7<<32)|blocks)) if advance else digest(restored)) == source_hash
            and file_identity(source) == source_id,
            'restored disk is not an independent byte-exact copy')
    fsck(restored)
    if advance:advance(7)
    return restored, source_id, source_hash


def media_command(argv, stage, **kwargs):
    # Keep diagnostics on an explicit tool vocabulary; never print argv,
    # a caller-supplied filename or an underlying process exception.
    tool = Path(argv[0]).name
    require(tool in {'qemu-img','sfdisk','mcopy','dd','debugfs','unsquashfs'}, 'unknown media tool')
    try:
        return quiet(argv, stage, **kwargs)
    except FileNotFoundError:
        raise MissingMediaTool('required host media tool unavailable: ' + tool) from None


def standalone_image(image):
    info = json.loads(media_command(['qemu-img', 'info', '-f', 'qcow2', '--output=json', image],
                            'cannot inspect release QCOW2', capture=True))
    require('backing-filename' not in info and 'data-file' not in info['format-specific']['data'],
            'expected standalone read-only release QCOW2')
    return info
