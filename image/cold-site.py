#!/usr/bin/env python3
"""Offline age backup/restore for a standalone P0SITE or explicitly pinned P0WORK disk."""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
from contextlib import contextmanager
from uuid import UUID

class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


@contextmanager
def opened(path, flags, *, dir_fd=None):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def check_file(fd):
    require(stat.S_ISREG(os.fstat(fd).st_mode), "expected a regular file (not a block device)")


@contextmanager
def cold_lease(fd):
    """A write lease requires exclusive access even against non-cooperating local readers.

    Any conflicting open during backup requests a lease break (SIGIO); abort rather
    than waiting for the kernel to forcibly break the lease while copying.
    """
    def interrupted(*_):
        raise Refused("source was opened during backup; stop all access and retry cold")

    previous = signal.signal(signal.SIGIO, interrupted)
    try:
        try:
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EACCES):
                raise Refused("source is active (exclusive cold lease unavailable)") from None
            raise Refused("cannot enforce an exclusive cold lease on this filesystem") from None
        try:
            yield
        finally:
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    finally:
        signal.signal(signal.SIGIO, previous)


def check_site(fd, *, label=b'P0SITE'):
    """Check the ext4 envelope and clean markers, returning its UUID. Not an fsck."""
    require(label in (b'P0SITE', b'P0WORK'), 'unknown appliance disk')
    size = os.fstat(fd).st_size
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024, "missing ext4 superblock")

    def u16(offset):
        return struct.unpack_from("<H", sb, offset)[0]

    def u32(offset):
        return struct.unpack_from("<I", sb, offset)[0]

    compat, incompat = u32(0x5C), u32(0x60)
    require(u16(0x38) == 0xEF53 and sb[0x78:0x88].rstrip(b"\0") == label
            and compat & 0x4 and incompat & 0x40 and not incompat & 0x8 and u32(0xE0) != 0,
            f"expected a partitionless ext4 {label.decode()} filesystem with its own journal")
    require(u16(0x3A) == 1 and not incompat & 0x4, f"{label.decode()} is not clean; shut down and unmount it cleanly")
    blocks = u32(0x04) | ((u32(0x150) << 32) if incompat & 0x80 else 0)
    shift = u32(0x18)
    require(shift <= 6 and (blocks << (10 + shift)) <= size, "ext4 filesystem extends past the raw disk")
    return UUID(bytes=sb[0x68:0x78])


def age(arguments, *, source, target, pass_fds=()):
    result = subprocess.run(["age", *arguments], stdin=source, stdout=target, stderr=subprocess.DEVNULL,
                            pass_fds=pass_fds, check=False)
    require(result.returncode == 0, "age failed (wrong identity, invalid archive/recipient, or I/O error)")


def compressed_stream(source, target, *, recipient=None, identity=None, size=None):
    """Pipe zstd through age or the reverse, without a named plaintext staging file."""
    if recipient is not None:
        require(identity is None and size is None, 'invalid encryption parameters')
        first = ['zstd', '-q', '-1', '-T2', '-c']
        second = ['age', '-e', '-r', recipient]
        keys = ()
    else:
        require(identity is not None and type(size) is int and 0 < size < 2**63,
                'expected original logical size')
        first = ['age', '-d', '-i', f'/proc/self/fd/{identity}']
        # Bound expansion even for a valid age recipient and a hostile archive.
        # Apply the limit only to the decompressor, not the parent or key reader.
        second = ['prlimit', '--core=0:0', f'--fsize={size}:{size}', '--',
                  'zstd', '-q', '-d', '--sparse', '-c']
        keys = (identity,)
    with subprocess.Popen(first, stdin=source, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=keys) as producer:
        try:
            with subprocess.Popen(second, stdin=producer.stdout, stdout=target,
                                  stderr=subprocess.DEVNULL) as consumer:
                try:
                    producer.stdout.close()
                    if _PROGRESS is not None:
                        # Observe only this pipeline's descriptors. zstd reads
                        # the pinned source sequentially; restoration must
                        # actually extend its unnamed, size-limited target.
                        high=0
                        while consumer.poll() is None:
                            try:consumer.wait(timeout=1)
                            except subprocess.TimeoutExpired:
                                offset=os.lseek(source,0,os.SEEK_CUR) if recipient is not None else os.fstat(target).st_size
                                high=completed(offset,high)
                    require(consumer.wait(timeout=None if _PROGRESS is not None else 5400) == 0 and
                            producer.wait(timeout=None if _PROGRESS is not None else 60) == 0,
                            'authenticated archive pipeline failed')
                except BaseException:
                    consumer.kill()
                    raise
        except BaseException:
            producer.kill()
            raise
    if size is not None:
        require(os.fstat(target).st_size == size, 'restored logical size differs')


def link_output(fd, parent, name):
    # Link the unnamed inode via /proc so unprivileged owners do not need AT_EMPTY_PATH capability.
    linkat = ctypes.CDLL(None, use_errno=True).linkat
    linkat.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
    if linkat(-100, os.fsencode(f"/proc/self/fd/{fd}"), parent, os.fsencode(name), 0x400) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


@contextmanager
def new_output(path):
    # O_TMPFILE keeps unauthenticated bytes inaccessible by path, including on interruption.
    with opened(path.parent, os.O_RDONLY | os.O_DIRECTORY) as parent:
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("output already exists")
        with opened(".", os.O_RDWR | os.O_TMPFILE, dir_fd=parent) as target:
            yield target
            os.fsync(target)
            link_output(target, parent, path.name)  # Fails atomically if anyone now owns the name.
            os.fsync(parent)


def validate_pin(expected):
    if expected is not None:
        require(re.fullmatch(r'[0-9a-f]{64}', expected), 'invalid stopped-source digest')


# Only a dedicated inherited pipe in a supervised cold copy carries these
# fixed postconditions. Never expose stream offsets, key material or paths.
_PROGRESS = None


def checkpoint(step):
    if _PROGRESS is not None:
        require(os.write(_PROGRESS,bytes([step]))==1,'lost backup supervision')


def completed(offset,high):
    # Coarse high-water marks only. They do not authenticate the archive,
    # replace cut verification, or permit publication of a partial result.
    blocks=offset>>26
    if _PROGRESS is not None and blocks>high:
        require(os.write(_PROGRESS,b'\x03'+struct.pack('>I',blocks))==5,'lost backup supervision')
        return blocks
    return high


def check_cut(fd, expected):
    # Hash this descriptor, not a path that may have been exchanged. Age
    # consumes the backup source at offset zero and leaves a restore at EOF.
    if expected is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        with os.fdopen(os.dup(fd), 'rb') as stream:
            h=hashlib.sha256();total=high=0
            while block:=stream.read(4<<20):
                h.update(block);total+=len(block);high=completed(total,high)
            observed=h.hexdigest()
        require(observed == expected, 'site differs from the pinned cut')
        os.lseek(fd, 0, os.SEEK_SET)


def backup(source, recipient, output, *, expected_source=None, zstd=False, workplace=False):
    validate_pin(expected_source)
    require(not workplace or expected_source is not None, 'Workplace backup requires a stopped-source digest')
    require(not zstd or expected_source is not None, 'compressed backup requires a stopped-source digest')
    with opened(source, os.O_RDWR | os.O_NONBLOCK) as raw:
        check_file(raw)
        with new_output(output) as target:
            with cold_lease(raw):
                check_site(raw, label=b'P0WORK' if workplace else b'P0SITE')
                check_cut(raw, expected_source)
                if expected_source is not None:checkpoint(1)
                if zstd:
                    compressed_stream(raw, target, recipient=recipient)
                else:
                    age(["--encrypt", "--recipient", recipient], source=raw, target=target)
                require(fcntl.fcntl(raw, fcntl.F_GETLEASE) == fcntl.F_WRLCK, "cold lease was broken")
                checkpoint(2)


def restore(archive, identity, output, *, expected_source=None, expected_site=None, zstd_size=None, workplace=False):
    validate_pin(expected_source)
    require(not workplace or (expected_source is not None and expected_site is not None),
            'Workplace restore requires a stopped-source digest and original disk UUID')
    require(zstd_size is None or (expected_source is not None and expected_site is not None),
            'compressed restore requires a stopped-source digest and site UUID')
    read_only = os.O_RDONLY | os.O_NONBLOCK
    with opened(archive, read_only) as encrypted, opened(identity, read_only) as key:
        check_file(encrypted)
        check_file(key)
        with new_output(output) as target:
            if zstd_size is not None:
                compressed_stream(encrypted, target, identity=key, size=zstd_size)
            else:
                age(["--decrypt", "--identity", f"/proc/self/fd/{key}"], source=encrypted, target=target, pass_fds=(key,))
            # A different site or an older valid backup can authenticate to
            # the same key. Reject either before linking the unnamed inode.
            site = check_site(target, label=b'P0WORK' if workplace else b'P0SITE')
            require(expected_site is None or (site.int and str(site) == expected_site),
                    'restored filesystem UUID differs from site binding')
            if expected_site is not None:checkpoint(1)
            check_cut(target, expected_source)
            if expected_source is not None:checkpoint(2)


def main():
    global _PROGRESS
    if 'P0_COLD_PROOF_FD' in os.environ:
        _PROGRESS=int(os.environ.pop('P0_COLD_PROOF_FD'))
        require(_PROGRESS>2 and stat.S_ISFIFO(os.fstat(_PROGRESS).st_mode),'invalid cold supervisor')
        os.set_inheritable(_PROGRESS,False)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    encrypt = modes.add_parser("backup", help="encrypt a clean, exclusively held raw P0SITE")
    encrypt.add_argument("source", type=Path)
    encrypt.add_argument("recipient")
    encrypt.add_argument("output", type=Path)
    encrypt.add_argument("--expected-source-sha256", help="verify the stopped source cut under the exclusive lease")
    encrypt.add_argument('--zstd', action='store_true', help='compress before encryption; requires stopped-source digest')
    decrypt = modes.add_parser("restore", help="authenticate and publish a new standalone raw P0SITE")
    decrypt.add_argument("archive", type=Path)
    decrypt.add_argument("identity", type=Path)
    decrypt.add_argument("output", type=Path)
    decrypt.add_argument("--expected-source-sha256", help="verify the stopped disk digest before publishing the restore")
    decrypt.add_argument("--expected-site-uuid", help="require the filesystem UUID of the original recovery binding")
    decrypt.add_argument('--zstd-size', type=int, metavar='BYTES', help='restore compressed archive; require exact original logical length')
    for command in (encrypt,decrypt):
        command.add_argument('--workplace', action='store_true', help='require P0WORK instead of P0SITE and independent cut pins')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.mode == "backup":
            backup(args.source, args.recipient, args.output, expected_source=args.expected_source_sha256,
                   zstd=args.zstd, workplace=args.workplace)
        else:
            restore(args.archive, args.identity, args.output, expected_source=args.expected_source_sha256,
                    expected_site=args.expected_site_uuid, zstd_size=args.zstd_size, workplace=args.workplace)
    except subprocess.TimeoutExpired:
        print('cold-site: archive pipeline timed out', file=sys.stderr)
        return 1
    except (Refused, OSError) as error:
        print(f"cold-site: {error}", file=sys.stderr)
        return 1
    if args.mode == "restore":
        print("cold-site: restored into a new blank inode (initial size=0, blocks=0, links=0)")
    print(f"cold-site: {args.mode} published {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
