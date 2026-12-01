#!/usr/bin/env python3
"""Offline age backup/restore for a private, standalone raw P0SITE file on Linux."""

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


def check_site(fd):
    """Check the partitionless ext4 envelope and clean/unmounted markers, not an fsck."""
    size = os.fstat(fd).st_size
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024, "missing ext4 superblock")

    def u16(offset):
        return struct.unpack_from("<H", sb, offset)[0]

    def u32(offset):
        return struct.unpack_from("<I", sb, offset)[0]

    compat, incompat = u32(0x5C), u32(0x60)
    require(u16(0x38) == 0xEF53 and sb[0x78:0x88].rstrip(b"\0") == b"P0SITE"
            and compat & 0x4 and incompat & 0x40 and not incompat & 0x8 and u32(0xE0) != 0,
            "expected a partitionless ext4 P0SITE filesystem with its own journal")
    require(u16(0x3A) == 1 and not incompat & 0x4, "P0SITE is not clean; shut down and unmount it cleanly")
    blocks = u32(0x04) | ((u32(0x150) << 32) if incompat & 0x80 else 0)
    shift = u32(0x18)
    require(shift <= 6 and (blocks << (10 + shift)) <= size, "ext4 filesystem extends past the raw disk")


def age(arguments, *, source, target, pass_fds=()):
    result = subprocess.run(["age", *arguments], stdin=source, stdout=target, stderr=subprocess.DEVNULL,
                            pass_fds=pass_fds, check=False)
    require(result.returncode == 0, "age failed (wrong identity, invalid archive/recipient, or I/O error)")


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


def backup(source, recipient, output, *, expected_source=None):
    if expected_source is not None:
        require(re.fullmatch(r'[0-9a-f]{64}', expected_source), 'invalid stopped-source digest')
    with opened(source, os.O_RDWR | os.O_NONBLOCK) as raw:
        check_file(raw)
        with new_output(output) as target:
            with cold_lease(raw):
                check_site(raw)
                if expected_source is not None:
                    # Compare the leased inode, not a path reopened outside the lease.
                    with os.fdopen(os.dup(raw), 'rb') as stream:
                        observed = hashlib.file_digest(stream, 'sha256').hexdigest()
                    require(observed == expected_source, 'stopped source differs from the pinned cut')
                    os.lseek(raw, 0, os.SEEK_SET)
                age(["--encrypt", "--recipient", recipient], source=raw, target=target)
                require(fcntl.fcntl(raw, fcntl.F_GETLEASE) == fcntl.F_WRLCK, "cold lease was broken")


def restore(archive, identity, output):
    read_only = os.O_RDONLY | os.O_NONBLOCK
    with opened(archive, read_only) as encrypted, opened(identity, read_only) as key:
        check_file(encrypted)
        check_file(key)
        with new_output(output) as target:
            age(["--decrypt", "--identity", f"/proc/self/fd/{key}"], source=encrypted, target=target, pass_fds=(key,))
            check_site(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    encrypt = modes.add_parser("backup", help="encrypt a clean, exclusively held raw P0SITE")
    encrypt.add_argument("source", type=Path)
    encrypt.add_argument("recipient")
    encrypt.add_argument("output", type=Path)
    encrypt.add_argument("--expected-source-sha256", help="verify the stopped source cut under the exclusive lease")
    decrypt = modes.add_parser("restore", help="authenticate and publish a new standalone raw P0SITE")
    decrypt.add_argument("archive", type=Path)
    decrypt.add_argument("identity", type=Path)
    decrypt.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.mode == "backup":
            backup(args.source, args.recipient, args.output, expected_source=args.expected_source_sha256)
        else:
            restore(args.archive, args.identity, args.output)
    except (Refused, OSError) as error:
        print(f"cold-site: {error}", file=sys.stderr)
        return 1
    if args.mode == "restore":
        print("cold-site: restored into a new blank inode (initial size=0, blocks=0, links=0)")
    print(f"cold-site: {args.mode} published {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
