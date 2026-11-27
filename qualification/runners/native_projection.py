"""Reopen only fixed, nonsecret original-byte C2 native projections within this case.

The owner writes/fsyncs all three copies BEFORE its one-use spool ACK. This reader
pins the case and owner-native directory descriptors; it never opens generation files.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

HEX = re.compile(r'[a-f0-9]{64}\Z')
OPERATION = re.compile(r'nq-[a-f0-9]{12}\Z')
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def refuse(condition, reason):
    if not condition: raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    value = {}
    for key, item in pairs:
        refuse(key not in value, 'Duplicate projected native JSON key')
        value[key] = item
    return value


def constant(_):
    raise ValueError('Nonfinite native projection')


def document(raw):
    return json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=unique, parse_constant=constant)


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size


def _owned_directory(info):
    return stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()


def _read(native_fd, filename, expected, maximum, current, allow_empty=False):
    # A single fixed basename relative to the PINNED owner-native dirfd, never a
    # caller path or a possibly swapped root/owner-native pathname.
    refuse('/' not in filename and filename not in ('.', '..') and
           isinstance(expected, str) and HEX.fullmatch(expected) is not None,
           'Foreign native projection filename or SHA')
    current()
    before = os.stat(filename, dir_fd=native_fd, follow_symlinks=False)
    refuse(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600 and
           before.st_uid == os.getuid() and before.st_nlink == 1 and
           (0 if allow_empty else 1) <= before.st_size <= maximum,
           'Foreign, linked or unbounded native projection')
    fd = os.open(filename, READ, dir_fd=native_fd)
    try:
        opened = os.fstat(fd)
        refuse(_identity(opened) == _identity(before), 'Projection changed before open')
        raw = os.read(fd, maximum + 1)
        refuse(len(raw) == opened.st_size and digest(raw) == expected and
               _identity(os.fstat(fd)) == _identity(opened) and
               _identity(os.stat(filename, dir_fd=native_fd, follow_symlinks=False)) == _identity(opened),
               'Native projection mutated or hash changed')
        current()  # Also refuse a detached parent even when its old files stayed identical.
        return raw
    finally: os.close(fd)


def originals(case_root, operation, projection):
    """Descriptors are case-relative metadata, never C1 absolute ActivationInput paths."""
    root = Path(case_root)
    refuse(root.is_absolute() and root == root.resolve() and OPERATION.fullmatch(operation) is not None,
           'Foreign case root or native operation')
    root_before = root.lstat()
    refuse(_owned_directory(root_before), 'Unowned native case')
    root_fd = os.open(root, DIRECTORY)
    try:
        root_opened = os.fstat(root_fd)
        refuse(_identity(root_before) == _identity(root_opened), 'Case directory replaced during open')
        native = root / 'owner-native'
        native_before = os.stat('owner-native', dir_fd=root_fd, follow_symlinks=False)
        refuse(_owned_directory(native_before), 'Unowned native projection directory')
        native_fd = os.open('owner-native', DIRECTORY, dir_fd=root_fd)
        try:
            native_opened = os.fstat(native_fd)
            refuse(_identity(native_before) == _identity(native_opened), 'Native directory replaced during open')
            def current():
                # Check both held descriptors and BOTH current names. In particular a
                # symlink replacing either parent never lends authority to identical bytes.
                refuse(root.resolve() == root and
                       _identity(root.lstat()) == _identity(root_opened) == _identity(os.fstat(root_fd)) and
                       _identity(os.stat('owner-native', dir_fd=root_fd, follow_symlinks=False)) ==
                           _identity(native_opened) == _identity(os.fstat(native_fd)) and
                       _identity(native.lstat()) == _identity(native_opened),
                       'Case or owner-native parent was replaced')
            current()
            names = {'nativeRequest': (operation + '.request.json', 65536, False),
                     'nativeResult': (operation + '.result.json', 65536, False),
                     'response': (operation + '.response', 1048576, True)}
            refuse(isinstance(projection, dict) and set(projection) == {'schemaVersion', *names} and
                   type(projection['schemaVersion']) is int and projection['schemaVersion'] == 2,
                   'Wrong native projection descriptor')
            raw = {}
            for field, (filename, maximum, empty) in names.items():
                pin = projection[field]
                refuse(isinstance(pin, dict) and set(pin) == {'relativePath', 'sha256'} and
                       pin['relativePath'] == 'owner-native/' + filename,
                       'Foreign case-relative native projection')
                raw[field] = _read(native_fd, filename, pin['sha256'], maximum, current, allow_empty=empty)
            current()
            request, result = document(raw['nativeRequest']), document(raw['nativeResult'])
            refuse(isinstance(request, dict) and isinstance(result, dict), 'Native DTO must be an object')
            refuse(result.get('requestSha256') == digest(raw['nativeRequest']) and
                   result.get('responseSha256') == digest(raw['response']),
                   'Native DTO hash cannot be replaced by outer spool request hash')
            current()
            return request, result, raw['response']
        finally: os.close(native_fd)
    finally: os.close(root_fd)
