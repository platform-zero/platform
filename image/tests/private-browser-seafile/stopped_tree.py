"""Read-only Linux verifier for this component's quiesced private scratch only.

No archive extraction or manifest export. Compare logical metadata/bytes across
copies; use physical inode IDs only in memory to enforce independence. atime,
mtime and ctime are not copy oracles (ctime/mtime are local mutation guards).
"""
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from admission import Refusal, need

FORMAT = 'seafile-component-visible-xattrs-posix-acls-hardlinks-v2'
MAX_SECONDS = 900
MAX_ENTRIES = 200_000
MAX_DEPTH = 64
MAX_CHILDREN = 32_768
MAX_FILE = 8 << 30
MAX_BYTES = 32 << 30
MAX_METADATA = 64 << 20
MAX_ATTRS = 128


def _stamp(s):
    return (s.st_dev, s.st_ino, s.st_nlink, s.st_mode, s.st_uid, s.st_gid,
            s.st_size, s.st_ctime_ns, s.st_mtime_ns)


def _mount(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as f:
        m = re.search(rb'^mnt_id:\s*([0-9]+)$', f.read(4096), re.M)
    need(m, 'tree-mount-unverifiable')
    return m[1]


def _attrs(path, mode, charge):
    # llist/lgetxattr: never borrow a symlink referent's ACL or attributes.
    # Linux POSIX extended/default ACLs are system xattrs; a minimal access
    # ACL can be represented by the mode alone. Only ENODATA means absent.
    try:
        names = os.listxattr(path, follow_symlinks=False)
        need(len(names) <= MAX_ATTRS and len(set(names)) == len(names), 'tree-attr-count')
        required = set()
        if stat.S_ISDIR(mode) or stat.S_ISREG(mode):
            required.update(('system.posix_acl_access', 'user.p0-component-xattr-probe'))
        if stat.S_ISDIR(mode):
            required.add('system.posix_acl_default')
        rows = []
        for name in sorted(required | set(names), key=os.fsencode):
            try:
                value = os.getxattr(path, name, follow_symlinks=False)
            except OSError as exc:
                if name not in names and exc.errno == errno.ENODATA:
                    continue
                raise
            need(name in names, 'tree-attr-not-listed')
            need(len(value) <= 65536, 'tree-attr-size')
            charge(len(os.fsencode(name)) + len(value))
            rows.append([name, len(value), hashlib.sha256(value).hexdigest()])
        return rows
    except (OSError, NotImplementedError):
        raise Refusal('tree-attrs-unverifiable') from None


@contextmanager
def policy_seals(root, approved_pin):
    """INSTALL-only. Verify bytes on each independent inode under its own read
    lease. Recovery uses the held leases + inode stamps, never reads terms or
    commissioning policy. Any lease break is terminal (never reacquire).
    """
    seals = {}; policy = 'commission.policy'; terms = 'inputs/fixture-terms.md'
    try:
        for rel in (policy, terms):
            p = root/rel
            need(p.resolve(strict=True)==p, 'policy-seal-path')
            fd = os.open(p, os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK)
            try:
                s=os.fstat(fd)
                need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=49152 and not s.st_mode & 0o222,'policy-seal-file')
                fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_RDLCK)
                data=os.pread(fd,49153,0); pin=hashlib.sha256(data).hexdigest()
                need(len(data)==s.st_size and _stamp(s)==_stamp(os.fstat(fd)) and
                     (rel!=policy or pin==approved_pin),'policy-seal-content')
                seals[rel]=(fd,_stamp(s),pin)
            except BaseException:
                os.close(fd);raise
        del data
    except OSError:
        for fd,_,_ in seals.values():os.close(fd)
        raise Refusal('policy-lease-unavailable') from None
    except BaseException:
        for fd,_,_ in seals.values():os.close(fd)
        raise
    try:yield seals
    finally:
        for fd,_,_ in seals.values():os.close(fd)


def _scan(root, seals=None):
    """Sorted fd-anchored walk, including the root. Fail on unreadable names,
    unsupported metadata, nested mounts (even bind mounts), out-of-tree links
    or exceeded budgets. The file/metadata budgets are per complete scan.
    """
    h = hashlib.sha256(FORMAT.encode() + b'\0')
    inodes, links = set(), {}
    count = logical = metadata = 0
    mount = None
    deadline = time.monotonic() + MAX_SECONDS

    def within_time():
        need(time.monotonic() < deadline, 'tree-time-budget')

    def charge(n):
        nonlocal metadata
        metadata += n
        need(metadata <= MAX_METADATA, 'tree-metadata-budget')

    def visit(path, rel, depth):
        nonlocal count, logical, mount
        within_time(); count += 1
        need(count <= MAX_ENTRIES and depth <= MAX_DEPTH, 'tree-entry-budget')
        charge(len(os.fsencode(rel)))
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            pinned = f'/proc/self/fd/{fd}'
            before = os.fstat(fd); mode = before.st_mode
            if depth == 0:
                need(stat.S_ISDIR(mode), 'tree-root'); mount = _mount(fd)
            else:
                need(_mount(fd) == mount, 'tree-submount')
            key = (before.st_dev, before.st_ino)
            repeated = key in inodes
            inodes.add(key)
            # Encode equivalence classes by first *walk ordinal*, not inode
            # numbers (copies must have different inodes). Count links even for
            # symlinks/sockets. An alias outside this tree is not independently fenced.
            group = None
            if not stat.S_ISDIR(mode) and before.st_nlink > 1:
                g = links.setdefault(key, [count, before.st_nlink, 0])
                need(g[1] == before.st_nlink, 'tree-changing-links')
                g[2] += 1; group = g[0]
            else:
                need(not repeated, 'tree-inode-alias')

            attrs = _attrs(path, mode, charge)
            if seals and rel in seals:
                lease, stamp, pin = seals[rel]
                need(_stamp(before)==stamp==_stamp(os.fstat(lease)) and
                     fcntl.fcntl(lease,fcntl.F_GETLEASE)==fcntl.F_RDLCK,'original-policy-lease')
                value = [before.st_size,pin]
            elif stat.S_ISREG(mode):
                logical += before.st_size
                need(before.st_size <= MAX_FILE and logical <= MAX_BYTES, 'tree-byte-budget')
                content = hashlib.sha256(); left = before.st_size
                with open(pinned, 'rb') as f:
                    while left:
                        within_time()
                        block = f.read(min(left, 1 << 20)); need(block, 'tree-short-file')
                        content.update(block); left -= len(block)
                    need(not f.read(1), 'tree-growing-file')
                value = [before.st_size, content.hexdigest()]
            elif stat.S_ISLNK(mode):
                value = os.readlink(path); charge(len(os.fsencode(value)))
                # Cannot fence an absolute/external referent. Allow leading
                # parent steps within root but no parent steps after a possibly
                # symlinked component. Never resolve or read a referent.
                parts = Path(value).parts
                parents = parts.count('..')
                need(not os.path.isabs(value) and parents < depth and parts[:parents] == ('..',)*parents, 'tree-link-scope')
            elif stat.S_ISDIR(mode):
                value = 'dir'
            else:
                need(stat.S_ISSOCK(mode) and rel.startswith('volumes/seafile-rpc/'), 'tree-inode-type')
                value = 'socket'
            row = [rel, mode, before.st_uid, before.st_gid, group, attrs, value]
            h.update(json.dumps(row, ensure_ascii=True, separators=(',', ':')).encode('ascii') + b'\n')
            if stat.S_ISDIR(mode):
                children = []
                with os.scandir(pinned) as entries:
                    for ent in entries:
                        need(len(children) < MAX_CHILDREN and count + len(children) < MAX_ENTRIES, 'tree-directory-budget')
                        charge(32 + len(os.fsencode(ent.name)))  # bound pending name lists too
                        children.append(ent.name)
                for name in sorted(children, key=os.fsencode):
                    visit(pinned + '/' + name, rel + '/' + name if depth else name, depth + 1)
            need(_stamp(before) == _stamp(os.lstat(path)) == _stamp(os.fstat(fd)), 'tree-changed-during-read')
        finally:
            os.close(fd)

    try:
        need(root.is_absolute() and root.resolve(strict=True) == root, 'tree-root')
        # Verify names before opening other content (including a possibly
        # renamed policy inode). No restore-side derivation of a policy digest.
        for rel, (lease, stamp, _) in (seals or {}).items():
            need(_stamp((root/rel).lstat())==stamp==_stamp(os.fstat(lease)) and
                 fcntl.fcntl(lease,fcntl.F_GETLEASE)==fcntl.F_RDLCK,'original-policy-lease')
        visit(root, '.', 0)
        need(all(expected == seen for _, expected, seen in links.values()), 'tree-external-hardlink')
        within_time()
        return h.hexdigest(), inodes
    except OSError:
        raise Refusal('tree-unverifiable') from None


def tree(path, seals=None):
    return _scan(path,seals)[0]


def verify_unchanged(source, pin, seals=None):
    need(tree(source,seals) == pin, 'stopped-source-changed')


def verify_copy(source, target, source_pin, target_pin, source_seals=None, target_seals=None):
    """Check BOTH stopped trees against previously sealed digests. Source may
    be the stopped post-restart generation; target is always the INSTALL copy.
    Reject shared physical inodes at *any* path, not just corresponding files.
    """
    src, src_nodes = _scan(source,source_seals)
    need(src == source_pin, 'stopped-source-changed')
    dst, dst_nodes = _scan(target,target_seals)
    need(src_nodes.isdisjoint(dst_nodes), 'copy-inode-alias')
    need(dst == target_pin, 'copy-integrity')
