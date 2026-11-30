"""Single-use private INSTALL input. No encoder, legal default or recovery loader."""
from contextlib import contextmanager
import fcntl
import json
import os
import re
import stat

from admission import BUNDLE, Refusal, need, sha

LOGINS = ('labowner', 'filesreader', 'filesoutsider')
MAX_POLICY = 49152  # commission-policy.py and site-commission enroll


def receipt(work, revision, policy_pin):
    """No policy I/O. Operator retains this no-effects admission output in custody."""
    need(re.fullmatch('[a-f0-9]{40}',revision) and re.fullmatch('[a-f0-9]{64}',policy_pin), 'admission-digests')
    return (json.dumps({'schema':'seafile-component-policy-admission-v1', 'attempt':sha(os.fsencode(work)),
        'revision':revision, 'bundle':BUNDLE, 'approvedPolicySha256':policy_pin}, sort_keys=True)+'\n').encode('ascii')


def read_private(fd, name, limit):
    try:
        with os.fdopen(os.open(name, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK, dir_fd=fd),'rb') as f:
            s=os.fstat(f.fileno())
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and
                 stat.S_IMODE(s.st_mode) in (0o400,0o600) and 0<s.st_size<=limit,'custody-file')
            data=f.read(limit+1); after=os.fstat(f.fileno()); named=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(len(data)==s.st_size and s.st_ctime_ns==after.st_ctime_ns==named.st_ctime_ns and
                 os.path.samestat(s,named),'custody-file-changed')
            return data
    except OSError:
        raise Refusal('custody-file-unavailable') from None


@contextmanager
def slot_custody(work):
    need(work.parent.is_absolute() and work.parent.resolve(strict=True)==work.parent and
         re.fullmatch('seafile-component-[a-z0-9-]{1,36}',work.name),'custody-path')
    fd=os.open(work.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,'custody-directory')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(not os.path.lexists(work),'used-attempt')
        yield fd  # lock held through stop/copy, not just through policy admission
    finally:
        os.close(fd)


def checked(data, pin, *, qbt_required):
    need(0<len(data)<=MAX_POLICY and sha(data)==pin,'changed-install-policy')
    fields=data.split(b'\n',7);need(len(fields)==8,'v4-policy')
    owner,reader,outsider=(s.encode('ascii') for s in LOGINS)
    need(fields[:3]==[b'P0-COMMISSION-V4',b'owner-login='+owner,b'owner-email='+owner+b'@p0.invalid'] and
         fields[4:7]==[b'owner-mail=private-delivery',b'seafile-reader='+reader,b'seafile-outsider='+outsider],'v4-policy-actors')
    need(fields[3] in (b'qbittorrent=accept-notice',b'qbittorrent=not-accepted'),'v4-policy-decision')
    need(not qbt_required or fields[3]==b'qbittorrent=accept-notice','selected-release-requires-operator-acceptance')
    terms=fields[-1];need(terms.strip() and not re.search(rb'[\x00-\x09\x0b-\x1f\x7f<>]',terms),'v4-policy-text')
    try:terms.decode('utf-8')
    except UnicodeError:raise Refusal('v4-policy-text') from None


def install_input(fd, work, revision, binding_pin, *, qbt_required):
    """Called once under the private slot lock BEFORE any namespace/site/image effects.
    The admission file is an operator trust input, not a digest computed from the offer.
    One custody directory for the whole campaign. Never adopt or erase spent intents.
    """
    binding=read_private(fd,work.name+'.admission',1024)
    need(sha(binding)==binding_pin,'prior-policy-admission')  # independently retained at admission, not TOFU
    try:pin=json.loads(binding)['approvedPolicySha256']
    except (KeyError,ValueError,TypeError):raise Refusal('prior-policy-admission') from None
    need(isinstance(pin,str) and receipt(work,revision,pin)==binding,'prior-policy-admission')
    data=read_private(fd,work.name+'.install-policy',MAX_POLICY)
    checked(data,pin,qbt_required=qbt_required)
    # Reserve the work name before the spend (also terminal across policy changes).
    try:os.mkdir(work.name,0o700,dir_fd=fd)
    except FileExistsError:raise Refusal('used-attempt') from None
    os.fsync(fd)
    try:spent=os.open('.seafile-policy-'+pin+'.spent',os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o400,dir_fd=fd)
    except FileExistsError:raise Refusal('policy-already-spent') from None
    with os.fdopen(spent,'wb') as f:f.write(sha(binding).encode()+b'\n');f.flush();os.fsync(f.fileno())
    os.fsync(fd)
    return pin,data
