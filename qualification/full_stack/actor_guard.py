"""Guest-only admission before any shared-site credential leaves tmpfs.

Claim the immutable subject, not the role label. An offered first-use credential
is spent even if the client subsequently fails. No secrets go in the claim set.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import uuid


OWNER = 80
USED = 81


def check(condition):
    if not condition:
        raise ValueError('invalid shared-site actor offer')


def login(path):
    check(not path.is_symlink() and path.is_file())
    with path.open('rb', buffering=0) as f:
        # No reason to read the password line.
        match = re.fullmatch(rb'login=([a-z0-9][a-z0-9.@-]{0,127})\n', f.readline(136))
    check(match is not None)
    return match[1].decode('ascii')


def reserve(realm, offer, claims, owner, roles):
    check(roles and len(set(roles)) == len(roles) and all(re.fullmatch('[a-z]+(?:-[a-z]+)*', r) for r in roles))
    for kind in ('issuer','mailbox'):
        check({p.name for p in offer.glob('*-' + kind)} == {r+'-'+kind for r in roles})
    users = json.loads(realm.read_bytes())['users']
    by_name = {u['username']: str(uuid.UUID(u['id'])) for u in users}
    check(owner in by_name and len(set(by_name.values())) == len(by_name) == len(users))
    subjects = set()
    for role in roles:
        name = login(offer/(role+'-issuer'))
        mailbox = login(offer/(role+'-mailbox'))
        if name == owner or mailbox == owner+'@p0.home.arpa':
            return OWNER
        check(name in by_name and mailbox == name+'@p0.home.arpa')
        subjects.add(by_name[name])
    check(len(subjects) == len(roles))
    # The directory is created by the transient parent observer. Used for one
    # VM lifecycle only; never put a claim ledger in an image or a receipt.
    check(not claims.is_symlink() and claims.is_dir() and claims.stat().st_mode & 0o777 == 0o700)
    with (claims/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ledger = claims/'subjects'
        old = set(ledger.read_text('ascii').splitlines()) if ledger.exists() else set()
        check(all(str(uuid.UUID(x)) == x for x in old))
        if subjects & old:
            return USED
        stage = claims/'new'
        with stage.open('x', encoding='ascii') as f:
            f.writelines(x+'\n' for x in sorted(old | subjects))
        os.replace(stage, ledger)
    return 0


if __name__ == '__main__':
    os.umask(0o077)
    try:
        realm, offer, claims, owner, roles = sys.argv[1:]
        status = reserve(Path(realm), Path(offer), Path(claims), owner, roles.split(','))
    except Exception:
        status = 1  # Never emit a raw record or traceback from the credential boundary.
    sys.exit(status)
