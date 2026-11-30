"""MAS-only projection of original inputs already admitted by the v2 owner gate.

No site reader/CLI. Do not persist realm, policy, mail or secret bytes in results.
The caller supplies independent pins, never computes them from the presented copy.
"""
from contextlib import contextmanager
import hashlib
import json
import re

ROLES = ('member-a', 'member-b', 'nonmember')
RESERVED = set('admin administrator root guest system default support rssobserver true false null yes off p0verify'.split())


def need(ok):
    if not ok:
        raise ValueError('MAS original fixture refused')


def pinned(data, pin, limit):
    need(isinstance(data, bytes) and 0 < len(data) <= limit and hashlib.sha256(data).hexdigest() == pin)


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs))
    return obj


def actors(policy, policy_pin, realm_bytes, realm_pin):
    pinned(policy, policy_pin, 49152)
    pinned(realm_bytes, realm_pin, 2**20)
    lines = policy.split(b'\n', 8)
    need(len(lines) == 9 and lines[0] == b'P0-COMMISSION-MAS1' and lines[4] == b'owner-mail=private-delivery')
    need(not re.search(rb'^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', lines[8], re.M))
    def login(line, key):
        m = re.fullmatch(re.escape(key) + rb'=([a-z][a-z0-9]{2,23})', line)
        need(m is not None and m[1].decode() not in RESERVED)
        return m[1].decode()
    owner = login(lines[1], b'owner-login')
    names = {r: login(line, ('mas-'+r).encode()) for r,line in zip(ROLES,lines[5:8])}
    need(len(set([owner, *names.values()])) == 4)
    realm = json.loads(realm_bytes, object_pairs_hook=unique)
    need(realm['realm'] == 'p0v3' and realm['verifyEmail'] is True and realm['registrationAllowed'] is False and
         (realm['otpPolicyAlgorithm'], realm['otpPolicyDigits'], realm['otpPolicyPeriod']) == ('HmacSHA256', 6, 30))
    users = {u['username']:u for u in realm['users']}
    need(set(users) == {owner,*names.values()} and len(users) == len(realm['users']) == 4 and
         len({u['id'] for u in users.values()}) == 4)
    result = {}
    for r,n in names.items():
        u = users[n]
        need(set(u) == {'id','username','email','enabled','emailVerified','groups','requiredActions','credentials'} and
             u['enabled'] is True and u['emailVerified'] is False and u['groups'] == [] and
             u['requiredActions'] == ['UPDATE_PASSWORD','CONFIGURE_TOTP'] and u['email'] == n+'@p0.home.arpa' and
             re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', u['id']))
        c, = u['credentials']
        need(c['type'] == 'password' and c['temporary'] is True and re.fullmatch(r'[a-f0-9]{64}', c['value']))
        result[r] = dict(login=n, email=u['email'], sub=u['id'])
    need(len({users[n]['credentials'][0]['value'] for n in users}) == 4)
    return result


# Prepared, read-only metadata projection for the admitted owner; the browser must
# not query a database, hold this authority, or supply its own `verified` assertion.
ISSUER_ENROLLMENT = """SELECT u.id, u.username, u.email, u.enabled, u.email_verified,
  (SELECT count(*) FROM user_required_action a WHERE a.user_id=u.id),
  (SELECT count(*) FROM credential c WHERE c.user_id=u.id AND c.type='password'),
  (SELECT count(*) FROM credential c WHERE c.user_id=u.id AND c.type='otp')
FROM user_entity u JOIN realm r ON r.id=u.realm_id WHERE r.name='p0v3' AND u.id=$1"""


def first_use_pin(read_original, policy_pin, role, actor, issuer_row, custody_pin):
    """Bind the native enrollment readback and independently held original custody.
    read_original is the gate's verified private-dir reader; never a browser path.
    Recovery calls only this read half, not enroll/replace/verify-email.
    """
    need(role in ROLES and re.fullmatch('[0-9a-f]{64}', policy_pin) and re.fullmatch('[0-9a-f]{64}', custody_pin))
    need(len(issuer_row) == 8 and list(issuer_row[:3]) == [actor['sub'],actor['login'],actor['email']] and
         issuer_row[3] is True and issuer_row[4] is True and all(type(n) is int for n in issuer_row[5:]) and
         list(issuer_row[5:]) == [0,1,1])
    for suffix in ('','-update-password','-configure-totp','-redeem-mail'):
        name = 'mas-'+role+suffix
        need(read_original(name+'.intent') == '\n'.join(('mas-first-use-v1', policy_pin, name, '')).encode())
    return hashlib.sha256(json.dumps(['mas-first-use-v1',policy_pin,role,list(issuer_row),custody_pin],
                                     separators=(',',':')).encode()).hexdigest()


@contextmanager
def first_mail(core, phase, roster, role, ca, ca_pin, leaf_pin, mailbox_password):
    """Existing private verification-only transport; exact policy role, subject, client.
    Open immediately before the reserved INSTALL first-use; no resend or recovery path.
    """
    need(phase == 'install' and role in ROLES and set(roster) == set(ROLES))
    pinned(ca, ca_pin, 65536)
    who = roster[role]
    need(who['email'] == who['login']+'@p0.home.arpa')
    with core._inbox(ca, leaf_pin.encode('ascii'), mailbox_password, who['email']) as box:
        spent = False
        def original_link():
            nonlocal spent
            need(not spent)
            spent = True
            return core._await_link(box, 90, lambda msg: core._verification_link(msg, who['sub'], who['email'], 'matrix-mas'))
        try:
            yield original_link
        finally:
            spent = True
