"""Commission the original library owner or the explicitly selected V4 roster.

One invocation under the existing one-shot check/begin/complete site journal,
not one initializer per person. A failed RPC/readback must leave the original
attempt uncertain; no retries, compensation, account updates or file grants.
"""
import json
import re


DISJOINT_FILES = False

ROLES = ('owner', 'reader', 'outsider')
CASE_LOGINS = {'owner':'labowner', 'reader':'filesreader', 'outsider':'filesoutsider',
               'seafile-writer':'fileswriter', 'office-writer':'officewriter', 'office-reader':'officereader',
               'office-outsider':'officeoutsider', 'files-phone-writer':'phonefileswriter',
               'files-phone-reader':'phonefilesreader', 'files-phone-outsider':'phonefilesoutsider'}
SCHEMA = 'p0-seafile-roster-v1'
RESERVED = {'admin', 'administrator', 'root', 'guest', 'system', 'default', 'support',
            'rssobserver', 'true', 'false', 'null', 'yes', 'off', 'p0verify'}


def _fields(person):
    if type(person) is not dict or person.keys() != {'email', 'password'}:
        raise SystemExit('Invalid Seafile owner input')
    email, password = person['email'], person['password']
    # Preserve the original one-owner syntax (including non-V4 email domains).
    if (type(email) is not str or len(email) > 128 or not re.fullmatch(
            r'[a-z0-9][a-z0-9._%+-]*@[a-z0-9]+(?:[.-][a-z0-9]+)+', email)
            or type(password) is not str or not re.fullmatch(r'[a-f0-9]{64}', password)):
        raise SystemExit('Invalid Seafile owner credentials')
    return email, password


def accounts(config):
    if DISJOINT_FILES:
        if (type(config) is dict and config.keys() == {'schema','owner'} and
                config['schema'] == 'p0-seafile-operator-only-v1'):
            owner = _fields(config['owner'])
            if not re.fullmatch(r'[a-z][a-z0-9]{3,19}@p0\.invalid', owner[0]):
                raise SystemExit('Operator mailbox must be local')
            return [owner]
        if type(config) is not dict or config.keys() != {'schema', *CASE_LOGINS} or config['schema'] != 'p0-seafile-case-actors-v1':
            raise SystemExit('Invalid case-specific Files roster')
        people = [_fields(config[k]) for k in CASE_LOGINS]
        expected = [name+('@p0.invalid' if k=='owner' else '@p0.home.arpa') for k,name in CASE_LOGINS.items()]
        if [email for email,_ in people] != expected or len(set(expected)) != len(people) or len({pw for _,pw in people}) != len(people):
            raise SystemExit('Invalid case-specific Files identities')
        return people
    if type(config) is dict and config.keys() == {'email', 'password'}:
        return [_fields(config)]
    if type(config) is not dict or config.keys() != {'schema', *ROLES} or config['schema'] != SCHEMA:
        raise SystemExit('Invalid Seafile roster')
    people = [_fields(config[r]) for r in ROLES]
    logins = set()
    for role, (email, _) in zip(ROLES, people):
        login, domain = email.split('@')
        if (not re.fullmatch(r'[a-z][a-z0-9]{2,23}', login) or login in RESERVED or login in logins
                or domain != ('p0.invalid' if role == 'owner' else 'p0.home.arpa')):
            raise SystemExit('Invalid Seafile roster identity')
        logins.add(login)
    if len({p for _, p in people}) != len(people) or len({e for e, _ in people}) != len(people):
        raise SystemExit('Duplicate Seafile roster identity or grant')
    return people


def load_config(stream):
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise SystemExit('Duplicate Seafile config field')
        return result
    raw = stream.read(2049)
    if len(raw) > 2048:
        raise SystemExit('Invalid Seafile config length')
    try:
        return json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise SystemExit('Invalid Seafile config') from None


def initialize(api, config):
    people = accounts(config)  # Validate even the last descriptor before RPC.
    try:
        for email, _ in people:
            if api.get_emailuser(email) is not None:
                raise SystemExit('Existing Seafile user retained; refusing initialization')
        native_ids = set()
        for email, password in people:
            if api.add_emailuser(email, password, 0, 1) != 0:
                raise SystemExit('Native Seafile user creation failed')
            row = api.get_emailuser(email)
            if (row is None or row.email != email or type(row.id) is not int or row.id <= 0
                    or row.id in native_ids or row.is_staff != 0 or row.is_active != 1
                    or api.validate_emailuser(email, password) != 0):
                raise SystemExit('Native Seafile roster readback failed' if len(people) == 3
                                 else 'Native Seafile owner readback failed')
            native_ids.add(row.id)
    except Exception:
        # Native error text is not evidence and could include account data.
        raise SystemExit('Seafile native initialization uncertain') from None


if __name__ == '__main__':
    try:
        from seaserv import ccnet_api
        with open('/run/secrets/users.json', 'rb') as f:
            initialize(ccnet_api, load_config(f))
    except Exception:
        raise SystemExit('Seafile initialization failed') from None
