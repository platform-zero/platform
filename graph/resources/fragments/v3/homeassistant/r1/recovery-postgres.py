"""Read-only same-version Home Assistant cold-start admission, not a restore oracle."""
if not __debug__:
    raise SystemExit("Optimized Python refused before imports or effects")

import hashlib
import json
import os
import re
from contextlib import closing
import stat
from pathlib import Path
from uuid import UUID

# Projected alongside oidc-init.py for the real-domain guest. Bind the
# original owner independently of the writable Home Assistant auth store.
ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
TABLES = {"states", "state_attributes", "events", "event_data", "event_types", "recorder_runs",
          "schema_changes", "migration_changes", "states_meta", "statistics", "statistics_meta",
          "statistics_runs", "statistics_short_term"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate storage key")
        result[key] = value
    return result


def regular(directory, name, maximum, private=False, allow_empty=False):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or not (0 if allow_empty else 1) <= info.st_size <= maximum or info.st_mode & (0o077 if private else 0o022)):
            raise ValueError("Unsafe or missing restored file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def storage(directory, name, version):
    with os.fdopen(regular(directory, name, 4 * 1024 * 1024, private=True), "rb") as stream:
        value = json.loads(stream.read(), object_pairs_hook=unique)
    if (value.get("key") != name or type(value.get("version")) is not int or value["version"] != version
            or not isinstance(value.get("data"), dict)):
        raise ValueError("Unreviewed storage version")
    return value["data"]


def credential():
    match = re.fullmatch(r'postgresql\+psycopg2://recorder:([0-9a-f]{64})@postgres:5432/recorder'
                         r'\?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca\.pem', os.environ['P0_RECORDER_URL'])
    if not match:
        raise ValueError('Unexpected recorder connection')
    return match[1]


def recorder():
    from homeassistant.components.recorder.db_schema import SCHEMA_VERSION
    import psycopg2
    with closing(psycopg2.connect(host='postgres', port=5432, user='recorder', dbname='recorder',
                 password=credential(), sslmode='verify-full', sslrootcert='/run/secrets/postgres-ca.pem',
                 connect_timeout=5, options='-c default_transaction_read_only=on -c statement_timeout=10000')) as db:
        with db.cursor() as cur:
            cur.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' AND tableowner=current_user")
            if not TABLES <= {name for name, in cur}:
                raise ValueError('Recorder tables missing')
            cur.execute('SELECT MAX(schema_version) FROM public.schema_changes')
            if cur.fetchone() != (SCHEMA_VERSION,):
                raise ValueError('Recorder schema requires unreviewed initialization or migration')


def verify(root, phase='return'):
    if phase not in ('install', 'return'):
        raise ValueError('Missing or invalid site phase')
    root = Path(root)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError("Exact restored root required")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with os.fdopen(regular(directory, "configuration.yaml", 1024 * 1024), "rb") as config:
            body = config.read()
            if (body.count(b'\nrecorder:\n') != 1 or body.count(b'db_url:') != 1 or
                    b'\nrecorder:\n  db_url: !env_var P0_RECORDER_URL\n' not in body):
                raise ValueError('Missing original recorder configuration')
            oidc = b'\nauth_oidc:\n' in body
        subject = os.environ['P0_HOME_OWNER']
        if oidc:
            if str(UUID(subject)) != subject or UUID(subject).version != 4:
                raise ValueError('Invalid owner subject')
            binding = hashlib.sha256(f'{ISSUER}.{subject}'.encode('ascii')).hexdigest()
            if body.count(f"discovery_url: '{ISSUER}/.well-known/openid-configuration'".encode('ascii')) != 1:
                raise ValueError('Changed issuer')
        elif subject != 'native':
            raise ValueError('Missing original OIDC configuration')
        # Only the original empty-site boot may create the database tables.
        # Native registration may not have started. OIDC is pre-provisioned.
        if phase == 'install':
            credential()
            if not oidc:
                return
        auth_dir = os.open(".storage", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            directory_info = os.fstat(auth_dir)
            if directory_info.st_uid != os.geteuid() or directory_info.st_mode & 0o022:
                raise ValueError("Unsafe restored authentication directory")
            auth = storage(auth_dir, "auth", 1)
            provider = None if oidc else storage(auth_dir, "auth_provider.homeassistant", 1)
            if phase == 'return':
                onboarding = storage(auth_dir, 'onboarding', 4)
        finally:
            os.close(auth_dir)
        if phase == 'return':
            done = onboarding['done']
            # The original account may still have optional wizard steps pending.
            if (not isinstance(done, list) or len(set(done)) != len(done) or 'user' not in done
                    or not set(done) <= {'user', 'core_config', 'integration', 'analytics'}):
                raise ValueError('Missing original owner onboarding')
        owner, = [u for u in auth['users'] if u['is_owner'] is True]
        if owner['is_active'] is not True or owner['system_generated'] is not False:
            raise ValueError('Active owner required')
        if oidc:
            linked = [c for c in auth['credentials'] if c['auth_provider_type'] == 'auth_oidc'
                      and (c['user_id'] == owner['id'] or c['data']['sub'] == binding)]
            admitted = (len(linked) == 1 and linked[0]['user_id'] == owner['id'] and
                        linked[0]['auth_provider_id'] == 'default' and linked[0]['data']['sub'] == binding)
        else:
            usernames = {c['data']['username'] for c in auth['credentials'] if c['user_id'] == owner['id']
                         and c['auth_provider_type'] == 'homeassistant' and c['auth_provider_id'] is None}
            admitted = any(u['username'] in usernames and isinstance(u['password'], str) and u['password']
                           for u in provider['users'])
        if not admitted:
            raise ValueError('Original active owner credentials required')
        if phase == 'return':
            recorder()
    finally:
        os.close(directory)


def main():
    try:
        phase = {b'install\n': 'install', b'return\n': 'return'}[Path('/run/secrets/recorder-boot').read_bytes()]
        verify(Path('/config'), phase)
    except Exception:
        raise SystemExit("Restored Home Assistant admission refused; original state retained") from None
    del os.environ['P0_HOME_OWNER']
    os.execve("/usr/local/bin/python3", ["/usr/local/bin/python3", "-m", "homeassistant", "--config", "/config"],
              {**os.environ, "HOME": "/config"})


if __name__ == "__main__":
    main()
