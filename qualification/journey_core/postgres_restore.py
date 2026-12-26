"""Private SSO restore witness: compare actual realm and gateway client records."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PROVIDER = 'provider.postgres'
CHECKS = ['cross-database-denial','transaction-commit','transaction-rollback','restored-records']
SQL = b'''BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SELECT r.id, c.id FROM public.realm AS r JOIN public.client AS c ON c.realm_id=r.id
WHERE r.name='p0v3' AND r.enabled AND c.client_id='p0v3-edge' AND c.enabled
AND EXISTS (SELECT FROM pg_roles WHERE rolname='keycloak' AND rolcanlogin AND NOT rolsuper
            AND has_database_privilege(rolname,current_database(),'CONNECT'));
ROLLBACK;
'''


def fingerprint(plan, report):
    data = json.loads(plan)
    if ([row for row in data['functional'] if row['id']==PROVIDER] != [dict(id=PROVIDER,client='provider',witnesses=CHECKS)] or
            report['planSha256']!=hashlib.sha256(plan).hexdigest() or
            any(report['checks'][key]!='passed' for key in ('availability.p0v3-vm-postgres',
                'availability.p0v3-vm-keycloak','postgres.temp-transaction'))):
        raise RuntimeError('missing PostgreSQL assessment')
    command = ['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1']
    from provider_guard import bound,procedure
    # Both boots run the identical read-only identity and denial contract.
    op=procedure(0,'initial')
    with op.step('identity'):
        read = subprocess.run([*command,'-U','postgres','-d','keycloak'],input=SQL,capture_output=True,timeout=bound(15),check=True)
        uuid = rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
        if not re.fullmatch(uuid+rb'\|'+uuid+b'\n',read.stdout):
            raise RuntimeError('missing or ambiguous identity records')
    # The graph allows the application role only on its own database. HBA
    # must reject this TLS connection *before* any password is requested.
    with op.step('cross-database-denial'):
        denied = subprocess.run([*command,'-U','keycloak','-d',
            'host=127.0.0.1 dbname=postgres sslmode=require connect_timeout=4','-c','SELECT 1'],
            input=b'',capture_output=True,timeout=bound(12))
        expected = b'FATAL:  no pg_hba.conf entry for host "127.0.0.1", user "keycloak", database "postgres", SSL encryption'
        if denied.returncode!=2 or denied.stdout or not denied.stderr.rstrip().endswith(expected):
            raise RuntimeError('missing cross-database denial')
    op.finish()
    return hashlib.sha256(read.stdout).hexdigest()


if __name__=='__main__':
    try:
        print(fingerprint(Path('/usr/share/p0/assurance.json').read_bytes(),json.loads(Path('/run/p0-ca.json').read_bytes())))
    except Exception:
        sys.exit(1)
