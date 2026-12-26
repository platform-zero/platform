"""Disposable OnlyOffice site: exercise the deployed MariaDB through the real ledger."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys

HERE = Path(__file__).resolve().parent
CHECKS = ['cross-schema-denial','transaction-commit','transaction-rollback','restored-records']
PROVIDER = 'provider.mariadb'
# Independently frozen 64-operation component witness (32 pending, 32 done).
PIN = 'e4b467e286947387dc462a5614d770464f6cda52a9fe0796d494106281267535'


def ledger_source():
    # Share the exact isolated integrity rehearsal's ledger program, never its
    # orchestration, bootstrap authority or interruption signal.
    text = (HERE.parent/'integrity/component_guest.sh').read_text()
    _,body = text.split("<<'LEDGER'")
    source,_ = body.split('\n',1)[1].split('\nLEDGER\n')
    compile(source,'ledger','exec')
    return source.encode()


def fingerprint(plan,report,phase,*,integrated=False):
    rows = json.loads(plan)['functional']
    if integrated:
        from fresh import resolve
        office,=[r for r in rows if r['id']=='onlyoffice.coedit']
        if (integrated is not True or office.get('auth')!='sso' or resolve(office,True)[0]!=('onlyoffice','web') or
                not any(r['id']=='seafile.share-revoke' and r.get('auth')=='sso' for r in rows)):
            raise PermissionError('wrong integrated Office deployment')
    if (phase not in ('initial','returning') or
            report['planSha256']!=hashlib.sha256(plan).hexdigest() or
            [r for r in rows if r['id']==PROVIDER]!=[dict(id=PROVIDER,client='provider',witnesses=CHECKS)] or
            (not integrated and not any(r['id']=='onlyoffice.coedit' and r.get('auth')=='direct' for r in rows)) or
            any(report['checks'].get('availability.p0v3-vm-'+unit)!='passed' for unit in ('mariadb','seafile-backend'))):
        raise PermissionError('wrong Office deployment')
    import provider_guard as guard
    source = ledger_source()
    op=guard.procedure(1,phase)
    for action in op.names:
        with op.step(action):
            result = sp.run(['podman','exec','-i','p0v3-vm-seafile-backend','python3','-IB','-',action],
                            input=source,capture_output=True,timeout=guard.bound(120),check=True)
            if result.stdout!=(PIN+'\n').encode():
                raise RuntimeError('unexpected ledger witness')
        if integrated:guard.publish(1,1 if action=='ca-seed' or phase=='returning' else 2)
    op.finish()
    return PIN


def database_cut(phase):
    """One isolated development cut. Never dispatch this from the ordinary timer."""
    import postgres_restore as pg,opensearch_restore as search
    providers=(pg.PROVIDER,PROVIDER,search.PROVIDER)
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    site=Path('/var/lib/p0');first=Path('/run/p0-ca-first-boot')
    if (os.getuid() or phase not in ('initial','returning') or any(Path('/sys/class/net').glob('*/device')) or
            os.path.lexists('/usr/share/p0/domain.json') or os.path.lexists(site/'ca-claims') or
            (creds/'p0-ca-disruptive').read_bytes()!=(':'.join((phase,*providers))).encode()):
        raise PermissionError('isolated database rehearsal required')
    if phase=='initial':
        if ((creds/'p0-ca-disposable').read_bytes()!=b'fresh-v1' or first.read_bytes()!=(site/'site-id').read_bytes() or
                (creds/'p0-commission-v1').read_bytes()!=(site/'commission.policy').read_bytes()):
            raise PermissionError('fresh database commission required')
    elif any(os.path.lexists(p) for p in (first,creds/'p0-ca-disposable',creds/'p0-commission-v1')):
        raise PermissionError('recovered disk only')
    with open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=Path('/usr/share/p0/assurance.json').read_bytes()
        report=json.loads(Path('/run/p0-ca.json').read_bytes())
        intent=site/'ca-database-cut';body=hashlib.sha256(plan+(site/'site-id').read_bytes()).hexdigest()
        if phase=='initial':
            with intent.open('x') as output:
                output.write(body);output.flush();os.fsync(output.fileno())
            os.sync()
        elif intent.is_symlink() or intent.read_text()!=body:raise PermissionError('missing original database cut')
        import provider_guard as guard
        pins={pg.PROVIDER:pg.fingerprint(plan,report)}
        guard.publish(0,1)
        pins[PROVIDER]=fingerprint(plan,report,phase,integrated=True)
        pins[search.PROVIDER]=search.fingerprint(plan,report,phase)
        guard.publish(2,1)
        return pins


def controlled(phase,provider,observe):
    if provider not in (PROVIDER,'provider.opensearch','provider.openbao') or phase not in ('initial','returning'):
        raise PermissionError('unexpected recovery contract')
    if os.getuid() or any(Path('/sys/class/net').glob('*/device')) or Path('/usr/share/p0/domain.json').exists():
        raise PermissionError('isolated Services only')
    with open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if phase=='initial':
            creds = Path(os.environ['CREDENTIALS_DIRECTORY'])
            if ((creds/'p0-ca-disposable').read_bytes()!=b'fresh-v1' or
                    (creds/'p0-ca-disruptive').read_bytes()!=provider.encode() or
                    (creds/'p0-ca-journey').read_bytes()!=provider.encode() or
                    Path('/run/p0-ca-first-boot').read_bytes()!=Path('/var/lib/p0/site-id').read_bytes()):
                raise PermissionError('no disposable recovery commission')
            Path('/run/p0-ca-fresh').mkdir(mode=0o700)
        elif os.path.lexists('/run/p0-ca-first-boot'):
            raise PermissionError('not a recovered installation')
        return observe(Path('/usr/share/p0/assurance.json').read_bytes(),
                           json.loads(Path('/run/p0-ca.json').read_bytes()),phase)


def main(phase):
    return controlled(phase,PROVIDER,fingerprint)


if __name__=='__main__':
    try:
        print(main(sys.argv[1]))
    except Exception:
        sys.exit(1)
