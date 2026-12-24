"""Independent disposable-site witness for a one-shot installed guard permit."""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

KEY = 'crowdsec.native-decisions'
SITE = Path('/var/lib/p0')
RUN = Path('/run')
FRESH = RUN/'p0-ca-fresh'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def active():
    # No cscli, no access to the runtime credentials or UI. Independently see
    # the two live IDs in PostgreSQL before the first one expires.
    rows=sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
                 '-v','ON_ERROR_STOP=1','-U','postgres','-d','crowdsec'],check=True,
                input=b'''BEGIN READ ONLY;
SET LOCAL statement_timeout='4s';
SELECT id,value FROM public.decisions WHERE "until">CURRENT_TIMESTAMP ORDER BY value LIMIT 3;
ROLLBACK;
''',timeout=10,capture_output=True).stdout
    return rows.splitlines()


def observe(schedule):
    assert schedule in ('manual','scheduled') and not os.getuid() and not any(Path('/sys/class/net').glob('*/device'))
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    assert (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1'
    assert (creds/'p0-ca-journey').read_bytes()==b'returning-decisions' and (creds/'p0-ca-mode').read_bytes()==b'direct'
    site=(SITE/'site-id').read_bytes()
    assert site==(RUN/'p0-ca-first-boot').read_bytes()==(RUN/'p0-ca-site').read_bytes()
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
    plan=Path('/usr/share/p0/assurance.json').read_bytes()
    expected={'p0v3-vm-guard','p0v3-vm-postgres'}
    assert {unit['name'] for unit in json.loads(plan)['units']}==expected
    assert [row['id'] for row in json.loads(plan)['functional'] if row.get('auth')=='direct']==[KEY]
    report=RUN/'p0-ca.json'
    assert not os.path.lexists(report) and not os.path.lexists(SITE/'ca-claims') and not active()
    FRESH.mkdir(mode=0o700)
    (FRESH/'decisions').touch(exist_ok=False)
    grants=RUN/'p0-ca-grants'
    grants.mkdir(mode=0o700)
    start=int(time.time())
    raw=json.dumps(dict(journey=KEY,site=site.decode().strip(),boot=boot.decode().strip(),planSha256=digest(plan),
                        operation='synthetic-decisions-once',previous='initial',until=start+3600)).encode()
    with os.fdopen(os.open(grants/(KEY+'.json'),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400),'wb') as out:
        out.write(raw)
    if schedule=='manual':
        sp.run(['systemctl','--no-block','start','p0-ca.service'],check=True,timeout=10)
    deadline=time.monotonic()+(1800 if schedule=='scheduled' else 540)
    found=intent=None
    claims=SITE/'ca-claims'
    while time.monotonic()<deadline:
        if report.exists():
            state=sp.check_output(['systemctl','show','-P','ActiveState','p0-ca.service'],timeout=5)
            if state==b'inactive\n':break
        if found is None and (grants/(KEY+'.inflight')).is_file():
            rows=active()
            if len(rows)==2:
                claim=claims/(KEY+'.inflight')
                meta=claim.lstat()
                assert meta.st_uid==0 and meta.st_mode==0o100600 and meta.st_nlink==1
                intent=claim.read_bytes()
                started=json.loads(intent)['started']
                permit=json.loads(raw);until=permit.pop('until')
                assert start<=started<=time.time()<until
                expected_intent=dict(permit,started=started,permitSha256=digest(raw))
                assert intent==json.dumps(expected_intent,sort_keys=True).encode()+b'\n'
                assert (grants/(KEY+'.inflight')).read_bytes()==raw
                found=rows
        time.sleep(1)
    else:raise TimeoutError
    assert found and intent and not active() and not list(grants.iterdir())
    receipt=claims/(KEY+'.last')
    assert list(claims.iterdir())==[receipt]
    meta=receipt.lstat()
    assert meta.st_uid==0 and meta.st_mode==0o100400 and meta.st_nlink==1
    row=json.loads(receipt.read_bytes())
    assert found==[f"{row['expired']}|192.0.2.81".encode(),f"{row['removed']}|198.51.100.82".encode()]
    assert row['removed']!=row['expired'] and row['denied'] in (401,403) and start<=row['completed']<=time.time()
    assert row['site']==site.decode().strip() and row['journey']==KEY and row['permitSha256']==digest(raw)
    assert row['actor']=='p0-local-agent' and row['older']==[]
    assert row['intentSha256']==digest(intent) and started<=row['completed']<until and 'reconciled' not in row
    assert type(row['elapsed']) is int and row['elapsed']==row['completed']-started
    assert row['boot']==boot.decode().strip() and row['planSha256']==digest(plan)
    result=json.loads(report.read_bytes())
    assert result['timestamp']>=start and result['planSha256']==digest(plan)
    checks={KEY:'passed','provider.postgres':'blocked','postgres.temp-transaction':'passed','postgres.binding-crowdsec':'passed'}
    checks.update({'availability.'+name:'passed' for name in expected})
    assert result['checks']==checks
    assert (RUN/'p0-ca-history.jsonl').read_bytes().splitlines()==[report.read_bytes()]
    archived=(SITE/'ca-history.jsonl').read_bytes().splitlines()
    assert len(archived)==1 and json.loads(archived[0])==dict(siteSha256=digest(site),bootSha256=digest(boot),report=result)
    grants.rmdir()


if __name__=='__main__':
    try:
        observe(sys.argv[1])
    except Exception:
        phase=FRESH/(KEY+'.phase')
        name=phase.read_text() if phase.is_file() else 'observer'
        if name in ('plan','isolation','settings','agent','database','claim','lifecycle','recheck','completion','observer'):
            print('P0_CA_DECISION',name,flush=True)
        sys.exit(1)
