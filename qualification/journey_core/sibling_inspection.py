"""Disposable observer for the installed, credential-free Workplace enrollment.

The independent test issuer is outside Services. No enrollment or signing code
runs in the inspection client, and no retry is possible on the returning boot.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from uuid import UUID

from ca_custody import BOOT, GRANTS, PLAN, SITE, directory, encode, publish, read_grant, read_private
from journey_registry import unique
from lane_read import KEY, scope
from workplace_plan import INSPECTION, PRIVATE_POLICY, sibling_site

HERE=Path(__file__).resolve().parent
CLAIMS=SITE/'ca-claims'
PIN=CLAIMS/(KEY+'.actors')
RECEIPT=CLAIMS/(KEY+'.reads')
REPORT=Path('/run/p0-ca.json')
QUIET=dict(stdout=sp.DEVNULL,stderr=sp.DEVNULL,check=True)


def wait(operation):
    folder=Path(os.environ['CREDENTIALS_DIRECTORY'])
    first=operation==INSPECTION[0]
    keys=['p0-ca-sibling']
    if first:keys+=['p0-ca-disposable','p0-ca-disruptive','p0-commission-v1']
    if operation not in INSPECTION or not sibling_site(operation,{k:(folder/k).read_bytes() for k in keys}):
        raise PermissionError('wrong inspection rehearsal')
    deadline=time.monotonic()+(2200 if first else 740)
    while time.monotonic()<deadline:
        if not sp.run(['systemctl','is-active','--quiet','p0-appliance.service'],timeout=5).returncode:break
        if not sp.run(['systemctl','is-failed','--quiet','p0-site-prepare.service'],timeout=5).returncode:
            raise RuntimeError('site preparation failed')
        time.sleep(2)
    else:raise TimeoutError('inspection site unavailable')
    if (hashlib.sha256((SITE/'commission.policy').read_bytes()).hexdigest()!=PRIVATE_POLICY or
            os.path.lexists('/run/p0-ca-first-boot')!=first or os.path.lexists(GRANTS) or
            os.path.lexists(CLAIMS)==first):
        raise PermissionError('unexpected inspection site')
    if first and Path('/run/p0-ca-first-boot').read_bytes()!=(SITE/'site-id').read_bytes():
        raise PermissionError('not the original installation')
    scope()


def payload(name):
    raw=sp.check_output(['tar','-xOf','/dev/vdc',name],stderr=sp.DEVNULL,timeout=10)
    if not 0<len(raw)<=3072:raise PermissionError('unexpected credential size')
    return json.loads(raw,object_pairs_hook=unique)


def binding(lane):
    pin=payload('read-pin.json')
    if set(pin)!={'issuer','sub','uid','authority','hostKey'} or pin['uid']!=10000:
        raise PermissionError('wrong original identity')
    return {**scope(),**pin,'lane':lane}


def enroll(lane):
    record=binding(lane)
    sp.run([sys.executable,'-IB',HERE/'installed.py','--enroll',KEY],input=encode(record),timeout=45,**QUIET)
    directory(CLAIMS)
    if set(CLAIMS.iterdir())!={PIN} or read_grant(PIN)[0]!=encode(record):
        raise PermissionError('missing independent enrollment')


def check(report,record,body,start,until,boot):
    checks=report['checks']
    if (report['planSha256']!=record['planSha256'] or type(report['timestamp']) is not int or
            not start<=report['timestamp']<until or
            checks['workplace.local-link']!='passed' or checks[KEY]!='passed' or checks['workplace.lifecycle']!='blocked' or
            any(value=='passed' for key,value in checks.items() if key.startswith('workplace.') and
                key not in (KEY,'workplace.local-link'))):
        raise RuntimeError('wrong inspection coverage')
    row,=body['completions']
    challenge=row['assessment']
    try:
        parsed=UUID(challenge) if isinstance(challenge,str) else None
    except ValueError:
        parsed=None
    if (not parsed or parsed.version!=4 or str(parsed)!=challenge or challenge==boot or
            type(row['started']) is not int or type(row['completed']) is not int):
        raise RuntimeError('invalid inspection challenge or interval')
    intent=dict(record,started=row['started'],assessment=challenge,boot=boot)
    if (body!=dict(actorsSha256=hashlib.sha256(encode(record)).hexdigest(),completions=[row]) or
            set(row)!={'started','completed','boot','assessment','intentSha256'} or row['boot']!=boot or
            not report['timestamp']<=row['started']<=row['completed']<until or
            row['intentSha256']!=hashlib.sha256(encode(intent)).hexdigest()):
        raise RuntimeError('missing independent read witness')


def observe(stage):
    directory(CLAIMS)
    if set(CLAIMS.iterdir())!={PIN} or os.path.lexists(REPORT):raise PermissionError('not a fresh observation')
    raw,meta=read_grant(PIN);record=json.loads(raw,object_pairs_hook=unique)
    if raw!=encode(binding(record['lane'])):raise PermissionError('changed independent enrollment')
    data=payload('grant.json')
    if set(data)!={'key','certificate','until'} or type(data['until']) is not int:raise PermissionError('unexpected grant')
    # The host prepared one future 300-second slot. Only release the grant
    # within that slot. Never renew, wait through expiry or backdate a clock.
    until=data['until'];now=int(time.time());delay=until-290-now
    if delay>560:raise PermissionError('wrong certificate slot')
    if delay>0:time.sleep(delay)
    start=int(time.time())
    if not now<=start or not 180<until-start<=295 or os.path.lexists(REPORT):raise PermissionError('missed certificate slot')
    stage('launch')
    GRANTS.mkdir(mode=0o700);path=GRANTS/(KEY+'.json')
    grant=dict(data,binding=record)
    issued=publish(path,grant,0o400)
    sp.run(['systemctl','start','p0-ca.service'],timeout=480,**QUIET)
    stage('witness')
    current,identity=read_grant(PIN)
    if (not os.path.samestat(meta,identity) or current!=raw or set(CLAIMS.iterdir())!={PIN,RECEIPT} or
            set(GRANTS.iterdir())!={path} or os.path.lexists('/run/netns/p0-ca-read') or
            record['planSha256']!=hashlib.sha256(PLAN.read_bytes()).hexdigest()):
        raise PermissionError('unresolved inspection')
    stage('receipt')
    report=json.loads(read_private(REPORT,4<<20,mode=0o600)[0],object_pairs_hook=unique)
    raw=read_private(RECEIPT,65536)[0]
    body=json.loads(raw,object_pairs_hook=unique)
    if raw!=encode(body):raise RuntimeError('noncanonical inspection receipt')
    check(report,record,body,start,until,BOOT.read_text().strip())
    if body['completions'][0]['completed']>int(time.time()):raise RuntimeError('future inspection completion')
    runtime=read_private(REPORT.with_name('p0-ca-history.jsonl'),4<<20,mode=0o600)[0]
    if (not runtime.endswith(b'\n') or runtime.count(b'\n')!=1 or
            json.loads(runtime,object_pairs_hook=unique)!=report):
        raise RuntimeError('expected exactly one returning assessment')
    history=read_private(SITE/'ca-history.jsonl',4<<20,mode=0o600)[0]
    latest=json.loads(history.splitlines()[-1],object_pairs_hook=unique)
    if latest!=dict(report=report,bootSha256=hashlib.sha256(BOOT.read_bytes()).hexdigest(),
                    siteSha256=hashlib.sha256((SITE/'site-id').read_bytes()).hexdigest()):
        raise RuntimeError('missing current-boot history')
    stage('teardown')
    held,identity=read_grant(path)
    if not os.path.samestat(issued,identity) or held!=encode(grant):raise PermissionError('changed inspection grant')
    path.unlink();GRANTS.rmdir()
