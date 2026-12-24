"""One owner-authorized direct guard exercise, with a durable no-replay fence."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time
from uuid import UUID

from ca_custody import (SITE, PREPARED, PLAN, GRANTS, check_intent, consume, directory, encode, publish,
                        read_grant, read_private, site_id, sync, unchanged_file)
import cache_read
from cache_read import NETWORK
from journey_registry import JOURNEYS, unique

KEY = 'crowdsec.native-decisions'
CONTRACT = dict(id=KEY,client='native',auth='direct',effects=['ban','remove'],labels=[],
                witnesses=['native-decisions','expiry','removed'])
BOOT = Path('/proc/sys/kernel/random/boot_id')
IMAGES = Path('/usr/share/p0/images.tsv')
GUARD = 'p0v3-vm-guard'
OPERATION = 'synthetic-decisions-once'
NETWORKS = {NETWORK+'guard-data', NETWORK+'crowdsec-pg'}
# The reviewed, synthetic-log-only LAPI uses private PostgreSQL, no CAPI,
# notifications or enforcement, and flushes history at 7 days / 5000 items.
PINS = {'crowdsec.yaml':'f3b724d3f8d3c71d816aced26ffa8fa64dd67943d88519bf53d0fb273ff730ba',
        'acquis.yaml':'a6d42f7641b8378119d667448121f2fed86b0da3bb2a8e23dac02477fd72b162',
        'profiles.yaml':'cbad2943442252edcec3628956a4e2ef7688e0f6c80e5ba94acaa8d76397397b'}
CLEAR = b"""BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT NOT EXISTS (SELECT FROM public.bouncers)
 AND (SELECT count(*) FROM public.machines)=1
 AND NOT EXISTS (SELECT FROM public.decisions WHERE "until" > CURRENT_TIMESTAMP);
ROLLBACK;
"""
# Check the agent's endpoint in place. Neither the file nor the agent password
# may leave the guard. Do not accept a second endpoint or client certificate.
LOCAL = r'''test ! -L /data/local-api.yaml
test -f /data/local-api.yaml
test "$(stat -c '%u:%a:%h' /data/local-api.yaml)" = 1000:600:1
test ! -L /synthetic-logs/http.log
test -f /synthetic-logs/http.log
test ! -s /synthetic-logs/http.log
awk '
 /^url: https:\/\/guard:8443\/?$/ {url++;next}
 /^login: p0-local-agent$/ {login++;next}
 /^ca_cert_path: \/run\/secrets\/ca.pem$/ {ca++;next}
 /^password: [A-Za-z0-9+_\/=.-]+$/ {pw++;next}
 /^$/ {next}
 {bad++}
 END {exit !(url==1 && login==1 && ca==1 && pw==1 && !bad)}' /data/local-api.yaml
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scope():
    raw=PLAN.read_bytes()
    plan=json.loads(raw,object_pairs_hook=unique)
    # Deliberately not the SSO console or a guard shared with applications.
    if (plan['schema']!=1 or [r for r in plan['functional'] if r['id']!='provider.postgres']!=[CONTRACT] or
            sorted(u['name'] for u in plan['units'])!=[GUARD,'p0v3-vm-postgres']):
        raise PermissionError('dedicated direct guard required')
    boot=BOOT.read_text().strip()
    if str(UUID(boot))!=boot:
        raise PermissionError('invalid boot')
    return dict(journey=KEY,site=site_id(SITE,PREPARED),planSha256=digest(raw),boot=boot,operation=OPERATION)


def clear(phase=lambda _:None):
    # Bound and inspect only metadata, not environment values or agent keys.
    cid=cache_read.private_container(IMAGES,'crowdsec.oci',GUARD,NETWORKS)
    if cache_read.query('inspect','--type','container','--format','{{.Path}} {{json .Args}}',cid)!=b'/usr/local/bin/crowdsec ["-c","/run/secrets/crowdsec.yaml"]\n':
        raise PermissionError('unexpected guard command')
    phase('settings')
    for name,pin in PINS.items():
        path='/run/secrets/'+name
        if cache_read.query('exec','--user','1000',cid,'sha256sum',path)!=f'{pin}  {path}\n'.encode():
            raise PermissionError('guard configuration changed')
    phase('agent')
    cache_read.query('exec','--user','1000',cid,'/bin/sh','-ec',LOCAL)
    phase('database')
    result=sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
                   '-v','ON_ERROR_STOP=1','-U','postgres','-d','crowdsec'],
                  input=CLEAR,capture_output=True,timeout=12,check=True)
    if result.stdout!=b't\n':
        raise PermissionError('guard has enforcement, other agents or active decisions')
    return cid


# The installed console is a separate manual operation. A direct permit or
# browser enrollment must never authorize it. No permit issuer lives in CA.
from contextlib import contextmanager
import ca_custody as custody
import gateway_grants
import manual_case


class Console:
    KEY='crowdsec.decide-address'
    OP='synthetic-console-once'
    CAST={'owner':'guardoperator','outsider':'guarddenied'}
    TARGETS={'192.0.2.81':'18s','198.51.100.82':'30m'}

    @classmethod
    def scope(cls):
        from fresh import resolve
        raw=PLAN.read_bytes();row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==cls.KEY]
        case,spec=resolve(row,True)
        if (row['auth']!='sso' or case!=('crowdsec','web') or spec.suite!='crowdsec' or spec.settings or
                os.path.lexists('/usr/share/p0/domain.json') or any(Path('/sys/class/net').glob('*/device'))):
            raise PermissionError('private guard console required')
        users=json.loads((SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
        subjects=[]
        for name,role in zip(cls.CAST.values(),('operator','denied'),strict=True):
            original=sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,'op-guard-'+role],
                                     text=True,stderr=sp.DEVNULL,timeout=10)
            actor,=[u for u in users if u['username']==name]
            if (name!=original or actor['enabled'] is not True or actor['groups']!=(['/operators'] if role=='operator' else []) or
                    str(UUID(actor['id']))!=actor['id'] or actor['id'] in subjects):raise PermissionError('wrong guard actors')
            subjects.append(actor['id'])
        return dict(journey=cls.KEY,site=site_id(SITE,PREPARED),planSha256=digest(raw),subjects=subjects,
                    guard=clear(),console=cache_read.private_container(IMAGES,'crowdsec.oci',GUARD+'-decisions',{NETWORK+'guard-data'}))

    @classmethod
    def observe(cls,record):
        if record!=cls.scope():raise PermissionError('guard installation changed')
        gateway_grants.verify_subjects(list(cls.CAST.values()),record['subjects'],['operators',''])
        return digest(encode(record))

    @classmethod
    def enroll(cls,record):
        custody.register(SITE,GRANTS,cls.KEY,record,lambda:cls.observe(record))

    @classmethod
    def admit(cls,raw):return manual_case.admit(raw,cls.KEY,cls.CAST,cls.OP)

    @classmethod
    def permission(cls,record,grant,raw,now):
        expected=dict(binding=record,boot=grant['boot'],operation=cls.OP,targets=cls.TARGETS,until=grant['until'])
        if (raw!=encode(expected) or grant['binding']!=record or record['journey']!=cls.KEY or
                grant['operation']!=cls.OP or grant['boot']!=BOOT.read_text().strip() or
                type(grant['until']) is not int or not now+600<grant['until']<=now+3600):
            raise PermissionError('independent console permit required')

    @classmethod
    def active(cls,record):
        sql=b'''BEGIN READ ONLY; SET LOCAL statement_timeout='3s';
            SELECT id,value,EXTRACT(EPOCH FROM ("until"-CURRENT_TIMESTAMP))::int
            FROM public.decisions WHERE "until">CURRENT_TIMESTAMP AND type='ban' AND lower(scope)='ip'
                AND scenario=:'scenario' ORDER BY value LIMIT 3; ROLLBACK;'''
        out=sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
                    '-U','postgres','-d','crowdsec','-v','scenario=p0-operator-'+str(UUID(record['subjects'][0]))],
                   input=sql,timeout=6,capture_output=True,check=True).stdout
        return [line.split('|') for line in out.decode('ascii').splitlines()]

    @classmethod
    @contextmanager
    def operation(cls,assessment,home,uid):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from fresh import matches_receipt
        path=GRANTS/(cls.KEY+'.permit');raw,meta=read_grant(path)
        login=read_grant(GRANTS/(cls.KEY+'.json'))[0];grant=json.loads(login,object_pairs_hook=unique)
        cls.permission(cls.admit(login),grant,raw,int(time.time()))
        def unchanged():
            latest,current=read_grant(path)
            if latest!=raw or not unchanged_file(meta,current):raise PermissionError('changed guard permit')
        def unused(record,tag):
            # Deliberately stricter than cooldown: a synthetic enrollment can
            # never spend a second permit, even after an hour or a new boot.
            if (any((SITE/'ca-claims').glob(KEY+'.*')) or os.path.lexists(SITE/'ca-claims'/(cls.KEY+'.reads'))):
                raise PermissionError('previous guard activity')
            cls.permission(record,grant,raw,int(time.time()))
            unchanged()
        with manual_case.tagged(cls.KEY,assessment,cls.admit,cls.observe,unused) as (data,record,tag):
            done=Event()
            def witness():
                ids=[];deadline=time.monotonic()+340
                for label in ('active','expired'):
                    marker=home/('guard-'+label)
                    while not os.path.lexists(marker):
                        if done.wait(.15) or time.monotonic()>=deadline:raise TimeoutError('guard witness missing')
                    rows=cls.active(record)
                    if label=='active':
                        short,long=rows;ids=[short[0],long[0]]
                        if ([short[1],long[1]]!=list(cls.TARGETS) or len(set(ids))!=2 or
                                not all(re.fullmatch('[1-9][0-9]{0,18}',v) for v in ids) or
                                not 0<int(short[2])<=19 or not 1700<int(long[2])<=1801):raise PermissionError('wrong bans')
                        expiry=time.monotonic()+int(short[2])-1
                    elif (time.monotonic()<expiry or len(rows)!=1 or rows[0][:2]!=long[:2] or not 0<int(rows[0][2])<=int(long[2])):
                        raise PermissionError('wrong guard expiry')
                    if not matches_receipt(marker,('\n'.join(ids)+'\n').encode(),uid=uid):raise PermissionError('decision mismatch')
                    marker.unlink()
                return True
            with ThreadPoolExecutor(max_workers=1) as pool:
                result=pool.submit(witness)
                try:yield data
                finally:done.set()
                result.result();unchanged()


def exercise(seconds,cid=None):
    cmd=[sys.executable,'-IB',JOURNEYS/'crowdsec/guest.py']
    if cid is not None: cmd+=['--pinned',cid]
    raw=sp.check_output(cmd,timeout=seconds,stderr=sp.DEVNULL)
    match=re.fullmatch(rb'P0-DECISION passed ([1-9][0-9]{0,18}) ([1-9][0-9]{0,18}) (401|403)\n',raw)
    if not match or match[1]==match[2]:
        raise RuntimeError('missing independent guard witness')
    return dict(expired=int(match[1]),removed=int(match[2]),denied=int(match[3]))


# One hour minimum between operations: 168 completions cover the guard's
# seven-day native history. A separate bound never enlarges a grant or intent.
WINDOW=168
RECEIPT_LIMIT=96*1024


def validate_window(rows,site):
    if not isinstance(rows,list) or not 0<len(rows)<=WINDOW+1:
        raise PermissionError('invalid decision window')
    ids=set();permits=set();prior=None
    fields={'site','journey','permitSha256','completed','expired','removed','denied'}
    for row in rows:
        # Keep an original v1 completion through its retention period without
        # inventing a boot, plan or actor that was not captured by that version.
        legacy=prior is None and isinstance(row,dict) and set(row)==fields
        attributed=fields|{'actor','boot','planSha256'}
        bound=attributed|{'intentSha256'}
        timed=bound|{'elapsed'}
        if (not isinstance(row,dict) or (not legacy and (set(row) not in (attributed,bound,bound|{'reconciled'},timed,timed|{'reconciled'}) or
                ('intentSha256' in row and not re.fullmatch('[0-9a-f]{64}',row['intentSha256'])) or
                row['actor']!='p0-local-agent' or str(UUID(row['boot']))!=row['boot'] or
                not re.fullmatch('[0-9a-f]{64}',row['planSha256']))) or
                row['site']!=site or row['journey']!=KEY or not re.fullmatch('[0-9a-f]{64}',row['permitSha256']) or
                any(type(row[k]) is not int or not 0<row[k]<2**63 for k in ('completed','expired','removed','denied')) or
                ('elapsed' in row and (type(row['elapsed']) is not int or not 0<=row['elapsed']<min(row['completed'],7200))) or
                ('reconciled' in row and (type(row['reconciled']) is not int or not row['completed']<=row['reconciled']<2**63)) or
                row['denied'] not in (401,403) or row['expired']==row['removed'] or
                ids.intersection((row['expired'],row['removed'])) or row['permitSha256'] in permits or
                (prior is not None and row['completed']-prior<3600)):
            raise PermissionError('untrusted guard decision association')
        ids.update((row['expired'],row['removed']))
        permits.add(row['permitSha256'])
        prior=row['completed']


def window(raw,site):
    row=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(row,dict) or encode(row)!=raw:
        raise PermissionError('invalid guard receipt encoding')
    older=row.pop('older',[])
    if not isinstance(older,list) or len(older)>=WINDOW:
        raise PermissionError('oversized guard history')
    rows=[*older,row]
    validate_window(rows,site)
    return rows


def history(path,expected,now):
    if not os.path.lexists(path):return 'initial',[]
    raw,_=read_private(path,RECEIPT_LIMIT)
    rows=window(raw,expected['site'])
    if now-rows[-1]['completed']<3600 or now<rows[-1].get('reconciled',0):
        raise PermissionError('recent guard decision receipt')
    return digest(raw),rows


def complete(rows,expected,permit,end,witness,*,intent):
    if set(witness)!={'expired','removed','denied'}:raise PermissionError('invalid guard witness')
    row=dict(site=expected['site'],journey=KEY,actor='p0-local-agent',boot=expected['boot'],
             planSha256=expected['planSha256'],permitSha256=permit,completed=end,
             elapsed=end-intent['started'],intentSha256=digest(encode(intent)),**witness)
    validate_window([*rows,row],expected['site'])
    # Only proven inactive pairs reach this point. Never delete a native row
    # by name or IP: the separately pinned synthetic guard owns alert expiry.
    return dict(row,older=rows[-(WINDOW-1):])


def admit(raw,expected,prior,now):
    grant=json.loads(raw,object_pairs_hook=unique)
    until=grant.get('until')
    if (type(until) is not int or not now+600<until<=now+7200 or
            grant!=dict(expected,previous=prior,until=until)):
        raise PermissionError('invalid guard decision permit')
    return until


def check_receipt(path,identity,record,*,renamed=False):
    raw,meta=read_private(path,RECEIPT_LIMIT)
    if not unchanged_file(identity,meta,relinked=renamed) or raw!=encode(record):
        raise PermissionError('guard receipt changed during publication')
    return meta


def reconcile(raw):
    """Owner-only finalization after durable commit, never recovery by replay.

    Uncertain actions, unpublished .pending records and old receipts without
    an intent digest still require independent investigation. No cscli calls,
    new grants or successful assessment are produced by this operation.
    """
    expected=scope()
    claims=SITE/'ca-claims'
    directory(claims);directory(GRANTS)
    claim,last,pending=(claims/(KEY+suffix) for suffix in ('.inflight','.last','.pending'))
    path,hold=(GRANTS/(KEY+suffix) for suffix in ('.json','.inflight'))
    intent_bytes,fence=read_private(claim,4096,mode=0o600)
    intent=json.loads(intent_bytes,object_pairs_hook=unique)
    receipt,original=read_private(last,RECEIPT_LIMIT)
    rows=window(receipt,expected['site'])
    row=rows[-1]
    now=int(time.time())
    if (row.get('intentSha256')!=digest(intent_bytes) or row['planSha256']!=expected['planSha256'] or
            intent_bytes!=encode(intent) or intent!=dict(expected,boot=row['boot'],started=intent['started'],
                previous=intent['previous'],permitSha256=row['permitSha256']) or
            not re.fullmatch('initial|[0-9a-f]{64}',intent['previous']) or type(intent['started']) is not int or
            ('elapsed' in row and row['completed']-row['elapsed']!=intent['started']) or
            not 0<intent['started']<=row['completed']<=row.get('reconciled',now)<=now):
        raise PermissionError('no matching committed guard operation')
    approval=json.loads(raw,object_pairs_hook=unique)
    until=approval['until']
    if (type(until) is not int or not now<until<=now+300 or approval!=dict(expected,
            operation='finish-committed-guard',intentSha256=digest(intent_bytes),receiptSha256=digest(receipt),until=until)):
        raise PermissionError('wrong reconciliation authority')
    def unchanged(*,staged=False):
        check_intent(claim,fence,intent)
        current,meta=read_private(last,RECEIPT_LIMIT)
        if (not unchanged_file(original,meta) or current!=receipt or os.path.lexists(path) or
                os.path.lexists(pending)!=staged or scope()!=expected or not now<=int(time.time())<until):
            raise PermissionError('guard state changed during finalization')
        if not os.path.lexists(hold):return None
        consumed,held=read_grant(hold)
        if digest(consumed)!=row['permitSha256']:raise PermissionError('unrelated held grant')
        return held.st_dev,held.st_ino,held.st_ctime_ns,held.st_mtime_ns
    held=unchanged()
    clear()  # Verify the dedicated deployment and absence of any active decision.
    if unchanged()!=held:raise PermissionError('consumed permit changed')
    if 'reconciled' not in row:
        # Retain the original completion and association in the bounded window.
        # A crash after this rename still needs fresh approval over the new bytes.
        updated=dict(row,older=rows[:-1],reconciled=now)
        staged=publish(pending,updated,0o400,limit=RECEIPT_LIMIT)
        if unchanged(staged=True)!=held:raise PermissionError('consumed permit changed')
        check_receipt(pending,staged,updated)
        pending.replace(last)
        sync(claims)
        original=check_receipt(last,staged,updated,renamed=True)
        receipt=encode(updated)
    if unchanged()!=held:raise PermissionError('consumed permit changed')
    if held is not None:hold.unlink()
    if unchanged() is not None:raise PermissionError('unexpected held grant')
    claim.unlink()
    sync(claims)


def run(phase=lambda _:None):
    # CA's ordinary assessment lock is held by the caller. O_EXCL provides
    # a separate crash fence, including after a fresh grant or a new boot.
    expected=scope()
    directory(GRANTS)
    claims=SITE/'ca-claims'
    claims.mkdir(mode=0o700,exist_ok=True)
    directory(claims)
    path,hold=(GRANTS/(KEY+suffix) for suffix in ('.json','.inflight'))
    claim,last,pending=(claims/(KEY+suffix) for suffix in ('.inflight','.last','.pending'))
    if any(os.path.lexists(p) for p in (claim,hold,pending)):
        raise PermissionError('unresolved guard decision')
    raw,meta=read_grant(path)
    now=int(time.time())
    previous=last.lstat() if os.path.lexists(last) else None
    prior,rows=history(last,expected,now)
    def same_history(at):
        if previous is None:return prior=='initial' and not os.path.lexists(last)
        return history(last,expected,at)==(prior,rows) and unchanged_file(previous,last.lstat())
    until=admit(raw,expected,prior,now)
    phase('isolation')
    cid=clear(phase)
    if not now<=int(time.time())<until-420:
        raise PermissionError('insufficient remaining authorization')
    phase('claim')
    permit=digest(raw)
    intent=dict(expected,previous=prior,permitSha256=permit,started=now)
    fence=publish(claim,intent,0o600)
    consume(path,hold,meta)
    check_intent(claim,fence,intent)
    held,identity=read_grant(hold)
    if (not unchanged_file(meta,identity,relinked=True) or held!=raw or os.path.lexists(path) or os.path.lexists(pending) or
            not same_history(int(time.time())) or scope()!=expected or
            not now<=int(time.time())<until-420):
        raise PermissionError('changed guard permit, scope or prior receipt')
    phase('lifecycle')
    witness=exercise(360,cid)
    phase('recheck')
    # Never repeat, including when only readback, cleanup or publication failed.
    if clear()!=cid or scope()!=expected:
        raise RuntimeError('guard changed during exercise')
    check_intent(claim,fence,intent)
    returned,current=read_grant(hold)
    end=int(time.time())
    if (not now<=end<until or not unchanged_file(identity,current) or returned!=raw or os.path.lexists(path) or
            not same_history(end)):
        raise PermissionError('guard authorization changed')
    phase('completion')
    record=complete(rows,expected,permit,end,witness,intent=intent)
    staged=publish(pending,record,0o400,limit=RECEIPT_LIMIT)
    def confirm(*,committed,consumed):
        check_intent(claim,fence,intent)
        if os.path.lexists(path) or scope()!=expected or not end<=int(time.time())<until:
            raise PermissionError('guard authorization changed during publication')
        if consumed:
            if os.path.lexists(hold):raise PermissionError('unexpected guard permit')
        else:
            held,active=read_grant(hold)
            if not unchanged_file(identity,active) or held!=raw:raise PermissionError('guard permit replaced')
        if committed:
            if os.path.lexists(pending):raise PermissionError('unexpected pending receipt')
        elif not same_history(end):
            raise PermissionError('guard history changed before publication')
        check_receipt(last if committed else pending,staged,record)
    confirm(committed=False,consumed=False)
    pending.replace(last)
    sync(claims)
    staged=check_receipt(last,staged,record,renamed=True)
    confirm(committed=True,consumed=False)
    hold.unlink()
    confirm(committed=True,consumed=True)
    claim.unlink()
    sync(claims)
