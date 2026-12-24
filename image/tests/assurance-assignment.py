"""Disposable commissioning only. Create one direct synthetic read fixture."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time

CORE=Path('/opt/ca/qualification/journey_core')
sys.path.insert(0,str(CORE))
from installed import Local, install_site_trust, launch, matches_receipt, transport
import assignment_read as task
from ca_custody import GRANTS, SITE, publish, encode, read_private, digest
from uuid import UUID


PHASE='admission'


def issue(creds):
    global PHASE
    import forgejo_read as reader
    from forgejo_case import check
    record=reader.scope()
    PHASE='deployment'
    check('SELECT NOT EXISTS (SELECT FROM public.repository) AND NOT EXISTS (SELECT FROM public.access_token)')
    Path('/run/p0-ca-issue-once').mkdir(mode=0o700)
    PHASE='accounts'
    def admin(*args):
        return sp.run(['podman','exec','--user','1000','p0v3-vm-forgejo','/usr/local/bin/forgejo','--work-path','/data',
                       '--config','/etc/forgejo/app.ini','admin','user',*args],timeout=35,check=True,
                      stdin=sp.DEVNULL,capture_output=True,text=True).stdout
    for name in reader.NAMES:
        admin('create','--username',name,'--email',name+'@p0.invalid','--random-password','--must-change-password=false')
    def token(name,scopes):
        value=admin('generate-access-token','--username',name,'--token-name','ca-private','--scopes',scopes,'--raw').strip()
        assert re.fullmatch('[A-Za-z0-9_-]{32,128}',value)
        return value
    def ids(statement,count):
        out=sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
                    '-U','postgres','-d','forgejo'],capture_output=True,timeout=12,check=True,
                   input=('BEGIN READ ONLY; SET LOCAL search_path=pg_catalog; '+statement+'; ROLLBACK;').encode()).stdout
        assert re.fullmatch(rb'[1-9][0-9]*(?:\|[1-9][0-9]*)*\n',out) and len(out.split(b'|'))==count
        return list(map(int,out.split(b'|')))
    subjects=ids('''SELECT p.id,r.id,d.id FROM public."user" p,public."user" r,public."user" d
                    WHERE p.name='cafjpublisher' AND r.name='cafjreader' AND d.name='cafjdenied' ''',3)
    tag=secrets.token_hex(8)
    PHASE='handoff'
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        home=Path(tmp)
        (home/'publisher').write_text(tag+'\n'+token(reader.NAMES[0],'write:repository,write:issue,write:user')+'\n')
        shutil.copyfile(creds/'p0-ca-issue-create',home/'setup.py')
        shutil.copyfile(SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt',home/'edge-ca.pem')
        PHASE='creation'
        with transport(forgejo=True):
            result=launch([sys.executable,'-IB',home/'setup.py'],returning=True,env=dict(HOME=tmp,PW_SITE=tmp),timeout=120,
                          stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            if 40<=result.returncode<55:
                step,reason=divmod(result.returncode-40,5)
                PHASE=('repository','collaborator','issue')[step]+('unexpected','auth','denied','missing','invalid')[reason]
            result.check_returncode()
        PHASE='witness'
        repo,item=ids(f'''SELECT r.id,i.id FROM public.repository r JOIN public.issue i ON i.repo_id=r.id
                         WHERE r.name='ca-review-{tag}' AND i."index"=1''',2)
        assert matches_receipt(home/'created',f'{repo}:{item}\n'.encode(),uid=Local.client_uid(None))
    record.update(subjects=subjects,repository=repo,issue=item,tag=tag)
    grants={role:token(name,'read:issue,read:user') for role,name in zip(('reader','outsider'),reader.NAMES[1:],strict=True)}
    return reader,record,grants,reader.observe(record)


def credentials(home,*,creating):
    grants={}
    for role,user,kind in zip(task.ROLES,task.NAMES,('assignee','visitor'),strict=True):
        path=home/(role+'-native')
        sp.run(['/usr/libexec/p0/owner-access','chore-'+kind+'-native',path],check=True,timeout=10,capture_output=True)
        match=re.fullmatch('login='+user+'\ninitial-password=([a-f0-9]{64})\n',path.read_text())
        assert match
        grants[role]=dict(user=user,password=match[1])
        if not creating or role=='outsider':path.unlink()
    return grants


def witness(record,receipt,history,boot):
    # A public cut contains only hashes, never either grant or any task data.
    site=digest((record['site']+'\n').encode())
    boot_hash=digest((boot+'\n').encode())
    assert receipt['actorsSha256']==digest(encode(record))
    assert json.loads(history)['siteSha256']==site and json.loads(history)['bootSha256']==boot_hash
    return ' '.join((site,boot_hash,digest(encode(receipt)),digest(history)))


def restored(cut,report):
    global PHASE
    PHASE='witness'
    root=SITE/'ca-claims';pin=root/(task.KEY+'.actors');receipt=pin.with_suffix('.reads')
    assert set(root.iterdir())=={pin,receipt} and not os.path.lexists(GRANTS)
    assert not os.path.lexists(report) and not os.path.lexists('/run/p0-ca-history.jsonl')
    raw,_=read_private(pin,4096);record=json.loads(raw);assert raw==encode(record)
    raw,_=read_private(receipt,65536);body=json.loads(raw);assert raw==encode(body)
    first,=body['completions']
    history=(SITE/'ca-history.jsonl').read_bytes()
    assert len(history.splitlines())==1 and history.endswith(b'\n')
    assert cut==witness(record,body,history,first['boot'])
    assert first['boot']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    assert json.loads(history)['report']['checks'][task.KEY]=='passed'
    before=task.observe(record)
    PHASE='handoff'
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        grants=credentials(Path(tmp),creating=False)
    return assess('manual',report,task,record,grants,before,prior=([first],history))


def run(schedule):
    global PHASE
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    assert schedule in ('scheduled','manual') and not os.getuid() and not any(Path('/sys/class/net').glob('*/device'))
    assert (creds/'p0-ca-mode').read_bytes()==b'direct'
    journey=(creds/'p0-ca-journey').read_bytes()
    assert journey==(creds/'p0-ca-disruptive').read_bytes() and journey in (b'returning-assignment',b'returning-issue')
    report=Path('/run/p0-ca.json')
    cut=creds/'p0-ca-task-cut'
    if cut.exists():
        assert journey==b'returning-assignment' and schedule=='manual' and not (creds/'p0-ca-fence-observer').exists()
        if cut.read_bytes()!=b'prepare':
            assert not any(os.path.lexists(p) for p in (creds/'p0-ca-disposable',creds/'p0-commission-v1','/run/p0-ca-first-boot'))
            return restored(cut.read_text(),report)
    assert (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1'
    assert Path('/run/p0-ca-first-boot').read_bytes()==(SITE/'site-id').read_bytes()
    assert not any(os.path.lexists(p) for p in (GRANTS,SITE/'ca-claims',report))
    if journey==b'returning-issue':
        return assess(schedule,report,*issue(creds))
    assert not (creds/'p0-ca-issue-create').exists()
    record=task.scope()
    PHASE='deployment'
    before=task.deployment()
    PHASE='accounts'
    subjects=task.actors()
    assert task.sql('SELECT count(*) FROM public.chores')==b'0\n'
    title='P0 CA assignment '+secrets.token_hex(8)
    PHASE='handoff'
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        home=Path(tmp)
        grants=credentials(home,creating=True)
        (home/'title').write_text(title)
        shutil.copyfile(SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt',home/'edge-ca.pem')
        install_site_trust(home,('edge',))
        PHASE='creation'
        with transport(assignment=True,fresh=True):
            launch(['node',CORE/'assignment-client.cjs','commission'],env=dict(HOME=tmp,PW_SITE=tmp,
                PW_JOURNEY_SITE='scoped-arpa',PW_WEB_PORT='443'),timeout=300,
                check=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        PHASE='witness'
        row=task.sql("SELECT id,assigned_to,(extract(epoch FROM next_due_date)*1000)::bigint FROM public.chores WHERE name=:'title'",title=title)
        assert re.fullmatch(rb'[1-9][0-9]*\|[1-9][0-9]*\|[1-9][0-9]*\n',row)
        item,member,due=map(int,row.split(b'|'))
        assert member==subjects[0] and matches_receipt(home/'created',f'{item}:{member}:{due}'.encode(),uid=Local.client_uid(None))
    record.update(subjects=subjects,assignment=dict(id=item,title=title,dueMs=due))
    result=assess(schedule,report,task,record,grants,before)
    if cut.exists():return result


def assess(schedule,report,task,record,grants,before,*,prior=None):
    global PHASE
    previous,history=prior or ([],b'')
    if not prior:
        PHASE='enrollment'
        sp.run([sys.executable,'-IB',CORE/'installed.py','--enroll',task.KEY],input=encode(record),capture_output=True,check=True,timeout=50)
    pin=SITE/'ca-claims'/(task.KEY+'.actors')
    assert pin.read_bytes()==encode(record)
    GRANTS.mkdir(mode=0o700)
    start=int(time.time())
    grant=GRANTS/(task.KEY+'.json')
    publish(grant,dict(binding=record,until=start+3600,**grants),0o400)
    fingerprint=hashlib.sha256(grant.read_bytes()).digest()
    PHASE='service'
    diagnostics=Path('/run/p0-ca-fresh')
    if task.KEY=='forgejo.read-issue':
        diagnostics.mkdir(mode=0o700,exist_ok=True)
        (diagnostics/'issue-observer').touch(mode=0o400,exist_ok=False)
    if schedule=='manual':
        result=sp.run(['systemctl','start','p0-ca.service'],timeout=520)
        if task.KEY=='forgejo.read-issue':
            marker=diagnostics/(task.KEY+'.phase')
            if marker.is_file():
                step=marker.read_text()
                if step in ('plan','trust','transport','grant','launch','receipt','cleanup','readeridentity',
                            'readerrequest','readerresponse','outsideridentity','outsiderrequest','outsiderresponse'):
                    PHASE=step
            elif report.is_file():
                state=json.loads(report.read_bytes())['checks'][task.KEY]
                if state in ('blocked','passed','unavailable','unknown','failed'):PHASE=state
        result.check_returncode()
    else:
        deadline=time.monotonic()+1650
        while time.monotonic()<deadline:
            if report.exists() and sp.check_output(['systemctl','show','-P','ActiveState','p0-ca.service'],timeout=5)==b'inactive\n': break
            time.sleep(1)
        else: raise TimeoutError
    result=json.loads(report.read_bytes())
    assert result['timestamp']>=start and result['planSha256']==record['planSha256']
    other='forgejo.collaborate' if task.KEY=='forgejo.read-issue' else 'donetick.complete-task'
    assert result['checks'][task.KEY]=='passed' and result['checks'][other]=='blocked'
    assert result['checks']['postgres.temp-transaction']=='passed'
    database='donetick' if other=='donetick.complete-task' else 'forgejo'
    assert result['checks']['postgres.binding-'+database]=='passed'
    assert Path('/run/p0-ca-history.jsonl').read_bytes().splitlines()==[report.read_bytes()]
    durable=(SITE/'ca-history.jsonl').read_bytes()
    assert durable.startswith(history) and durable.endswith(b'\n')
    latest=durable[len(history):]
    assert len(latest.splitlines())==1 and json.loads(latest)['report']==result
    PHASE='recheck'
    assert list(GRANTS.iterdir())==[grant] and hashlib.sha256(grant.read_bytes()).digest()==fingerprint
    receipt=pin.with_suffix('.reads')
    assert set(pin.parent.iterdir())=={pin,receipt} and pin.read_bytes()==encode(record)
    meta=receipt.lstat()
    assert meta.st_mode==0o100400 and not meta.st_uid and meta.st_nlink==1 and 0<meta.st_size<=65536
    body=json.loads(receipt.read_bytes());row=body['completions'][-1]
    assert receipt.read_bytes()==encode(dict(actorsSha256=digest(pin.read_bytes()),completions=[*previous,row]))
    assert str(UUID(row['assessment'],version=4))==row['assessment']!=row['boot']
    if previous:
        assert previous[0]['assessment']!=row['assessment'] and previous[0]['completed']<=row['started']
    assert set(row)=={'started','completed','boot','assessment','intentSha256'}
    assert result['timestamp']<=row['started']<=row['completed']<start+3600
    assert row['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    intent=dict(record,started=row['started'],boot=row['boot'],assessment=row['assessment'])
    assert row['intentSha256']==hashlib.sha256(encode(intent)).hexdigest()
    assert task.observe(record)==before
    grant.unlink()
    GRANTS.rmdir()
    return witness(record,body,latest,row['boot'])


if __name__=='__main__':
    try:
        result=run(sys.argv[1])
        if result and (Path(os.environ['CREDENTIALS_DIRECTORY'])/'p0-ca-task-cut').exists():print(result)
    except Exception:
        print('P0_CA_ASSIGNMENT',PHASE,flush=True)
        sys.exit(1)
