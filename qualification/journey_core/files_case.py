"""Manual Files and Office operations, each with its own native roster and one library."""
from contextlib import contextmanager
import json
import os
import re
import subprocess as sp
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
import manual_case
from journey_registry import unique

FILES='seafile.share-revoke'
OFFICE='onlyoffice.coedit'
PHONE='seafile.phone-transfer'

# The client cannot supply an account, filename, or repository ID to this
# witness. Export only IDs, never library names or arbitrary directory entries.
PROBE=r'''
import json,sys,stat
from seaserv import ccnet_api as users,seafile_api as files
names,title,expected,commissioned=json.loads(sys.argv[1]);actors=[];result=None;defaults=[]
for name in names:
    email=name+'@p0.home.arpa';u=users.get_emailuser(email)
    assert u.email==email and u.is_staff==0 and u.is_active==1
    actors.append(u.id)
    repos=files.get_owned_repo_list(email,True,0,3)
    if commissioned:
        # Seahub's first authenticated home view creates a personal library.
        personal,=[repo for repo in repos if repo.name=='My Library']
        pid=personal.id
        assert files.get_repo_owner(pid)==email
        assert files.list_repo_shared_to(email,pid)==[] and not files.repo_has_been_shared(pid,True)
        defaults.append([pid,files.get_repo(pid).head_cmmt_id])
        repos=[repo for repo in repos if repo.id!=pid]
    if title is None or name!=names[0]:
        assert repos==[]
        continue
    groups=title if isinstance(title,dict) else {title:expected}
    assert sorted(repo.name for repo in repos)==sorted(groups)
    result=[]
    for key,filenames in groups.items():
        repo,=[r for r in repos if r.name==key];rid=repo.id
        assert files.get_repo_owner(rid)==email
        assert files.list_repo_shared_to(email,rid)==[] and not files.repo_has_been_shared(rid,True)
        entries=files.list_dir_by_path(rid,'/',0,len(filenames)+1)
        assert sorted(e.obj_name for e in entries)==filenames and all(stat.S_ISREG(e.mode) for e in entries)
        result.append([rid,[[name,files.get_file_id_by_path(rid,'/'+name)] for name in filenames]])
    if not isinstance(title,dict):result,=result
print(json.dumps([actors,result,defaults]))
'''


def require(ok):
    if not ok:raise PermissionError('unverified private Files library')


class Library:
    def __init__(self,key):
        require(key in (FILES,OFFICE,PHONE));self.KEY=key;self.office=key==OFFICE
        self.OP={OFFICE:'coedit-once',FILES:'private-share-once',PHONE:'phone-transfer-once'}[key]
        prefix={OFFICE:'office',FILES:'files',PHONE:'phonefiles'}[key]
        self.CAST={'owner':prefix+'writer','reader':prefix+'reader','outsider':prefix+'outsider'}

    def inventory(self,tag=None,*,commissioned=False):
        title=None;expected=[]
        if tag is not None:
            require(re.fullmatch('[0-9a-f]{12}',tag))
            title=('Working papers ' if self.office else 'Browser ')+tag
            expected=[f'handover-{tag}.docx'] if self.office else [f'{prefix}-{tag}.txt' for prefix in ('cold','proof')]
            if self.KEY==PHONE:
                title={'Web-'+tag:['fresh-'+tag+'.txt','proof-'+tag+'.txt'],'Phone-'+tag:['mobile-'+tag+'.txt']}
                expected=[]
        result=sp.run(['podman','exec','-i','--user','1000','p0v3-vm-seafile-backend','python3','-B','-',
                       json.dumps([list(self.CAST.values()),title,expected,commissioned])],input=PROBE.encode(),
                      check=True,capture_output=True,timeout=15)
        require(len(result.stdout)<1024)
        native,repo,defaults=json.loads(result.stdout)
        require(len(native)==len(set(native))==3 and all(type(n) is int and n>0 for n in native))
        if commissioned:
            require(len(defaults)==3 and len({k for k,_ in defaults})==3)
            require(all(str(UUID(k))==k and re.fullmatch('[a-f0-9]{40}',head) for k,head in defaults))
        else:require(defaults==[] and tag is None)
        if tag is None:require(repo is None);return native,defaults
        groups=list(title.values()) if self.KEY==PHONE else [expected]
        ids=[];objects=set()
        for (rid,entries),names in zip(repo if self.KEY==PHONE else [repo],groups,strict=True):
            require(str(UUID(rid))==rid and [v[0] for v in entries]==names)
            for name,oid in entries:
                require(re.fullmatch('[a-f0-9]{40}',oid) and oid not in objects);objects.add(oid)
            require(rid not in {k for k,_ in defaults} and rid not in ids);ids.append(rid)
        return native,defaults,'\n'.join(ids)

    def scope(self):
        from fresh import resolve
        raw=c.PLAN.read_bytes();row,=[v for v in json.loads(raw,object_pairs_hook=unique)['functional'] if v['id']==self.KEY]
        case,spec=resolve(row,True);app=self.KEY.split('.')[0]
        require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and case==(app,'stock-android' if self.KEY==PHONE else 'web') and
                spec.suite==app+'-sso' and len(spec.settings)==1 and dict(spec.settings)=={'PW_FILES_MODE':'sso'})
        users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
        links=json.loads((c.SITE/'inputs/seafile-oidc.json').read_bytes(),object_pairs_hook=unique)['subjects']
        subjects=[]
        for name in self.CAST.values():
            actor,=[u for u in users if u['username']==name];sub=actor['id']
            require(actor['groups']==[] and actor['enabled'] is True and str(UUID(sub))==sub)
            require([k for k,v in links.items() if v==name+'@p0.home.arpa']==[sub]);subjects.append(sub)
        require(len(set(subjects))==3)
        return dict(site=c.site_id(c.SITE,c.PREPARED),journey=self.KEY,planSha256=c.digest(raw),subjects=subjects)

    def bind(self,*,commissioned=False):
        native,defaults=self.inventory(commissioned=commissioned)
        return dict(self.scope(),native=native,defaults=defaults)

    def observe(self,record):
        require(record==dict(self.scope(),native=record['native'],defaults=record['defaults']))
        issuer.verify_subjects(list(self.CAST.values()),record['subjects'],['']*3)
        if self.KEY==PHONE:devices(False)
        return c.digest(c.encode(record))

    def enroll(self,record):
        def check():self.observe(record);require(record==self.bind(commissioned=True))
        c.register(c.SITE,c.GRANTS,self.KEY,record,check)

    def admit(self,raw):return manual_case.admit(raw,self.KEY,self.CAST,self.OP,reserve=2700 if self.KEY==PHONE else 600)

    def phone_admit(self,raw,*,key):
        require(key==self.KEY==PHONE);return self.admit(raw)

    def verify(self,record,tag):
        native,defaults,rid=self.inventory(tag,commissioned=True)
        require(native==record['native'] and defaults==record['defaults']);return rid.encode()

    @contextmanager
    def phone_operation(self,assessment):
        require(self.KEY==PHONE)
        def unused(record,*_):require(record==self.bind(commissioned=True))
        with manual_case.tagged(self.KEY,assessment,self.admit,self.observe,unused) as (raw,record,tag):
            yield raw
            self.verify(record,tag)

    @contextmanager
    def operation(self,assessment,home,uid):
        from fresh import matches_receipt
        def unused(record,*_):require(record==self.bind(commissioned=True))
        with manual_case.tagged(self.KEY,assessment,self.admit,self.observe,unused) as (raw,record,tag):
            yield raw
            require(matches_receipt(home/'library.id',self.verify(record,tag),uid=uid))


LIBRARIES={key:Library(key) for key in (FILES,OFFICE,PHONE)}


def devices(paired,record=None,*,stage=lambda _:None):
    # SeaDroid's /client-sso path creates a user token, not a V2 device.
    # A new grant is permitted only with zero existing tokens. The backend
    # closes the three current SSO sessions via its stock logout endpoint;
    # token bytes never leave Seahub's private container or enter CA.
    require(type(paired) is bool)
    stage('files-authority');start=0
    if paired:
        require(record['journey']==PHONE)
        claims=c.SITE/'ca-claims'
        intent=json.loads(c.read_private(claims/(PHONE+'.inflight'),4096,mode=0o600)[0],object_pairs_hook=unique)
        raw,_=c.read_grant(c.GRANTS/(PHONE+'.inflight'))
        require(intent==c.read_intent(record,intent) and intent['boot']==c.BOOT.read_text().strip() and
                LIBRARIES[PHONE].admit(raw)==record and not os.path.lexists(claims/(PHONE+'.reads')))
        start=intent['started'];require(type(start) is int and start>0)
    program=b'''from contextlib import closing
import runpy,sys,json,http.client,re
start=int(sys.argv[2]);sessions=[]
ledger=runpy.run_path('/run/secrets/office_callback_guard.py')['CallbackLedger']()
with closing(ledger.connect()) as db, db.cursor() as cur:
    cur.execute('START TRANSACTION READ ONLY')
    cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
    assert cur.fetchone()[1]
    cur.execute('SELECT CURRENT_USER(), DATABASE()');user,database=cur.fetchone()
    assert user.split('@')[0]=='seafile_runtime' and database=='seahub_db'
    for name in json.loads(sys.argv[1]):
        print('counts',flush=True)
        args=(name+'@p0.home.arpa',)
        cur.execute('SELECT COUNT(*) FROM api2_tokenv2 WHERE user=%s',args);assert cur.fetchone()==(0,)
        cur.execute('SELECT COUNT(*) FROM api2_token WHERE user=%s',args);assert cur.fetchone()==(int(bool(start)),)
        if not start:continue
        print('binding',flush=True)
        cur.execute("SELECT t.`key`,UNIX_TIMESTAMP(s.created_at)>=%s,UNIX_TIMESTAMP(t.created)>=%s FROM api2_token t JOIN base_clientssotoken s ON BINARY s.username=BINARY t.user AND BINARY s.api_key=BINARY t.`key` WHERE t.user=%s AND s.status='success' AND s.accessed_at IS NOT NULL LIMIT 2",(start,start,*args))
        (key,flow,fresh),=cur.fetchall();assert re.fullmatch('[0-9a-f]{40}',key)
        print('age',flush=True);assert flow==fresh==1;sessions.append(key)
if start:
    assert len(set(sessions))==len(sessions)==3
    for key in sessions:
        with closing(http.client.HTTPConnection('127.0.0.1',8000,timeout=5)) as local:
            print('logout',flush=True)
            local.request('POST','/api2/logout-device/',body=b'',headers={'Authorization':'Token '+key})
            response=local.getresponse()
            print({200:'body',401:'unauthorized',403:'denied',404:'route',500:'server'}.get(response.status,'status'),flush=True)
            assert response.status==200 and json.loads(response.read(64))=={}
print('verified')
'''
    result=sp.run(['podman','exec','-i','p0v3-vm-seafile-backend','python3','-IB','-',
                   json.dumps(list(LIBRARIES[PHONE].CAST.values())),str(start)],
                  input=program,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=25)
    if result.returncode:
        labels=result.stdout.splitlines()
        if labels and labels[-1] in b'counts binding age logout body unauthorized denied route server status'.split():
            stage('files-'+labels[-1].decode('ascii'))
        raise PermissionError('unverified SeaDroid sessions')
    require(result.stdout==(b'counts\nbinding\nage\n'*3+b'logout\nbody\n'*3 if paired else b'counts\n'*3)+b'verified\n')
