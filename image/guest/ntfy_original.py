#!/usr/bin/python3 -IB
"""Guest-only. CLI grammar has no caller-selected image, volume, SQL, user or secret.
prepare-site alone claims fresh custody before committing site identity. Recovery
and personal handoff cannot enter the writer. No diagnostics from native tools.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import uuid
from contextlib import closing, contextmanager
from urllib.parse import quote

IMAGE = 'a080fe345c08dd54faeb5a8121c035e74a823f111cf9209bd228b886474e15b7'
CONFIG = '90ed4cf1d92672637e570c23edcdaff54ad035d57e8dcd25801895c9036659d7'
SQL = 'aede06fc43be0184a1bc7a7adc0862788a8d1937d60bd7aac8fbca4bb6d1e264'
SITE = Path('/var/lib/p0'); BUNDLE = Path('/usr/share/p0'); LIB = Path('/usr/libexec/p0'); RUN = Path('/run/p0-ntfy-install')
PEOPLE = ('ntfy-subscriber','ntfy-visitor'); PUB = 'ntfy-publisher'; TOPIC = 'webservices-alerts'
TOKEN = rb'tk_[A-Za-z0-9]{29}'
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = lambda x: json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')


def need(ok):
    if not ok: raise ValueError('original state refused')


def directory(p, uid=0):
    s=p.lstat(); need(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(uid,uid,0o700))


def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0))
    try: os.fsync(fd)
    finally: os.close(fd)


def read(p, *, uid=0, gid=None, mode=0o400, limit=65536):
    need(p.parent.resolve(strict=True)==p.parent)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==uid and s.st_gid==(uid if gid is None else gid) and
            stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit)
        b=f.read(limit+1);need(len(b)==s.st_size);return b


def save(p,b):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400),'wb') as f:
        f.write(b);f.flush();os.fsync(f.fileno())
    sync(p.parent)


def cmd(argv, data=None):
    r=subprocess.run(argv,input=data or b'',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,check=False,
                     env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','HOME':'/root'})
    need(r.returncode==0 and len(r.stdout)+len(r.stderr)<=16384);return r.stdout,r.stderr


def ddl(sql,kind,db):
    # Only for a brand new private file (cache), or an in-memory reference.
    db.execute(sql['version']);db.executescript(sql[kind]);db.execute(sql['stamp'],(9 if kind=='auth' else 17,1));db.commit()


def schema(db): return db.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name').fetchall()


def snapshot_file(path):
    # Main and WAL must describe the same stable instant; never silently ignore
    # a WAL, follow a symlink or touch the service's journals. No retry on drift.
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==65532 and s.st_nlink==1 and s.st_size<=32*1024**2 and not s.st_mode&0o022)
    return s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns


@contextmanager
def snapshot(volume,kind):
    p=volume/(kind+'.db'); directory(volume,65532)
    def inventory():
        need(not os.path.lexists(str(p)+'-journal'))
        return {name:snapshot_file(name) for name in (p,Path(str(p)+'-wal')) if os.path.lexists(name)}
    before=inventory();need(p in before)
    with tempfile.TemporaryDirectory(dir='/run') as tmp:
        copy=Path(tmp)/p.name
        for f,(_,_,size,_,_) in before.items():
            with os.fdopen(os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as src:
                s=os.fstat(src.fileno());need((s.st_dev,s.st_ino)==before[f][:2]);data=src.read(size+1);need(len(data)==size)
            (Path(tmp)/f.name).write_bytes(data)
        need(inventory()==before)
        with closing(sqlite3.connect('file:'+quote(str(copy))+'?mode=ro',uri=True,timeout=0)) as db:
            db.execute('PRAGMA trusted_schema=OFF');db.execute('PRAGMA query_only=ON');yield db


class Original:
    def __init__(self,site,bundle,run,sql):
        self.site,self.bundle,self.run=site,bundle,run; self.home=site/'ntfy-original';self.volume=site/'volumes/ntfy'
        need(sha(sql)==SQL);self.sql=json.loads(sql)

    def binding(self):
        files=self.site/'inputs';directory(files);directory(self.site/'volumes');directory(self.volume,65532)
        policy=read(self.site/'commission.policy');need(policy.splitlines()[0]==b'P0-COMMISSION-NTFY1' and
            read(files/'.commission.sha256')==(sha(policy)+'  -\n').encode())
        sid=read(self.site/'site-id');need(re.fullmatch(rb'[a-f0-9-]{36}\n',sid) and read(self.site/'.site-id.sha256')==(sha(sid)+'  -\n').encode())
        need(sha(read(files/'ntfy-config.yml',uid=65532))==CONFIG)
        need([l for l in (self.bundle/'images.tsv').read_text().splitlines() if l.startswith('ntfy.oci\t')]==['ntfy.oci\t'+IMAGE])
        return [sid.decode().strip(),sha(policy),IMAGE,CONFIG,sha(read(self.site/'site-render/complete'))]

    def roster(self,initial=False):
        # identity-realm.json is a retired BOOTSTRAP input. Inspect it before
        # any initializer, never recreate/reopen it to authorize recovery.
        policy=read(self.site/'commission.policy').decode().splitlines();realm=None;people={}
        if initial:
            # The Keycloak bootstrap input is rendered 1000:0, mode 0400, not 1000:1000.
            realm=json.loads(read(self.site/'inputs/identity-realm.json',uid=1000,gid=0,limit=4*1024*1024));need(realm['verifyEmail'] is True)
        slots=self.site/'site-render/slots';directory(slots)
        for field in PEOPLE:
            login,=[s[len(field)+1:] for s in policy if s.startswith(field+'=')];need(re.fullmatch('[a-z][a-z0-9]{2,23}',login))
            b=read(slots/(field+'-sub'));need(len(b)==32);sub=str(uuid.UUID(bytes=b[:16],version=4));email=login+'@p0.home.arpa'
            if initial:
                u,=[u for u in realm['users'] if u['username']==login];need(u['enabled'] is True and u['emailVerified'] is False and u['id']==sub and u['email']==email and u['groups']==['/ntfyweb'] and not u.get('realmRoles') and not u.get('clientRoles') and u['requiredActions']==['UPDATE_PASSWORD','CONFIGURE_TOTP'] and u['credentials']==[{'type':'password','temporary':True,'value':read(slots/(field+'-issuer')).hex()}])
            people[field]=dict(subject=sub,login=login,email=email)
        need(len({a['subject'] for a in people.values()})==len({a['login'] for a in people.values()})==2);return people

    def cli(self,stage,kind,*args,password=None):
        script='umask 077; '+('IFS= read -r NTFY_PASSWORD; export NTFY_PASSWORD; ' if password else '')+'exec ntfy "$@"'
        return cmd(['/usr/bin/podman','--remote=false','run','--rm','--pull=never','--network=none','--log-driver=none',
            '--cap-drop=all','--security-opt=no-new-privileges','--read-only','--user=65532:65532','-i',
            '-v',f'{stage}:/var/cache/ntfy:rw','-v',f'{self.site}/inputs/ntfy-config.yml:/run/secrets/ntfy.yml:ro',
            '--entrypoint=/bin/sh','sha256:'+IMAGE,'-ec',script,'ntfy-stage',kind,'--config=/run/secrets/ntfy.yml',*args],
            password+b'\n' if password else None)

    def projection(self,volume,kind,*,initial=False):
        with snapshot(volume,kind) as db, closing(sqlite3.connect(':memory:')) as ref:
            ddl(self.sql,kind,ref);need(schema(db)==schema(ref) and db.execute('PRAGMA quick_check').fetchall()==[('ok',)] and not db.execute('PRAGMA foreign_key_check').fetchall())
            version=db.execute('SELECT id,version,min_version FROM schemaVersion').fetchall();need(len(version)==1 and version[0][:2]==(1,9 if kind=='auth' else 17) and 1<=version[0][2]<=version[0][1])
            if kind=='cache':
                rows=db.execute('SELECT mid,event,topic,message,time,expires,published FROM messages LIMIT 2').fetchall()
                seq=db.execute("SELECT seq FROM sqlite_sequence WHERE name='messages'").fetchall()
                if initial:need(not rows and not seq and db.execute("SELECT value FROM stats WHERE key='messages'").fetchall()==[(0,)])
                return version,rows
            cur=db.execute('SELECT * FROM user ORDER BY id');users=[dict(zip([c[0] for c in cur.description],r)) for r in cur];ids={u['id']:u['user'] for u in users}
            need(sorted(ids.values())==sorted(('*',*PEOPLE,PUB)) and len(users)==4 and ids.get('u_everyone')=='*')
            for u in users:
                need(u['deleted'] is None and u['tier_id'] is None and u['provisioned']==0 and u['role']==('anonymous' if u['user']=='*' else 'user'))
                if u['user']!='*': need(re.fullmatch(r'\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}',u['pass']))
                for k in ('stats_messages','stats_emails','stats_calls'):del u[k]
            acl=list(db.execute('SELECT user_id,topic,read,write,owner_user_id,provisioned FROM user_access ORDER BY user_id,topic'))
            need(sorted((ids[k],t,r,w,o,p) for k,t,r,w,o,p in acl)==sorted([(PEOPLE[0],TOPIC,1,0,None,0),(PUB,TOPIC,0,1,None,0)]))
            tokens=list(db.execute('SELECT user_id,token,label,expires,provisioned FROM user_token ORDER BY user_id,token'))
            need(len(tokens)==2 and {ids[t[0]] for t in tokens}==set(PEOPLE) and all(t[2:]==(ids[t[0]],0,0) for t in tokens) and tokens[0][1]!=tokens[1][1])
            for t in ('tier','user_phone','user_email','user_magic_link'):need(not db.execute('SELECT 1 FROM '+t+' LIMIT 1').fetchone())
            return sha(raw([version,users,acl,tokens])),{ids[k]:sha(v.encode()) for k,v,*_ in tokens}

    def install(self):
        bind=self.binding();directory(self.home);need(list(self.home.iterdir())==[self.home/'authorized'] and not list(self.volume.iterdir()))
        directory(self.run);need(read(self.home/'authorized')==read(self.run/'fresh')==bind[1].encode())
        people=self.roster(initial=True);save(self.home/'started',raw(bind));(self.run/'fresh').unlink();sync(self.run)
        stage=self.home/'staging';stage.mkdir(mode=0o700);os.chown(stage,65532,65532)
        # The native CLI initializes a zero-length database, but refuses a missing
        # --auth-file. Create it exclusively in this install's new private staging dir.
        fd=os.open(stage/'auth.db',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try: os.fchown(fd,65532,65532)
        finally: os.close(fd)
        for name in (*PEOPLE,PUB):
            secret=secrets.token_hex(32).encode();self.cli(stage,'user','add','--role=user',name,password=secret)
            if name==PUB:save(self.run/'publisher',secret)
        for who,mode in ((PEOPLE[0],'ro'),(PUB,'wo')):self.cli(stage,'access',who,TOPIC,mode)
        pins={}
        for name in PEOPLE:
            out,err=self.cli(stage,'token','add','--label='+name,name)
            # CLI may print the token on its private output and in its status
            # stream. Both must name the SAME issued value; neither is logged.
            status=rb'token ('+TOKEN+rb') created for user '+name.encode()+rb', never expires\n'
            found=[m[1] for stream in (out,err) if (m:=re.fullmatch(status,stream))];need(len(found)==1)
            tok=found[0];need(all(not s or re.fullmatch(status,s) or s==tok+b'\n' for s in (out,err)));save(self.home/(name+'-token'),tok);pins[name]=sha(tok)
        with closing(sqlite3.connect(stage/'cache.db')) as db:ddl(self.sql,'cache',db)
        for name in ('auth.db','cache.db'):
            p=stage/name;s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1);os.chown(p,65532,65532,follow_symlinks=False);p.chmod(0o600);sync(p)
        need(set(p.name for p in stage.iterdir())=={'auth.db','cache.db'});auth,stored=self.projection(stage,'auth');need(stored==pins)
        version,rows=self.projection(stage,'cache',initial=True);need(not rows)
        seal={'actors':people,'inodes':{k:(stage/k).lstat().st_ino for k in ('auth.db','cache.db')},'binding':bind,'authority':auth,'initialAuth':sha(read(stage/'auth.db',uid=65532,mode=0o600,limit=32*1024**2)),'tokens':pins,'publisher':sha(read(self.run/'publisher')),'cacheVersion':version,'empty':sha(read(stage/'cache.db',uid=65532,mode=0o600,limit=32*1024**2))}
        for p in stage.iterdir():os.link(p,self.volume/p.name);p.unlink()
        sync(self.volume);stage.rmdir();save(self.home/'complete',raw(seal));self.verify()

    def verify(self):
        bind=self.binding();directory(self.home);seal=json.loads(read(self.home/'complete'));need(read(self.home/'authorized')==bind[1].encode() and seal['actors']==self.roster() and seal['binding']==bind and read(self.home/'started')==raw(bind) and
            seal['inodes']=={k:(self.volume/k).lstat().st_ino if os.path.lexists(self.volume/k) else None for k in ('auth.db','cache.db')})
        auth,pins=self.projection(self.volume,'auth');need(auth==seal['authority'] and pins==seal['tokens'] and all(sha(read(self.home/(p+'-token')))==pins[p] for p in PEOPLE))
        version,rows=self.projection(self.volume,'cache');need(json.loads(raw(version))==seal['cacheVersion']);return seal,rows

    def take_publisher(self,dest):
        # First boot only: tmpfs secret. Intent precedes release; consume before capture.
        seal,rows=self.verify();need(not rows and re.fullmatch(rb'[a-f0-9]{64}',read(self.run/'publisher')) and sha(read(self.run/'publisher'))==seal['publisher'])
        need(dest.is_absolute() and dest.parent.resolve(strict=True)==dest.parent and dest.is_relative_to('/run'));directory(dest.parent)
        self.projection(self.volume,'cache',initial=True);save(self.home/'publisher-issued',raw(seal['publisher']));save(dest,read(self.run/'publisher'));(self.run/'publisher').unlink();sync(self.run)


def main(argv):
    os.umask(0o077);need(os.getuid()==os.geteuid()==0 and SITE.is_mount() and len(argv)>=2 and argv[1]==str(SITE))
    if argv==['prestart',str(SITE)]:
        if not os.path.lexists(SITE/'commission.policy') or cmd([LIB/'site-commission','value',SITE,'ntfy-roster'])[0]==b'off':
            need(not os.path.lexists(SITE/'ntfy-original'));return
        argv=['verify',str(SITE),str(BUNDLE)]
    cmd([LIB/'site-commission','verify',SITE]);need(cmd([LIB/'site-commission','value',SITE,'ntfy-roster'])[0]==b'enrolled')
    adapter=Original(SITE,BUNDLE,RUN,(LIB/'ntfy-contract.json').read_bytes());op=argv[0]
    if op=='install' and argv[2:]==[str(BUNDLE)]:adapter.install()
    elif op=='verify' and argv[2:]==[str(BUNDLE)]:adapter.verify()
    elif op=='verify-person' and tuple(argv[2:]) in ((p,) for p in PEOPLE):adapter.verify()
    elif op=='install-publisher' and len(argv)==3 and re.fullmatch(r'/run/p0-browser\.[A-Za-z0-9]{8}/publisher',argv[2]):adapter.take_publisher(Path(argv[2]))
    else:raise ValueError('unknown operation')


if __name__=='__main__':
    try:main(sys.argv[1:])
    except Exception as exc:
        # Identify the failed constructor/check without printing private arguments,
        # exception messages, SQL rows or command output. Do not retry issuance.
        trace=exc.__traceback__; sites=[]
        while trace:
            if trace.tb_frame.f_code.co_filename==__file__: sites.append(str(trace.tb_lineno))
            trace=trace.tb_next
        sys.exit('ntfy-original: refused at '+'.'.join(sites)+' (no retry)')
