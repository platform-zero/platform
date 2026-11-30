"""Off-appliance component: compiled Wiki.js/issuer/mail processes with separate scratch jails and native UI. No site disks."""
import os,sys,time,re,json,subprocess as sp,secrets,uuid,ssl,hashlib,socket,runpy
from pathlib import Path
os.umask(0o077)
REPO=Path(__file__).resolve().parents[3]; B=Path(sys.argv[1]); PW=Path(sys.argv[2]); R=Path('/tmp/worker')
T=Path('/tmp/handbook'); D=T/'intents'; STEP='admit'; QUIET=sp.DEVNULL
assert __debug__ and os.getpid()==1 and os.getuid()==0 and os.readlink('/proc/self/ns/net')!=sys.argv[3]
assert Path('/proc/self/uid_map').read_text().split()[1] != '0' # never host root
assert B.resolve(strict=True)==B and PW.resolve(strict=True)==PW
def admit_public_inputs():
 # Bind the canonical unit definitions, unrendered templates, and selected
 # image IDs before starting a single product process. Never take site files.
 closure={B/'site-templates/caddy.json',B/'images.tsv'}
 for name in ('postgres-init','postgres','mail-init','mail','identity-db-init','identity-realm-init','identity-db-finalize','keycloak','wikijs-db-init','wikijs-init','wikijs-db-finalize','wikijs'):
  p=B/'units'/('p0v3-vm-'+name+'.container');closure.add(p)
  for line in p.read_text().splitlines():
   if line.startswith(('Volume=','EnvironmentFile=')):
    n=Path(line.split('=',1)[1].split(':')[0]).name
    for base in ('site-wiki-templates','site-templates','release-inputs'):
     if (B/base/n).is_file():closure.add(B/base/n);break
 assert all(p.resolve(strict=True)==p for p in closure)
 joined=''.join(f'{p.relative_to(B)}\t{hashlib.sha256(p.read_bytes()).hexdigest()}\n' for p in sorted(closure))
 assert hashlib.sha256(joined.encode()).hexdigest()=='9c0e5d0d319237fecc150ac6294bbee86b05ece9a57062e73c2d9d4b7aa52ff4'
 gate=runpy.run_path(str(REPO/'qualification/runners/appliance_keycloak_case.py'))
 assert gate['playwright_tree'](PW)==gate['PW_TREE']

def intent(name):
 global STEP
 assert re.fullmatch('[a-z0-9-]+',name);STEP=name
 with (D/(name+'.intent')).open('xb') as f:f.write(b'component only; one use\n');f.flush();os.fsync(f.fileno())
 fd=os.open(D,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd);print(name,flush=True)
def run(*args,out=False,**kw):
 r=sp.run([str(a) for a in args],stdin=QUIET,stdout=sp.PIPE if out else QUIET,stderr=sp.PIPE,timeout=180,**kw)
 if r.returncode:
  print('tool:',Path(args[0]).name,r.returncode,[x for x in ['already exists','no space','memory','not found','permission denied','invalid','overlay','not permitted','no such file','busy','filesystem','no longer exists'] if x.encode() in r.stderr.lower()],flush=True);r.check_returncode()
 return r.stdout
hosts='127.0.0.1 localhost postgres mail keycloak wikijs auth.p0.home.arpa wiki.p0.home.arpa\n';roles=['member-a','member-b','nonmember']; auth='auth.p0.home.arpa'; wiki='wiki.p0.home.arpa'; slots={'policy:owner-login':'labowner','policy:owner-email':'labowner@p0.invalid',**{'policy:wiki-'+r:n for r,n in zip(roles,['wikieditora','wikieditorb','wikivisitor'])}}
def material(m):
 k=m[1];typ=k.split(':')[0]
 if k not in slots:
  assert typ in ('hex','uuid');slots[k]=str(uuid.uuid4()) if typ=='uuid' else secrets.token_hex(32)
 return slots[k]
src={};config={};roots={};procs=[];vols={}
def envtxt(n):return dict(l.split('=',1) for l in inp(n).read_text().splitlines() if l and not l.startswith('#'))
def inp(n):
 if n not in src:
  p=next(b/n for b in [B/'site-wiki-templates',B/'site-templates',B/'release-inputs'] if (b/n).is_file());text=re.sub(r'\{\{p0:([^{}]+)\}\}',material,p.read_text());assert '{{p0:' not in text
  if n=='mail-seed.json':assert text.count('0.0.0.0:8443')==1;text=text.replace('0.0.0.0:8443','0.0.0.0:8444') # shared lo, HTTPS mail health only
  src[n]=T/n;src[n].write_text(text)
 return src[n]
def conf(n):
 fields={}
 for l in (B/'units'/('p0v3-vm-'+n+'.container')).read_text().splitlines():
  if '=' in l:
   k,v=l.split('=',1);fields.setdefault(k,[]).append(v)
 return fields
def words(s):
 a=[]
 while s:
  v,i=json.JSONDecoder().raw_decode(s);a.append(v.replace('$$','$').replace('%%','%'));s=s[i:].lstrip()
 return a
def mnt(*args):run('mount',*args)
def launch(name,im,user,params,env,files,volume,tmp,wait):
 intent(name);root=T/(name+'.jail');u,g=map(int,user.split(':'));up=T/(name+'.up');wk=T/(name+'.work');
 for d in (root,up,wk):d.mkdir()
 mnt('-t','overlay','overlay','-o',f'lowerdir={roots[im]},upperdir={up},workdir={wk}',root);root.chmod(0o755)
 def path(s):
  # Permit image-local absolute symlink /var/run -> /run, never follow a host symlink.
  if s.startswith('/var/run/'):s='/run/'+s[9:]
  p=root/s.lstrip('/');assert p.resolve().is_relative_to(root);p.parent.mkdir(parents=True,exist_ok=True);return p
 for dest in ['/run','/run/secrets']:
  d=path(dest);d.mkdir(exist_ok=True);d.chmod(0o755)
 for s in tmp:
  d=path(s);d.mkdir(exist_ok=True);mnt('-t','tmpfs','-o','size=256m,mode=1777,nodev,nosuid','tmpfs',d)
 for n,dest in files:
  d=path(dest);d.write_bytes(inp(n).read_bytes());os.chown(d,u,g);d.chmod(0o400)
 for n,dest in volume:
  d=path(dest);d.mkdir(exist_ok=True)
  if n not in vols:
   v=T/('v-'+n);v.mkdir();os.chown(v,u,g);vols[n]=v
  mnt('--bind',vols[n],d)
 for s,text in [('hosts',hosts),('resolv.conf','')]:d=path('/etc/'+s);d.write_text(text);d.chmod(0o444)
 for n in ('null','zero','random','urandom'):
  d=path('/dev/'+n);d.touch(exist_ok=True);mnt('--bind','/dev/'+n,d)
 d=path('/dev/shm');d.mkdir(exist_ok=True);mnt('-t','tmpfs','-o','size=96m,mode=1777,nosuid,nodev','tmpfs',d)
 d=path('/proc');d.mkdir(exist_ok=True)
 workdir=config[im].get('WorkingDir') or '/'; env={**dict(l.split('=',1) for l in config[im]['Env']),**env}
 if im=='keycloak':env.update(JAVA_OPTS_KC_HEAP='-Xms128m -Xmx512m',JAVA_OPTS_APPEND='-XX:ActiveProcessorCount=3',KC_LOG_LEVEL='WARN')
 mnt('-o','remount,bind,ro',root)
 p=sp.Popen(['/usr/bin/unshare','--mount','--pid','--fork','--kill-child','--mount-proc='+str(d),'/usr/bin/setpriv','--no-new-privs','/usr/sbin/chroot','--userspec='+user,'--groups='+str(g),root,'/bin/sh','-c','cd "$1";shift;exec "$@"','component',workdir,*params],env=env,stdin=QUIET,stdout=QUIET,stderr=QUIET);procs.append(p)
 if wait:assert p.wait(timeout=180)==0
 return p
def unit(n,im,wait=True):
 c=conf(n);files=[];vol=[]
 for l in c.get('Volume',[]):
  f,d,m=l.split(':');(vol if f.startswith('/var/lib/p0/volumes/') else files).append((Path(f).name,d))
 e=c.get('EnvironmentFile',[]);env=envtxt(Path(e[0]).name) if e else {};ex=words(c['Entrypoint'][0]) if 'Entrypoint' in c else config[im]['Entrypoint'];assert len(ex)==1
 return launch(n,im,c['User'][0],ex+words(c['Exec'][0]),env,files,vol,[x.split(':')[0] for x in c.get('Tmpfs',[])],wait)
def listen(name,port,p):
 for i in range(200):
  assert p.poll() is None
  try:
   with socket.create_connection(('127.0.0.1',port),.5):return
  except OSError:time.sleep(.4)
 raise RuntimeError()
def cert(name,ca,dns):
 def oss(*a):run('openssl',*a)
 if not Path(ca+'-ca.pem').exists():oss('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Local component '+ca,'-addext','basicConstraints=critical,CA:TRUE','-keyout',ca+'-ca.key','-out',ca+'-ca.pem')
 oss('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+dns[0],'-keyout',name+'-key.pem','-out',name+'.csr');Path('ext').write_text('subjectAltName='+','.join('DNS:'+v for v in dns)+'\nextendedKeyUsage=serverAuth\n');oss('x509','-req','-in',name+'.csr','-CA',ca+'-ca.pem','-CAkey',ca+'-ca.key','-CAcreateserial','-days','1','-extfile','ext','-out',name+'.pem')
 for n in [name+'-key.pem',name+'.pem',ca+'-ca.pem']:src[n]=T/n

def main():
 run('ip','link','set','lo','up');assert len(json.loads(run('ip','-j','link',out=True)))==1 and not json.loads(run('ip','-j','route',out=True));mnt('--make-rprivate','/');mnt('-t','tmpfs','-o','size=20G,nr_inodes=1500000,mode=1777,nodev,nosuid','tmpfs','/tmp');mnt('-t','tmpfs','-o','size=2G,mode=755,nodev,nosuid','tmpfs','/run');mnt('-t','tmpfs','-o','size=256m,mode=1777,nodev,nosuid','tmpfs','/dev/shm');T.mkdir();D.mkdir();intent('fresh-component');os.chdir(T);os.environ.update(HOME=str(T),TMPDIR='/tmp',XDG_RUNTIME_DIR='/run');Path('hosts').write_text(hosts);Path('hosts').chmod(0o444);mnt('--bind',T/'hosts','/etc/hosts');Path('/proc/sys/net/ipv4/ip_unprivileged_port_start').write_text('443\n')
 # Only public code/tools traverse into the unprivileged browser's sandbox.
 R.mkdir(mode=0o755); R.chmod(0o755)
 row,=[r for r in json.loads((REPO/'qualification/cases/manifest.json').read_bytes())['applianceCases'] if r['serviceId']=='wikijs']
 for f in [row['adapter'],*row['runnerFiles']]:
  p=REPO/'qualification'/f; dest=R/p.name;dest.write_bytes(p.read_bytes());dest.chmod(0o444)
 P=Path('/tmp/node_modules');P.mkdir();P.chmod(0o755)
 for n in ['playwright','playwright-core']:
  dest=P/n;dest.mkdir();mnt('--bind',PW.parent/n,dest);mnt('-o','remount,bind,ro,nodev,nosuid',dest)
 admit_public_inputs()
 pd=['podman','--remote=false','--root',str(T/'store'),'--runroot','/run/engine','--storage-driver=vfs','--cgroup-manager=cgroupfs','--events-backend=file'];ids=dict(x.split('\t') for x in (B/'images.tsv').read_text().splitlines())
 for im in ('postgres-timescale','wikijs','keycloak','mail-bootstrap-adapted','mailserver-adapted','caddy'):
  intent('image-'+im);key=ids[im+'.oci'];cache=T/'public-images';cache.mkdir(exist_ok=True);roots[im]=cache/key;meta=cache/(key+'.json')
  if not meta.exists():
   store=T/'store';store.mkdir(exist_ok=True);mnt('-t','tmpfs','-o','size=14G,nr_inodes=1200000,mode=0700,nodev,nosuid','tmpfs',store);run(*pd,'load','-i',B/'images'/(im+'.oci'));info,=json.loads(run(*pd,'image','inspect',key,out=True));assert info['Id'].removeprefix('sha256:')==key;r=Path(run(*pd,'image','mount',key,out=True).decode().strip());assert r.resolve().is_relative_to(store);run('cp','-a',r,roots[im]);meta.write_text(json.dumps(info['Config']));run('umount',store);run('rm','-rf','/run/engine')
  config[im]=json.loads(meta.read_bytes());mnt('--bind',roots[im],roots[im]);mnt('-o','remount,bind,ro,nodev,nosuid',roots[im])
 for n,ca,al in [('postgres','postgres',['postgres']),('identity-web','identity',[auth,'keycloak']),('wikijs','wikijs',['wikijs']),('wiki-web','wiki',[wiki]),('mail','mail',['mail'])]:cert(n,ca,al)
 slots.update({'json-pem:mail-cert':json.dumps(src['mail.pem'].read_text())[1:-1],'json-pem:mail-key':json.dumps(src['mail-key.pem'].read_text())[1:-1]})
 unit('postgres-init','postgres-timescale');listen('postgres',5432,unit('postgres','postgres-timescale',False));unit('mail-init','mail-bootstrap-adapted');listen('mail',2993,unit('mail','mailserver-adapted',False))
 unit('identity-db-init','postgres-timescale');unit('identity-realm-init','keycloak');unit('identity-db-finalize','postgres-timescale');listen('keycloak',8443,unit('keycloak','keycloak',False))
 unit('wikijs-db-init','postgres-timescale');unit('wikijs-init','wikijs');unit('wikijs-db-finalize','postgres-timescale');listen('wikijs',3443,unit('wikijs','wikijs',False))
 cs=json.loads((B/'site-templates/caddy.json').read_bytes())['apps']['http']['servers']['srv0'];routes=[r for r in cs['routes'] if any(m.get('host') in ([auth],[wiki]) for m in r.get('match',[]))];assert len(routes)==2
 leaves=['identity-web','wiki-web'];cfg={'admin':{'disabled':True},'apps':{'http':{'servers':{'srv0':{'listen':['127.0.0.1:443'],'automatic_https':{'disable':True},'routes':routes,'tls_connection_policies':[{'match':{'sni':[h]},'certificate_selection':{'any_tag':[l]}} for h,l in zip((auth,wiki),leaves)]}}},'tls':{'certificates':{'load_files':[{'certificate':'/run/secrets/'+l+'.pem','key':'/run/secrets/'+l+'-key.pem','tags':[l]} for l in leaves]}}}}
 src['component-caddy.json']=T/'component-caddy.json';src['component-caddy.json'].write_text(json.dumps(cfg));files=['component-caddy.json','identity-ca.pem','wikijs-ca.pem',*[l+s for l in leaves for s in ('.pem','-key.pem')]];listen('caddy',443,launch('ingress','caddy','1000:1000',['/usr/bin/caddy','run','--config','/run/secrets/component-caddy.json'],{'HOME':'/tmp','XDG_DATA_HOME':'/tmp/data','XDG_CONFIG_HOME':'/tmp/cfg'},[(n,'/run/secrets/'+n) for n in files],[],['/tmp'],False))
 intent('ui-worker');pin=lambda n:hashlib.sha256(ssl.PEM_cert_to_DER_cert(src[n+'.pem'].read_text())).hexdigest();policy=secrets.token_hex(32);payload=('\n'.join([str(uuid.uuid4()),policy,pin('identity-web'),pin('wiki-web'),*[slots['uuid:wiki-'+r+'-sub'] for r in roles]])+'\n'+src['identity-ca.pem'].read_text()+src['wiki-ca.pem'].read_text()+''.join(slots['hex:wiki-'+r+'-'+k]+'\n' for r in roles for k in ('password','reader'))+pin('mail')+'\n'+src['mail-ca.pem'].read_text()).encode()
 # The no-policy phases get the original public binding ONLY; fresh browser
 # processes/contexts load the replacement and seed through the real worker.
 adapter=runpy.run_path(str(R/'wikijs-browser.py'));root=Path('/tmp/component-custody');root.mkdir();os.chown(root,1000,1000)
 public=payload[:payload.index(src['wiki-ca.pem'].read_bytes())+src['wiki-ca.pem'].stat().st_size]
 for phase in ('install','reboot','restore'):
  if phase!='install':time.sleep(31) # a distinct time step; no OTP replay/second submit
  intent('browser-'+phase);cmd=['/usr/bin/setpriv','--reuid=1000','--regid=1000','--clear-groups','--no-new-privs','--bounding-set=-all','/usr/bin/python3','-IB',R/'wikijs-browser.py',phase,root/'wikijs',policy,P/'playwright','/usr/lib/chromium/chromium','8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764']
  ret=sp.run(cmd,input=payload if phase=='install' else public,cwd='/tmp',stdout=QUIET,stderr=QUIET,timeout=600,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
  if ret.returncode:
   stop=root/'wikijs'/(phase+'.stop');labels={r+'-'+s for r in (*roles,'anonymous') for s in adapter['observation_labels'](r,phase=='install')|{'entry','password','replacement','enroll','otp','link'}}|adapter['ACTIONS']|{'tls','entry'}
   raw=stop.read_bytes() if stop.is_file() and stop.stat().st_size<=80 else b''
   print('stage:',next((l for l in labels if raw==l.encode()),'incomplete'),flush=True)
  assert ret.returncode==0 and (root/'wikijs'/(phase+'.result.json')).is_file();print('PASS:',phase,'(fresh context, component only)',flush=True)
try:main()
except BaseException as e:
 tb=e.__traceback__;lines=[]
 while tb:
  if tb.tb_frame.f_code.co_filename==__file__:lines.append(tb.tb_lineno)
  tb=tb.tb_next
 print('STOP:',STEP,type(e).__name__,lines,flush=True)
 sys.exit(1)
