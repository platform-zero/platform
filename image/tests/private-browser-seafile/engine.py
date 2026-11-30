"""Local engine in a mapped-root no-uplink namespace. No engine API/socket."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time
from admission import ORDER, PREFIX, IM, archive, need, unit, words

SITE=Path('/var/lib/p0')
TOOLS=Path('/usr/libexec/p0')


def run(*args,input=None,out=False,ok=(0,),seconds=180):
    # Never include command, argv, SQL, server output or site paths in an exception.
    p=sp.run([str(a) for a in args],input=input,stdin=sp.DEVNULL if input is None else None,
             stdout=sp.PIPE if out else sp.DEVNULL,stderr=sp.DEVNULL,timeout=seconds)
    need(p.returncode in ok,'native-command'); return p.stdout if out else p.returncode


class Engine:
    def __init__(self,b,work):
        self.b=b; self.work=work; self.units={n:unit(b,n) for n in ORDER}; self.live=[]
        self.cmd=['/usr/bin/podman','--remote=false','--root',work/'engine','--runroot','/run/sf-engine',
                  '--storage-driver=vfs','--network-config-dir=/run/sf-networks','--hooks-dir=/run/sf-empty-hooks','--runtime=/usr/bin/crun','--cgroup-manager=cgroupfs','--events-backend=file','--tmpdir','/run/sf-tmp']
        os.environ.update(HOME='/run/sf-home',XDG_RUNTIME_DIR='/run/sf-xdg',TMPDIR=str(work/'unpack'),GOTMPDIR=str(work/'unpack'))
        for p in ('HOME','XDG_RUNTIME_DIR','TMPDIR'):Path(os.environ[p]).mkdir(mode=0o700)
        for p in ('/run/sf-networks','/run/sf-empty-hooks'):Path(p).mkdir(mode=0o700)

    def pod(self,*args,**kw):return run(*self.cmd,*args,**kw)

    def load(self,ids):
        # No rendered site or actor before ALL selected images and networks have
        # been admitted. VFS/temp image writes go to private disk, never host store.
        for im in sorted(IM):
            p=self.b/'images'/(im+'.oci');key=ids[p.name];layers,_=archive(p,key,full=True,diffids=True)
            self.pod('load','-i',p,seconds=900)
            i,=json.loads(self.pod('image','inspect',key,out=True));need(i['Id'].removeprefix('sha256:')==key and
                  i['RootFS']['Layers']==layers and i['Architecture']=='amd64' and i['Os']=='linux','loaded-image')
        for net in sorted({n.split(':')[0] for c in self.units.values() for n in c['Network']}):
            name=net.removesuffix('.network'); recipe=(self.b/'units'/net).read_text().splitlines()
            need('Internal=true' in recipe and 'NetworkName='+name in recipe,'network-scope')
            self.pod('network','create','--internal',name)
            meta,=json.loads(self.pod('network','inspect',name,out=True));need(meta['internal'] and meta['dns_enabled'],'private-dns')

    def args(self,n):
        c=self.units[n]; cmd=['run','--name',PREFIX+n,'--pull=never','--cgroups=disabled','--read-only','--read-only-tmpfs=false',
            '--security-opt=no-new-privileges','--cap-drop=all','--log-driver=none','--restart=no','--no-healthcheck',
            '--image-volume=ignore','--stop-timeout=60','--user',c['User'][0]]
        for v in c.get('AddCapability',[]):need(v=='NET_BIND_SERVICE' and n=='caddy','capability');cmd+=['--cap-add',v]
        for net in c['Network']:
            net=net.replace('.network',''); cmd+=['--network',net]
        for a in c.get('NetworkAlias',[]):cmd+=['--network-alias',a]
        for v in c.get('Volume',[]):
            src,dest,mode=v.split(':');src=src.replace('/usr/share/p0/release-inputs/','/run/sf-release/')
            need(Path(src).exists() and Path(src).resolve()==Path(src),'unit-mount');cmd+=['-v',f'{src}:{dest}:{mode}']
        for f in c.get('EnvironmentFile',[]):cmd+=['--env-file',f.replace('/usr/share/p0/release-inputs/','/run/sf-release/')]
        for v in c.get('Tmpfs',[]):cmd+=['--tmpfs',v]
        if n in ('identity-realm-init','keycloak'):
            cmd+=['--env','JAVA_OPTS_KC_HEAP=-Xms128m -Xmx640m','--env','JAVA_OPTS_APPEND=-XX:ActiveProcessorCount=4']
        if 'Entrypoint' in c:
            entry,=words(c['Entrypoint'][0]);cmd+=['--entrypoint',entry]
        if 'ExecCondition' not in c:cmd+=['--detach']
        return cmd+c['Image']+words(c.get('Exec',[''])[0])

    def pid(self,n):
        s=self.pod('inspect','--format','{{.State.Pid}}',PREFIX+n,out=True).strip();need(re.fullmatch(rb'[1-9][0-9]*',s),'live-pid');return s.decode()

    def net(self,n,*args,**kw):return run('nsenter','-t',self.pid(n),'-n','--',*args,**kw)

    def start(self,first,observe):
        for n,c in self.units.items():
            observe(n); once='ExecCondition' in c
            if once:
                def journal(k,rc=0):
                    exe,*args=c[k][0].split();need(exe=='/usr/libexec/p0/initializer','initializer');run(exe,*args,ok=(rc,))
                journal('ExecCondition',0 if first else 1)
                if not first:continue   # only original started+completed is skip=1; uncertain=255
                journal('ExecStartPre')
            self.pod(*self.args(n),seconds=360)
            if once:
                journal('ExecStartPost'); self.pod('rm',PREFIX+n);continue
            self.live.append(n)
            if n=='mail' and not first:
                # Set before Keycloak (or any browser) starts. Native local health
                # remains reachable; no new inbound delivery can pass on recovery.
                self.net(n,'/usr/sbin/nft','-f','-',input=b'add table inet sf\nadd counter inet sf denied\nadd chain inet sf in { type filter hook input priority -100; policy accept; }\nadd rule inet sf in iifname != "lo" tcp dport { 2465, 2993, 8443 } counter name denied drop\n')
            self.ready(n,c)

    def ready(self,n,c):
        tail=c['ExecStartPost'][0].removeprefix('/usr/libexec/p0/guest-ready '+PREFIX+n+' '); mode,*args=words(tail)
        end=time.monotonic()+180
        while time.monotonic()<end:
            if mode=='exec':
                if self.pod('exec',PREFIX+n,*args,ok=(0,1,2,3,7,22,28,125,126),seconds=10)==0:return
            else:
                need(mode=='http' and len(args)==2,'http-probe')
                status=self.net(n,'curl','--disable','-s','-o','/dev/null','-w','%{http_code}','--max-time','3','--noproxy','*',
                                'http://127.0.0.1:'+args[0]+args[1],ok=(0,7,28),out=True)
                if status==b'200':return
            time.sleep(1)
        raise ValueError('native-readiness')

    def no_mail(self):
        data=json.loads(self.net('mail','/usr/sbin/nft','-j','list','counter','inet','sf','denied',out=True))
        row,=[x['counter'] for x in data['nftables'] if 'counter' in x];need(row['packets']==row['bytes']==0,'new-mail-attempt')

    def stop(self,*,recovery):
        for n in reversed(self.live):
            if recovery and n=='mail':self.no_mail()  # issuer already stopped; include delayed attempts
            self.pod('stop','-t','60',PREFIX+n,seconds=90)
            # Refuse a forced SIGKILL, OOM, or still-running source.
            s=json.loads(self.pod('inspect','--format','{{json .State}}',PREFIX+n,out=True))
            need(not s['Running'] and not s['OOMKilled'] and s['ExitCode'] in (0,143),'unclean-stop');self.pod('rm',PREFIX+n)
        self.live.clear();need(not self.pod('ps','-aq',out=True).strip(),'source-running')
