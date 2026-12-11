"""Transient v2 observer credential for the opt-in, no-NIC qBittorrent case.
No command RPC: both sides advance once through the same fixed sequence. Only
external process/filesystem/HTTPS operations live in Local. Never log frames.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import time
from urllib.parse import urlencode

SITE=Path('/var/lib/p0'); SCRATCH=Path('/run/p0-qbt-peer')
NAME='p0v3-original-private.bin'; SIZE=131072
RX='p0v3-vm-qbittorrent'; TX=RX+'-private-peer'; NET='p0v3-vm-net-transfer-data'
NATIVE='qbittorrent-native.p0.home.arpa'; SEED_HOST='qbittorrent-private-peer'
CAP=384*1024


def need(value):
    if not value: raise ValueError('private peer operation refused')


def hexid(v,n=64): return isinstance(v,str) and re.fullmatch('[a-f0-9]{'+str(n)+'}',v) is not None

def private_ip(v):
    ip=ipaddress.IPv4Address(v)
    need(any(ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
    return str(ip)


def metadata(payload):
    """Canonical single trackerless private info dict from QbittorrentPrivatePeer.original."""
    need(type(payload) is bytes and len(payload)==SIZE)
    info=b'd6:lengthi131072e4:name25:p0v3-original-private.bin12:piece lengthi262144e6:pieces20:'+hashlib.sha1(payload).digest()+b'7:privatei1ee'
    return b'd4:info'+info+b'e',hashlib.sha1(info).hexdigest()


def pairs(items):
    value={}
    for k,v in items:
        need(k not in value); value[k]=v
    return value


class Wire:
    def __init__(self, stream): self.stream=stream
    def exact(self,n):
        data=bytearray()
        while len(data)<n:
            part=self.stream.read(n-len(data)); need(part); data.extend(part)
        return bytes(data)
    def receive(self,label):
        size=struct.unpack('!I',self.exact(4))[0]; need(0<size<=CAP)
        tag,body=json.loads(self.exact(size),object_pairs_hook=pairs); need(tag==label and type(body) is dict)
        return body
    def send(self,label,**body):
        raw=json.dumps([label,body],separators=(',',':'),allow_nan=False).encode(); need(len(raw)<=CAP)
        view=memoryview(struct.pack('!I',len(raw))+raw)
        while view:
            n=self.stream.write(view); need(n and n>0); view=view[n:]
        self.stream.flush()


def pod(*args, ok=(0,), binary=False):
    with subprocess.Popen(['/usr/bin/podman','--remote=false',*args],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}) as proc:
        deadline=time.monotonic()+55; output=bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic(); need(remaining>0 and sel.select(remaining))
                    part=os.read(proc.stdout.fileno(),min(65536,1048577-len(output)))
                    if not part: break
                    output.extend(part); need(len(output)<=1048576)
            rc=proc.wait(timeout=max(.01,deadline-time.monotonic())); need(rc in ok)
        finally:
            if proc.poll() is None: proc.kill(); proc.wait()
    return (rc,bytes(output)) if binary else output.decode().strip()


def readfile(path,limit):
    need(path.parent.resolve(strict=True)==path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as fp:
        st=os.fstat(fd); need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=limit)
        raw=fp.read(limit+1); after=os.fstat(fd)
        need(len(raw)==st.st_size==after.st_size and st.st_ctime_ns==after.st_ctime_ns)
        return raw


class Local:
    def __init__(self,phase,siteid,policy,subject,leaf):
        self.phase=phase; self.cookie={}
        self.boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        def choice(field):
            return subprocess.check_output(['/usr/libexec/p0/site-commission','value',SITE,field],timeout=10).decode()
        need(choice('qbt-fixture')=='temporary-private-original-v1' and choice('qbt-legal')=='true' and
             choice('owner-login')=='labowner' and choice('owner-email')=='labowner@p0.invalid' and
             (SITE/'site-id').read_text().strip()==siteid and hashlib.sha256(readfile(SITE/'commission.policy',49152)).hexdigest()==policy)
        need(not any((p/'device').exists() for p in Path('/sys/class/net').iterdir()))
        image_rows=[r.split('\t')[1] for r in Path('/usr/share/p0/images.tsv').read_text().splitlines() if r.startswith('qbittorrent.oci\t')]
        need(len(image_rows)==1 and hexid(image_rows[0])); self.image=image_rows[0]
        self.site=dict(siteId=siteid,policySha256=policy,leafDerSha256=leaf,site=dict(schemaVersion=1,disposable=True,
            ownerLogin='labowner',ownerEmail='labowner@p0.invalid',subject=subject,caSha256=hashlib.sha256(readfile(SITE/'inputs/identity-ca.pem',8192)).hexdigest()))
        slot=readfile(SITE/'site-render/slots/qbt-native',32); need(len(slot)==32); self.secret=slot.hex()

    def doc(self,who):
        need(who in (RX,TX) or hexid(who)); doc,=json.loads(pod('inspect','--type','container',who))
        # Never send the daemon environment or full inspect output to the case.
        cfg=doc['Config']; host=doc['HostConfig']; state=doc['State']; net=doc['NetworkSettings']['Networks']
        ep=cfg['Entrypoint']; cfg={k:cfg[k] for k in ('Cmd','User','Labels')}; cfg['Entrypoint']=[ep] if isinstance(ep,str) else ep
        cfg['Labels']={'io.p0v3.private-deployment':cfg['Labels']['io.p0v3.private-deployment']}
        return dict(Id=doc['Id'],Name=doc['Name'],Image=doc['Image'],Config=cfg,State={k:state[k] for k in ('Pid','Running')},
            HostConfig={k:host[k] for k in ('PortBindings','CapAdd','Privileged','ReadonlyRootfs','RestartPolicy')},
            Mounts=[{k:m.get(k) for k in ('Type','Source','Destination')} for m in doc['Mounts']],
            NetworkSettings={'Networks':{k:{f:v[f] for f in ('NetworkID','IPAddress')} for k,v in net.items()}})

    def inspect(self,nonce,pair=False):
        docs=[self.doc(RX)]+([self.doc(TX)] if pair else []); links={}
        for doc in docs:
            pid=doc['State']['Pid']; need(type(pid) is int and pid>1); links[str(pid)]=os.readlink(f'/proc/{pid}/ns/net')
        net,=json.loads(pod('network','inspect',NET)); members=pod('ps','--no-trunc','--filter','network='+NET,'--format','{{.ID}}').splitlines()
        need(all(hexid(m) for m in members) and len(members)<=2)
        return dict(target=docs[0],**({'peer':docs[1]} if pair else {}),sample=dict(bootId=self.boot,siteId=self.site['siteId'],phaseIntentSha256=nonce,links=links),
            net=dict(name=net['name'],id=net['id'],internal=net['internal'],containers=members))

    def directory(self):
        root=SITE/'volumes/qbittorrent-downloads'; need(root.resolve(strict=True)==root)
        with os.scandir(root) as entries: empty=next(entries,None) is None
        return dict(cid=self.doc(RX)['Id'],path='/downloads',entries=[] if empty else ['occupied'])

    def file(self,who):
        before=self.doc(who); source=SCRATCH/'downloads' if who==TX else SITE/'volumes/qbittorrent-downloads'
        need([m['Source'] for m in before['Mounts'] if m['Destination']=='/downloads']==[str(source)])
        raw=readfile(source/NAME,SIZE); need(len(raw)==SIZE and self.doc(who)==before)
        return dict(cid=before['Id'],path='/downloads/'+NAME,data=base64.b64encode(raw).decode())

    def http(self,who,path,method='GET',body=None,content=None):
        need(who in (RX,TX)); hdr={}; hostname=NATIVE if who==RX else SEED_HOST
        if who==RX:
            ca=SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt'
            tls=ssl.create_default_context(cadata=readfile(ca,8192).decode()); c=http.client.HTTPSConnection(NATIVE,timeout=10,context=tls)
            addr=private_ip(pod('inspect','--type','container','--format','{{(index .NetworkSettings.Networks "p0v3-vm-net-identity-web").IPAddress}}','p0v3-vm-caddy'))
            import socket
            c.sock=tls.wrap_socket(socket.create_connection((addr,443),10),server_hostname=NATIVE)
            origin='https://'+hostname
            hdr['Authorization']='Basic '+base64.b64encode(('labowner:'+self.secret).encode()).decode()
        else:
            addr=private_ip(self.doc(TX)['NetworkSettings']['Networks'][NET]['IPAddress']); c=http.client.HTTPConnection(addr,8080,timeout=5); origin='http://'+hostname+':8080'
        hdr.update(Host=origin.split('//')[1],Origin=origin,Referer=origin+'/');
        if who in self.cookie: hdr['Cookie']=self.cookie[who]
        if content: hdr['Content-Type']=content
        try:
            c.request(method,'/api/v2/'+path,body,hdr); r=c.getresponse(); data=r.read(65537); need(len(data)<=65536)
            return r.status,data,r.getheaders()
        finally: c.close()

    def login(self,who):
        # Probe only before spending the login. Never retry an uncertain POST.
        deadline=time.monotonic()+60
        while True:
            try: status=self.http(who,'app/version')[0]
            except (ConnectionError,TimeoutError): status=None
            if status==403: break
            need(status is None and time.monotonic()<deadline); time.sleep(.25)
        status,data,h=self.http(who,'auth/login','POST',urlencode(dict(username='labowner',password=self.secret)).encode(),'application/x-www-form-urlencoded')
        cookie,=[v.split(';',1)[0] for k,v in h if k.lower()=='set-cookie' and v.startswith('QBT_SID_8080=')]
        need(status==204 and not data and re.fullmatch(r'QBT_SID_8080=[A-Za-z0-9+/]{32}',cookie)); self.cookie[who]=cookie

    def get(self,who,path):
        status,data,_=self.http(who,path); need(status==200); return json.loads(data,object_pairs_hook=pairs)

    def create(self,payload):
        need(self.phase=='first-use' and len(payload)==SIZE and self.absence(TX)==dict(name=1,cid=1,units=[],scratch=[]))
        # The initializer may retire its BOOTSTRAP input. Use the selected
        # immutable guestSiteInputs template and the original site-render slots,
        # never a mutable daemon config or a new verifier/password.
        conf=readfile(Path('/usr/share/p0/site-templates/qbittorrent-qbittorrent.conf'),65536)
        salt=readfile(SITE/'site-render/slots/qbt-native-qbt-pbkdf-salt',32); need(len(salt)==32)
        verifier=subprocess.check_output(['/usr/libexec/p0/site-password','qbt-pbkdf'],
            input=bytes.fromhex(self.secret)+salt[:16],timeout=5)
        need(re.fullmatch(rb'@ByteArray\([A-Za-z0-9+/]{22}==:[A-Za-z0-9+/]{86}==\)',verifier))
        for marker,value in ((b'{{p0:policy:qbt-legal}}',b'true'),(b'{{p0:policy:owner-login}}',b'labowner'),(b'{{p0:qbt-pbkdf:qbt-native}}',verifier)):
            need(conf.count(marker)==1); conf=conf.replace(marker,value)
        need(b'{{p0:' not in conf)
        for setting in (rb'Session\DHTEnabled=false',rb'Session\PeXEnabled=false',rb'Session\LSDEnabled=false',rb'Connection\UPnP=false',rb'WebUI\HostHeaderValidation=true'):
            key=setting.partition(b'=')[0]+b'='; need([line for line in conf.splitlines() if line.startswith(key)]==[setting])
        pat=rb'(?m)^WebUI\\ServerDomains="qbittorrent;qbittorrent\.p0\.home\.arpa;qbittorrent-native\.p0\.home\.arpa"$'
        conf,n=re.subn(pat,lambda _:b'WebUI\\ServerDomains=qbittorrent-private-peer',conf); need(n==1 and b'Accepted=true' in conf)
        SCRATCH.mkdir(mode=0o700); config=SCRATCH/'config'; data=SCRATCH/'downloads'; config.mkdir(); data.mkdir(); sub=config/'qBittorrent'; sub.mkdir()
        (sub/'qBittorrent.conf').write_bytes(conf); (data/NAME).write_bytes(payload)
        for p in (config,data,sub,sub/'qBittorrent.conf',data/NAME): os.chown(p,1000,1000)
        args=['run','-d','--pull=never','--restart=no','--read-only','--cap-drop=all','--security-opt=no-new-privileges','--user=1000:1000',
            '--label=io.p0v3.private-deployment=vm','--name='+TX,'--network='+NET,'--memory=512m','--pids-limit=512','--image-volume=ignore',
            '--env=HOME=/config','--env=XDG_CONFIG_HOME=/config','--env=XDG_DATA_HOME=/config','--tmpfs=/tmp:rw,nosuid,nodev,size=128m',
            '-v',str(config)+':/config:rw,rprivate','-v',str(data)+':/downloads:rw,rprivate','--entrypoint=/app/qbittorrent-nox',self.image,'--webui-port=8080']
        cid=pod(*args); need(hexid(cid) and self.doc(TX)['Id']==cid); return cid

    def add(self,who,torrent):
        need(self.phase=='first-use' and 0<len(torrent)<=512); boundary='qbt-original-private-record'
        body=b'--'+boundary.encode()+b'\r\nContent-Disposition: form-data; name="torrents"; filename="private.torrent"\r\nContent-Type: application/x-bittorrent\r\n\r\n'+torrent+b'\r\n--'+boundary.encode()+b'--\r\n'
        code,data,_=self.http(who,'torrents/add','POST',body,'multipart/form-data; boundary='+boundary); need(code==200 and data!=b'Fails.')

    def attach(self,h,endpoint,cid):
        doc=self.doc(TX); need(self.phase=='first-use' and doc['Id']==cid and endpoint==private_ip(doc['NetworkSettings']['Networks'][NET]['IPAddress'])+':6881')
        code,data,_=self.http(RX,'torrents/addPeers','POST',urlencode({'hashes':h,'peers':endpoint}).encode(),'application/x-www-form-urlencoded'); need(code==200 and data in (b'',b'Ok.'))

    def remove(self,cid):
        need(self.phase=='first-use' and hexid(cid) and cid==self.doc(TX)['Id']); pod('stop','--time=30',cid)
        # Stopped container may no longer have an IP; project only required facts.
        d,=json.loads(pod('inspect','--type','container',cid)); stopped={k:d[k] for k in ('Id','Name','State')}; stopped['State']={k:d['State'][k] for k in ('Running','Pid')}
        need(stopped['Id']==cid and not stopped['State']['Running'] and stopped['State']['Pid']==0)
        removed=pod('rm',cid); need(removed==cid); shutil.rmtree(SCRATCH); return stopped,removed

    def absence(self,cid):
        def exists(k): return pod('container','exists',k,ok=(0,1),binary=True)[0]
        # A successful unfiltered listing distinguishes an empty match from a failed
        # query. systemctl can exit nonzero for an unmatched positional pattern.
        listing=subprocess.check_output(['systemctl','list-unit-files','--no-legend','--no-pager'],timeout=10,text=True)
        need(any(row.startswith('p0-appliance.service ') for row in listing.splitlines()))
        units=[row for row in listing.splitlines() if row.split() and row.split()[0].startswith(TX)]
        return dict(name=exists(TX),cid=exists(cid),units=units,scratch=['present'] if os.path.lexists(SCRATCH) else [])


def rows(ops,who,h): return ops.get(who,'torrents/info?hashes='+h)
def until(fn):
    end=time.monotonic()+90
    while True:
        x=fn()
        if x: return x
        need(time.monotonic()<end); time.sleep(.25)


def guest(ops,wire,phase):
    need(phase in ('first-use','reboot','restore'))
    req=wire.receive('begin'); nonce=req['nonce']; h=req['hash']; need(hexid(nonce) and hexid(h,40) and req['phase']==phase)
    wire.send('site',site=ops.site,image=ops.image,**({'local':ops.secret} if phase=='first-use' else {}))
    wire.receive('login-intent'); ops.login(RX)
    if phase=='first-use':
        wire.send('empty',**ops.inspect(nonce),directory=ops.directory(),rows=rows(ops,RX,h),prefs=ops.get(RX,'app/preferences'))
        seed=wire.receive('seed'); payload=base64.b64decode(seed['payload'],validate=True); torrent=base64.b64decode(seed['torrent'],validate=True)
        need(metadata(payload)==(torrent,h)); started=ops.create(payload); ops.login(TX)
        # Do not spend a seed import until the actual pair and disabled discovery are admitted.
        wire.send('pair',startedCid=started,**ops.inspect(nonce,True),file=ops.file(TX),directory=ops.directory(),rows=rows(ops,RX,h),
                  targetPrefs=ops.get(RX,'app/preferences'),seedPrefs=ops.get(TX,'app/preferences'))
        wire.receive('seed-import'); ops.add(TX,torrent)
        until(lambda:any(r['hash']==h and r['progress']==1 for r in rows(ops,TX,h)))
        wire.send('seed-ready',rows=rows(ops,TX,h),trackers=ops.get(TX,'torrents/trackers?hash='+h)); wire.receive('target-import'); ops.add(RX,torrent)
        initial=until(lambda:rows(ops,RX,h)); wire.send('empty-row',**ops.inspect(nonce,True),rows=initial,
            targetPrefs=ops.get(RX,'app/preferences'),seedPrefs=ops.get(TX,'app/preferences'),
            trackers=ops.get(RX,'torrents/trackers?hash='+h),seedTrackers=ops.get(TX,'torrents/trackers?hash='+h))
        attach=wire.receive('attach'); ops.attach(h,attach['endpoint'],attach['cid'])
        def transferring():
            peers=ops.get(RX,'sync/torrentPeers?hash='+h)['peers']; need(set(peers)<= {attach['endpoint']})
            return peers if peers and peers[attach['endpoint']]['downloaded']>=SIZE else None
        peers=until(transferring)
        def complete():
            row=rows(ops,RX,h); return row if len(row)==1 and row[0]['progress']==1 and max(row[0]['downloaded'],row[0]['downloaded_session'])>=SIZE else None
        wire.send('bytes',**ops.inspect(nonce,True),peers=peers,rows=until(complete),file=ops.file(RX))
        cmd=wire.receive('stop'); need(cmd['cid']==attach['cid']); stopped,cid=ops.remove(cmd['cid'])
        wire.send('stopped',**ops.inspect(nonce),stopped=stopped,removed=cid,absence=ops.absence(cid))
    else:
        cid=req['originalPeer']; need(hexid(cid)); wire.send('recovered',**ops.inspect(nonce),absence=ops.absence(cid),
            file=ops.file(RX),peers=ops.get(RX,'sync/torrentPeers?hash='+h)['peers'],rows=rows(ops,RX,h))
    wire.receive('closed')


if __name__=='__main__':
    try:
        need(__debug__ and os.geteuid()==0 and len(sys.argv)==6); os.umask(0o077)
        with open('/dev/virtio-ports/p0.disposable.qbt','r+b',buffering=0) as port: guest(Local(*sys.argv[1:]),Wire(port),sys.argv[1])
    except Exception: raise SystemExit('private fixture refused; no replay') from None
