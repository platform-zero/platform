#!/usr/bin/python3 -IB
"""Qualification observer, fixed mounted guest only. No listening socket, login,
content request, raw inspect/config export, network enumeration or journal output.
Only the existing selected network/TLS endpoints enter the isolated relay.
"""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import ssl
import subprocess
import sys
import uuid
import zlib

HOSTS=tuple(n+'.p0.home.arpa' for n in ('auth','keycloak-auth','ntfy','ntfy-native'))
ROLES={'subscriber':('ntfy-subscriber','ntfyreader'),'nonsubscriber':('ntfy-visitor','ntfyvisitor')}


def need(ok):
    if not ok:raise ValueError('observer refused')


def quiet(*args):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    need(p.returncode==0 and len(p.stdout)<=65536);return p.stdout


def inspect(name,fmt):return quiet('/usr/bin/podman','--remote=false','inspect','--type','container','--format',fmt,'p0v3-vm-'+name).decode().strip()


def endpoint(ip,port,name,ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cadata=ca)
    with socket.create_connection((ip,port),timeout=8) as s,ctx.wrap_socket(s,server_hostname=name) as tls:
        need(('DNS',name) in tls.getpeercert()['subjectAltName']);return hashlib.sha256(tls.getpeercert(True)).hexdigest()


def service_ip(service,network):
    ip=inspect(service,'{{with index .NetworkSettings.Networks "p0v3-vm-net-'+network+'"}}{{.IPAddress}}{{end}}');v=ipaddress.IPv4Address(ip)
    need(any(v in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')));return ip


def selected_json(site,name):
    need(name in ('caddy.json','identity-realm.json'));path=site/'inputs'/name
    need(path.resolve(strict=True)==path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_mode&0o222 and 0<st.st_size<=4*1024*1024);b=f.read(st.st_size+1);need(len(b)==st.st_size)
    return json.loads(b)


def routes(site):
    # Bind the rendered, recipe-checked pair to the actual running Caddy
    # config via loopback in its namespace; GET precisely the two indices.
    source=selected_json(site,'caddy.json')['apps']['http']['servers']['srv0']['routes']
    pid=inspect('caddy','{{.State.Pid}}');need(re.fullmatch(r'[1-9][0-9]*',pid)); pair=[]
    for host in HOSTS[2:]:
        ids=[i for i,r in enumerate(source) if r.get('match')==[{'host':[host]}]];need(len(ids)==1);i=ids[0]
        effective=json.loads(quiet('/usr/bin/nsenter','--net=/proc/'+pid+'/ns/net','--','/usr/bin/python3','-IB',__file__,'route',str(i)))
        need(effective==source[i]);pair.append(effective)
    need(inspect('caddy','{{.State.Pid}}')==pid);return json.dumps(pair,separators=(',',':'),sort_keys=True)


def observe(n,phase,work):
    first=phase=='first-use';need(first or phase in ('reboot','restore'));n.directory(work);site=n.SITE
    need(site.is_mount() and work.parent==Path('/run') and work.name.startswith('p0-browser.'));n.cmd([n.LIB/'site-commission','verify',site])
    o=n.Original(site,n.BUNDLE,n.RUN,(n.LIB/'ntfy-contract.json').read_bytes());seal,rows=o.verify();need(len(rows)==(0 if first else 1))
    if not first:need(n.read(o.home/'publisher-issued')==n.raw(seal['publisher']) and not os.path.lexists(n.RUN/'publisher'))
    desc=inspect('ntfy','{{.Image}} {{.State.Running}}');need(desc.removeprefix('sha256:')==n.IMAGE+' true')
    mounts=inspect('ntfy','{{range .Mounts}}{{println .Source .Destination .RW}}{{end}}').splitlines()
    for dest,src,rw in [('/run/secrets/ntfy.yml',site/'inputs/ntfy-config.yml','false'),('/var/cache/ntfy',o.volume,'true')]:
        need([l.split() for l in mounts if len(l.split())==3 and l.split()[1]==dest]==[[str(src),dest,rw]])
    # Caddy must resolve the admitted dial to this exact selected container.
    ntfy_ip=service_ip('ntfy','ntfy-web');pid=inspect('caddy','{{.State.Pid}}');need(re.fullmatch('[1-9][0-9]*',pid))
    resolved=quiet('/usr/bin/podman','--remote=false','exec','p0v3-vm-caddy','getent','hosts','ntfy').decode().splitlines();need(resolved and all(l.split()[0]==ntfy_ip for l in resolved))
    pair=routes(site);need(inspect('caddy','{{.State.Pid}}')==pid)
    cas={name:p.read_text('ascii') for name,p in [('identity',site/'inputs/identity-ca.pem'),('caddy',site/'volumes/caddy-data/caddy/pki/authorities/local/root.crt')]};ip=service_ip('caddy','identity-web')
    eps={}
    for i,h in enumerate(HOSTS):
        a='identity' if not i else 'caddy';eps[h]={'authority':a,'caSha256':n.sha(cas[a].encode()),'leafDerSha256':endpoint(ip,443,h,cas[a])}
    actors={};grants={}
    def access(field):
        dest=work/'original-role';quiet(n.LIB/'owner-access',field,dest);b=n.read(dest);dest.unlink();return b.decode('ascii').splitlines()
    for role,(field,login) in ROLES.items():
        need(quiet(n.LIB/'site-commission','value',site,field)==login.encode());sub=str(uuid.UUID(bytes=n.read(site/'site-render/slots'/(field+'-sub'))[:16],version=4))
        actors[role]={'login':login,'subject':sub,'email':login+'@p0.home.arpa'};need(actors[role]==seal['actors'][field])
        # Recovery reads retained host credentials, not new guest handoffs.
        if first:
            lhs,native,t=access(field+'-token');need(lhs=='issuer-login='+login and native=='native-login='+field and t.startswith('personal-token='));token=t[15:];need(n.sha(token.encode())==seal['tokens'][field]);grants[role]={'token':token}
            for kind in ('issuer','mailbox'):
                a,b=access(field+'-'+kind);need(a=='login='+login+('@p0.home.arpa' if kind=='mailbox' else '') and re.fullmatch('initial-password=[0-9a-f]{64}',b));grants[role][kind]=b.split('=')[1]
    packet={'phase':phase,'site':seal['binding'][0],'policy':seal['binding'][1],'seal':n.sha(n.raw(seal)), 'pins':seal['tokens'],'publisherPin':seal['publisher'],
            'actors':actors,'ca':cas,'endpoints':eps,'pair':pair,'cache':rows}
    if first:
        ca=(site/'inputs/mail-ca.pem').read_text('ascii');mailip=service_ip('mail','identity-mail');packet['mail']={'ca':ca,'leaf':endpoint(mailip,2993,'mail',ca)}
        dest=work/'publisher';o.take_publisher(dest);packet.update(grants=grants,publisher=n.read(dest).decode());dest.unlink()
    payload=zlib.compress(n.raw(packet),9);need(0<len(payload)<=16384);n.save(work/'handoff',payload)


def main():
    need(os.getuid()==os.geteuid()==0);os.umask(0o077)
    if len(sys.argv)==3 and sys.argv[1]=='route':
        need(re.fullmatch(r'[0-9]{1,3}',sys.argv[2]) and not sys.stdout.isatty());c=http.client.HTTPConnection('127.0.0.1',2019,timeout=5)
        c.request('GET','/config/apps/http/servers/srv0/routes/'+sys.argv[2]);r=c.getresponse();b=r.read(49153);need(r.status==200 and len(b)<=49152);sys.stdout.buffer.write(b);return
    from types import SimpleNamespace
    need(len(sys.argv)==3);observe(SimpleNamespace(**runpy.run_path('/usr/libexec/p0/ntfy-original')),sys.argv[1],Path(sys.argv[2]))


if __name__=='__main__':
    try:main()
    except Exception:sys.exit('ntfy observer refused')
