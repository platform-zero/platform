"""Install-only attended terminal rendezvous. No web listener, imported cookies or signing key in the runner.

The site operator, not the case, controls a dedicated nested compositor and a UV SSH security key.
The two detached signatures authorize opening that surface and attest FINISH after native ACKs;
neither is an HA state observation. No response on the socket is a default approval.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import tempfile

PROFILE = 'P0-COMMISSION-HOMEASSISTANT1'
KEY = Path('/etc/p0/qualification/homeassistant.allowed-signers')
NS = 'p0-homeassistant-participation-v1'
ROLE = 'home-supervisor'


def need(ok):
    if not ok: raise ValueError('home participation refused')


def sha(raw): return hashlib.sha256(raw).hexdigest()


def raw(x): return json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def unique(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out); out[k] = v
    return out


def read(p):
    need(p.is_absolute() and p.parent.resolve() == p.parent)
    with os.fdopen(os.open(p, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno()); need(s.st_uid==os.getuid() and stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=65536)
        b=f.read(65537);need(len(b)==s.st_size);return b


def save(p,b):
    need(p.is_absolute() and p.parent.resolve()==p.parent and p.parent.stat().st_uid==os.getuid() and stat.S_IMODE(p.parent.stat().st_mode)==0o700 and 0<len(b)<=65536)
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(b); f.flush(); os.fsync(f.fileno())
    d=os.open(p.parent,os.O_DIRECTORY|os.O_NOFOLLOW);os.fsync(d);os.close(d)


def public_authority():
    # Called outside the user namespace, before allocation. No key path or trust-on-first-use option.
    for p in [KEY,*KEY.parents]:
        s=p.lstat();need(p.resolve()==p and s.st_uid==0 and s.st_mode&0o022==0)
    need(KEY.is_file() and KEY.stat().st_size<=2048)
    b=KEY.read_bytes();need(re.fullmatch(rb'home-supervisor namespaces="p0-homeassistant-participation-v1" sk-ssh-ed25519@openssh.com [A-Za-z0-9+/=]+\n',b));return b


def verify(key,doc,signature):
    need(1<=len(signature)<=2048 and signature.startswith(b'-----BEGIN SSH SIGNATURE-----\n'))
    # OpenSSH allowed_signers has no verify-required option. Enforce both UV
    # and UP in the SK signature whose bytes ssh-keygen authenticates below.
    import base64
    lines=signature.strip().splitlines()
    need(lines[-1]==b'-----END SSH SIGNATURE-----'); blob=base64.b64decode(b''.join(lines[1:-1]),validate=True)
    def field(v):
        need(len(v)>=4); n=int.from_bytes(v[:4],'big');need(n<=len(v)-4);return v[4:4+n],v[4+n:]
    need(blob[:10]==b'SSHSIG\0\0\0\1'); payload=blob[10:]
    for _ in range(4): _,payload=field(payload)
    sig,tail=field(payload);alg,sig=field(sig); _,flags=field(sig)
    need(not tail and alg==b'sk-ssh-ed25519@openssh.com' and len(flags)==5 and flags[0]&5==5)
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp);(p/'authority').write_bytes(key);(p/'signature').write_bytes(signature)
        r=subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(p/'authority'),'-I',ROLE,'-n',NS,'-s',str(p/'signature')],input=doc,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        need(r.returncode==0)


def decision(root,stage,binding,key,*,on_open=None):
    need(stage in ('open','finish') and root.name=='homeassistant' and root.parent.name=='vm' and re.fullmatch('[0-9a-f]{64}',binding))
    request={'profile':PROFILE,'stage':stage,'binding':binding,'nonce':secrets.token_hex(32)}
    save(root/(stage+'.challenge'),raw(request)); endpoint=root/'participant.sock';need(not os.path.lexists(endpoint))
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(endpoint));os.chmod(endpoint,0o600);listener.listen(1);listener.settimeout(600)
        try:
            conn,_=listener.accept()
            with conn:
                conn.settimeout(180);conn.sendall(raw(request));b,_,flags,_=conn.recvmsg(4096);need(not flags)
                choice,signature=b.split(b'\n',1);need(choice in (b'approve',b'decline'))
                verify(key,raw(dict(request,decision=choice.decode())),signature)
                save(root/(stage+'.receipt'),b);need(choice==b'approve')
                if stage=='open':
                    need(on_open is not None);conn.sendall(raw(on_open()))
                return sha(b)
        finally: endpoint.unlink()


def retained(root,stage,binding,key):
    request=json.loads(read(root/(stage+'.challenge')),object_pairs_hook=unique)
    need(set(request)=={'profile','stage','binding','nonce'} and request['profile']==PROFILE and request['stage']==stage and request['binding']==binding and re.fullmatch('[0-9a-f]{64}',request['nonce']))
    receipt=read(root/(stage+'.receipt'));choice,signature=receipt.split(b'\n',1);need(choice==b'approve')
    verify(key,raw(dict(request,decision='approve')),signature);return sha(receipt)


def participate(root,stage,handle):
    # Explicit human-only CLI; never called from the runner. The SK handle is local to the operator.
    with open('/dev/tty',encoding='ascii') as tty, open('/dev/tty','w',encoding='ascii') as prompt, socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        need(tty.isatty() and os.tcgetpgrp(tty.fileno())==os.getpgrp() and stage in ('open','finish'))
        conn.settimeout(180);conn.connect(str(root/'participant.sock'));doc=conn.recv(4096)
        need(doc==read(root/(stage+'.challenge')));q=json.loads(doc,object_pairs_hook=unique)
        need(q['profile']==PROFILE and q['stage']==stage)
        prompt.write(f"{PROFILE} {stage}: {q['binding']}\nOnly approve your own fresh disposable home and dedicated private display. FINISH attests that you made the onboarding and regular-user choices in the stock UI. Type approve or decline: ");prompt.flush()
        value=tty.readline(16).strip();need(value in ('approve','decline'))
        sig=subprocess.run(['/usr/bin/ssh-keygen','-Y','sign','-f',str(handle),'-n',NS],input=raw(dict(q,decision=value)),stdout=subprocess.PIPE,check=True,timeout=120).stdout
        conn.sendall(value.encode()+b'\n'+sig)
        if value=='approve' and stage=='open':
            native=json.loads(conn.recv(1024),object_pairs_hook=unique);need(set(native)=={'labowner','homereader'} and all(re.fullmatch('[0-9a-f]{64}',v) for v in native.values()))
            # Operator's foreground terminal ONLY, no stdout, argv, reports or capture. New dedicated values, not existing site credentials.
            prompt.write('\033[?1049hEnter only in the selected stock Home Assistant forms on the private display:\n');
            try:
                for login,pwd in native.items():prompt.write(f'{login}: {pwd}\n')
                prompt.write('Press Enter when done.');prompt.flush();tty.readline(2)
            finally:prompt.write('\033[2J\033[?1049l');prompt.flush()

if __name__=='__main__':
    import sys
    try:
        need(len(sys.argv)==4);participate(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]))
    except Exception: sys.exit('Home participant refused')
