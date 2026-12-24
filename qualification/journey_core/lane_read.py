"""Installed sibling observation: one pinned owner, host and already-running lane.

The client gets a short-lived inspection certificate, never an SSH CA or a
workload grant. The observation is deliberately not lifecycle or app credit.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time
from uuid import UUID

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from ca_custody import SITE,PREPARED,GRANTS,PLAN,site_id,register,verified_read
from journey_registry import unique

KEY='workplace.read-lane'
HOST='10.77.0.2'
CERT='ssh-ed25519-cert-v01@openssh.com'
# Exit codes only. Never emit the SSH transcript, error text or key material.
OUTCOMES={40:'ssh-host',41:'ssh-denied',42:'ssh-busy',43:'ssh-state',44:'ssh-entry',
          45:'ssh-link',46:'ssh-command',47:'ssh-reply',48:'ssh-timeout',119:'confinement'}


def scope():
    raw=PLAN.read_bytes()
    plan=json.loads(raw,object_pairs_hook=unique)
    if (os.path.lexists('/usr/share/p0/domain.json') or plan['schema']!=1 or
            sum(row['id']=='workplace.lifecycle' and row['client']=='lifecycle' for row in plan['functional'])!=1 or
            sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,'workplace-roster'],timeout=5)!=b'enrolled'):
        raise PermissionError('not a commissioned Workplace site')
    return dict(site=site_id(SITE,PREPARED),journey=KEY,planSha256=hashlib.sha256(raw).hexdigest())


def validate(record):
    root=scope()
    if (not isinstance(record,dict) or set(record)!=set(root)|{'issuer','sub','uid','lane','hostKey','authority'} or
            any(record[key]!=value for key,value in root.items()) or
            not re.fullmatch(r'https://[a-z0-9.-]+/realms/[a-z0-9-]+',record['issuer']) or
            type(record['uid']) is not int or not 10000<=record['uid']<20000 or
            any(str(UUID(record[k]))!=record[k] for k in ('sub','lane')) or UUID(record['lane']).version!=4 or
            not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',record['authority']) or
            not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}',record['hostKey'])):
        raise PermissionError('invalid lane binding')
    wire=base64.b64decode(record['hostKey'].split()[1],validate=True)
    if (not wire.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20') or
            fingerprint(wire)==record['authority']):
        raise PermissionError('invalid host key or shared authority')


def fingerprint(wire):
    return 'SHA256:'+base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip('=')


def link(record):
    validate(record)
    route,=json.loads(sp.check_output(['ip','-j','-4','route','get',HOST],timeout=5))
    nic=route['dev']
    if (not re.fullmatch('[a-zA-Z0-9_-]{1,15}',nic) or route.get('gateway') or route['prefsrc']!='10.77.0.1' or
            (Path('/sys/class/net')/nic/'address').read_text().strip()!='52:54:00:50:00:03'):
        raise PermissionError('wrong private link')
    return nic


def enroll(record):
    validate(record)
    register(SITE,GRANTS,KEY,record,lambda:link(record))


def admit(raw):
    data=json.loads(raw,object_pairs_hook=unique)
    now=int(time.time())
    if (set(data)!={'binding','until','key','certificate'} or type(data['until']) is not int or
            not now+60<data['until']<=now+300 or
            not re.fullmatch(r'-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END OPENSSH PRIVATE KEY-----\n',data['key']) or
            not re.fullmatch(re.escape(CERT)+r' [A-Za-z0-9+/=]+(?: [a-z0-9-]+)?\n?',data['certificate'])):
        raise PermissionError('invalid observation grant')
    validate(data['binding'])
    return data['binding']


def prepare(home,data):
    record=data['binding']
    for name,value in (('key',data['key']),('key-cert.pub',data['certificate']),('known','sibling '+record['hostKey']+'\n')):
        with open(home/name,'x',opener=lambda p,f:os.open(p,f,0o600)) as file: file.write(value)
    def sshkey(*args):
        return sp.check_output(['ssh-keygen',*args],cwd=home,env={'LC_ALL':'C','TZ':'UTC','PATH':'/usr/bin:/bin'},
                               timeout=5,stdin=sp.DEVNULL,stderr=sp.DEVNULL,text=True)
    pub=sshkey('-y','-P','','-f','key').split()
    if pub[0]!='ssh-ed25519':raise PermissionError('unexpected private key type')
    fp=fingerprint(base64.b64decode(pub[1],validate=True))
    principal='wp-'+hashlib.sha256((record['issuer']+'\0'+record['sub']).encode()).hexdigest()
    lines=[line.strip() for line in sshkey('-L','-f','key-cert.pub').splitlines()]
    if (len(lines)!=11 or lines[1:5]!=['Type: '+CERT+' user certificate','Public key: ED25519-CERT '+fp,
            'Signing CA: ED25519 '+record['authority']+' (using ssh-ed25519)','Key ID: "ca-read"'] or
            not re.fullmatch(r'Serial: [0-9]+',lines[5]) or lines[7:]!=['Principals:',principal,'Critical Options: (none)','Extensions: (none)'] or
            fp in (record['authority'],fingerprint(base64.b64decode(record['hostKey'].split()[1])))):
        raise PermissionError('unexpected certificate or principal')
    def stamp(seconds):return datetime.fromtimestamp(seconds,timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
    start,sep,end=lines[6].partition(' to ')
    now=int(time.time())
    if (not sep or end!=stamp(data['until']) or not now+45<data['until']<=now+300 or
            not 'Valid: from '+stamp(data['until']-330)<=start<='Valid: from '+stamp(now)):
        raise PermissionError('wrong certificate window')


def run(phase,*,assessment):
    from installed import transport
    phase('transport')
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp,transport(sibling=True):
        home=Path(tmp)
        phase('grant')
        with verified_read(SITE,GRANTS,KEY,admit,link,assessment=assessment) as raw:
            data=json.loads(raw,object_pairs_hook=unique)
            check_client(home,data,phase)
    phase('cleanup')


def check_client(home,data,phase):
    from fresh import Local,launch,matches_receipt
    prepare(home,data)
    phase('launch')
    result=launch([sys.executable,'-IB',HERE/'lane_read.py'],returning=True,timeout=35,
                  env=dict(HOME=str(home),PW_SITE=str(home)),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    if result.returncode:
        phase(OUTCOMES.get(result.returncode,'launch'))
        raise RuntimeError('inspection incomplete')
    phase('receipt')
    record=data['binding']
    expected=f"{record['uid']} {record['lane']} running\n".encode('ascii')
    if not matches_receipt(home/'observed',expected,uid=Local.client_uid(None)):
        raise RuntimeError('wrong sibling lane')


def inspect(home):
    # The client does not receive the expected UID or lane ID as command input.
    # OpenSSH filters the signing identity as well as the certificate. Keeping
    # just the cert algorithm discards the Ed25519 private key before signing.
    # The pinned Workplace sshd accepts only certificates; no raw key store.
    cmd=['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none',
         '-o','ConnectionAttempts=1','-o','ConnectTimeout=8','-o','StrictHostKeyChecking=yes','-o','HostKeyAlias=sibling',
         '-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no','-o','UserKnownHostsFile='+str(home/'known'),
         '-o','PubkeyAcceptedAlgorithms='+CERT+',ssh-ed25519','-o','CertificateFile='+str(home/'key-cert.pub'),'-i',str(home/'key'),
         '-p','2222','caowner@127.0.0.1','worklane observe assurance']
    try:
        result=sp.check_output(cmd,timeout=22,stdin=sp.DEVNULL,stderr=sp.PIPE)
    except sp.CalledProcessError as error:
        for code,markers in [(40,(b'Host key verification failed',b'REMOTE HOST IDENTIFICATION HAS CHANGED')),
                             (41,(b'Permission denied (publickey',)),(42,(b'worklane: busy',)),
                             (43,(b'worklane: not running',b'worklane: not active',b'worklane: replacement pending')),
                             (44,(b'worklane: inspection only',)),
                             (45,(b'Connection refused',b'Connection reset',b'Connection closed',b'Connection timed out'))]:
            if any(marker in (error.stderr or b'') for marker in markers):raise SystemExit(code) from None
        raise SystemExit(46) from None
    if not re.fullmatch(rb'1[0-9]{4} [a-f0-9-]{36} running\n',result):raise SystemExit(47)
    with (home/'observed').open('xb') as out:out.write(result)


if __name__=='__main__':
    if not os.getuid() or os.environ.get('PW_CA_FRESH') or not Path('/run/.containerenv').is_file():raise SystemExit(2)
    try:inspect(Path(os.environ['PW_SITE']))
    except sp.TimeoutExpired:sys.exit(48)
