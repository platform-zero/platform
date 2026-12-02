"""Inside the pristine lo-only browser namespace. Private anonymous pipes only."""
import hashlib
import imaplib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile


def main():
    assert __debug__ and os.getuid()==os.geteuid()==13000 and all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0,1))
    code=Path('/tmp/sf-code');sys.path.insert(0,str(code))
    result=phase_worker(sys.stdin.buffer.read(16385),code,Path('/tmp/sf-records'),Path('/tmp/sf-files'))
    sys.stdout.buffer.write(json.dumps(result,separators=(',',':')).encode())


def phase_worker(data,code,records,files, *, module=Path('/tmp/node_modules/playwright'),
                 browser=Path('/usr/lib/chromium/chromium')):
    import guest_seafile_identity as sf, guest_keycloak_browser as kc, guest_https_relay as relay, guest_owner_mail as mail
    sf.need(0<len(data)<=16384)
    msg=kc.read_json(data);phase=msg['phase'];first=phase=='install'
    sf.need(set(msg)=={'p','phase','roots','native','pins','browserPin'}|({'credentials'} if first else set()) and phase in sf.PHASES)
    p=msg['p'];roots={k:v.encode('ascii') for k,v in msg['roots'].items()};pins=msg['pins'];sf.need(set(pins)==set({'install':[],
        'reboot':['install','file'],'restore':['install','reboot','file']}[phase]))
    elf=msg['browserPin']
    install=pins.get('install');boot=pins.get('reboot');driver=code/'guest_seafile_driver.cjs'
    sf.projection(p)
    # Reach the exact JS service driver before any issuer exchange, including
    # on INSTALL. No URL, token, password, grant, or policy in this packet.
    source={'phase':phase,'site':p['site'],'actors':p['actors'],'records':str(files),'sourcePin':pins.get('file')}
    checked=subprocess.run(['/usr/bin/node',driver,'--check-source'],input=sf.raw(source),stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C'},timeout=10)
    sf.need(checked.returncode==0 and checked.stdout==b'seafile-source-checked\n')
    pin=sf.run(kc,relay,records=records,p=p,roots=roots,phase=phase,module=module,browser=browser,browser_sha=elf,
        install_pin=install,reboot_pin=boot,credentials=msg.get('credentials'),mail=mail if first else None)
    # sf.run's private NSS was destroyed. Independently re-admit these exact
    # origins in another empty NSS before the file-login fence releases a grant.
    with tempfile.TemporaryDirectory(prefix='sff-',dir='/tmp') as tmp:
        root=Path(tmp)
        with kc.isolated_environment(root) as dbs:
            kc.bind_namespace();relay.admit_browser(browser,elf,module)
            trusts=relay.relay_trust(kc,root,p['endpoints'],{k:roots[k] for k in sf.HOSTS.values()});kc.issuer_discovery(trusts['identity'][1]);kc.empty_nss(dbs)
            with relay.driver(kc,driver,module,browser,'untrusted') as pipe:sf.need(pipe.receive(90)=={'untrusted':'three-private-origins'})
            for ca,_ in trusts.values():
                for db in dbs:kc.local_command('/usr/bin/certutil','-A','-d','sql:'+str(db),'-n',ca.stem,'-t','C,,','-i',ca)
            stage='seafile-file-exchange'
            try:
                with relay.driver(kc,driver,module,browser,'journey') as pipe:
                    fpin=sf.file_exchange(kc,pipe,records=records,file_records=files,phase=phase,p=p,phase_pin=pin,
                        native=msg['native'],file_pin=pins.get('file'),install_pin=install,reboot_pin=boot)
                    stage='seafile-file-driver-exit'
            except sf.WitnessStopped:
                raise
            except Exception:
                raise sf.WitnessStopped(stage) from None
    result={'identity':pin,'file':fpin}
    if first:result['settledMail']=settled_mail(roots,p,msg['credentials'],sf)
    return result


def settled_mail(roots,p,credentials,sf):
    # The generated reader role has EXAMINE, not STATUS. Capture the three
    # counters from one read-only INBOX selection; never fetch a message here.
    counts=[]
    stage='seafile-mail-settlement-trust'
    try:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cadata=roots['mail'].decode('ascii'))
        for role in sf.ROLES:
            stage='seafile-mail-settlement-connect'
            with imaplib.IMAP4_SSL('mail',2993,ssl_context=context,timeout=10) as imap:
                stage='seafile-mail-settlement-peer'
                cert=imap.sock.getpeercert();sf.need(('DNS','mail') in cert['subjectAltName'] and
                    hashlib.sha256(imap.sock.getpeercert(True)).hexdigest()==p['mail']['leafDerSha256'])
                stage='seafile-mail-settlement-login'
                sf.need(imap.login(p['actors'][role]['login']+'@p0.home.arpa',credentials[role]['mailPassword'])[0]=='OK')
                stage='seafile-mail-settlement-status'
                status,exists=imap.select('INBOX',readonly=True);sf.need(status=='OK')
                stage='seafile-mail-settlement-count';sf.need(exists==[b'1'])
                stage='seafile-mail-settlement-uids'
                # imaplib.select flushes prior untagged responses. response() is
                # local: consume only UID metadata actually returned by EXAMINE.
                fields=[]
                for key in ('UIDNEXT','UIDVALIDITY'):
                    code,rows=imap.response(key)
                    sf.need(code==key and len(rows)==1 and type(rows[0]) is bytes and
                            re.fullmatch(rb'[1-9][0-9]{0,9}',rows[0]) and int(rows[0])<=0xffffffff)
                    fields.append(key.encode()+b' '+rows[0])
                counts.append(role.encode()+b':INBOX (MESSAGES '+exists[0]+b' '+b' '.join(fields)+b')')
                stage='seafile-mail-settlement-close'
    except Exception:
        # Never propagate a mailbox, response, socket error or IMAP text.
        raise sf.WitnessStopped(stage) from None
    return hashlib.sha256(b'\n'.join(counts)).hexdigest()


if __name__=='__main__':
    try: main()
    except BaseException: sys.exit(1)
