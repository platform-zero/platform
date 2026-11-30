"""Inside the pristine lo-only browser namespace. Private anonymous pipes only."""
import hashlib
import imaplib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile


def main():
    assert __debug__ and os.getuid()==13000 and not os.isatty(0) and not os.isatty(1)
    code=Path('/tmp/sf-code');sys.path.insert(0,str(code))
    import guest_seafile_identity as sf, guest_keycloak_browser as kc, guest_https_relay as relay, guest_owner_mail as mail
    msg=kc.read_json(sys.stdin.buffer.read(16385));phase=msg['phase'];first=phase=='install'
    sf.need(set(msg)=={'p','phase','roots','native','pins','browserPin'}|({'credentials'} if first else set()) and phase in sf.PHASES)
    p=msg['p'];roots={k:v.encode('ascii') for k,v in msg['roots'].items()};pins=msg['pins'];sf.need(set(pins)==set({'install':[],
        'reboot':['install','file'],'restore':['install','reboot','file']}[phase]))
    module=Path('/tmp/node_modules/playwright');browser=Path('/usr/lib/chromium/chromium');elf=msg['browserPin']
    records=Path('/tmp/sf-records');files=Path('/tmp/sf-files');install=pins.get('install');boot=pins.get('reboot')
    pin=sf.run(kc,relay,records=records,p=p,roots=roots,phase=phase,module=module,browser=browser,browser_sha=elf,
        install_pin=install,reboot_pin=boot,credentials=msg.get('credentials'),mail=mail if first else None)
    # sf.run's private NSS was destroyed. Independently re-admit these exact
    # origins in another empty NSS before the file-login fence releases a grant.
    with tempfile.TemporaryDirectory(prefix='sff-',dir='/tmp') as tmp:
        root=Path(tmp)
        with kc.isolated_environment(root) as dbs:
            kc.bind_namespace();relay.admit_browser(browser,elf,module)
            trusts=relay.relay_trust(kc,root,p['endpoints'],{k:roots[k] for k in sf.HOSTS.values()});kc.issuer_discovery(trusts['identity'][1]);kc.empty_nss(dbs)
            driver=code/'guest_seafile_driver.cjs'
            with relay.driver(kc,driver,module,browser,'untrusted') as pipe:sf.need(pipe.receive(90)=={'untrusted':'three-private-origins'})
            for ca,_ in trusts.values():
                for db in dbs:kc.local_command('/usr/bin/certutil','-A','-d','sql:'+str(db),'-n',ca.stem,'-t','C,,','-i',ca)
            with relay.driver(kc,driver,module,browser,'journey') as pipe:
                fpin=sf.file_exchange(kc,pipe,records=records,file_records=files,phase=phase,p=p,phase_pin=pin,
                    native=msg['native'],file_pin=pins.get('file'),install_pin=install,reboot_pin=boot)
    result={'identity':pin,'file':fpin}
    if first:
        # Settled store checkpoint: read-only STATUS, not another retrieval,
        # redemption, resend, or a recovery credential. Keep mailbox values private.
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cadata=roots['mail'].decode('ascii'))
        counts=[]
        for role in sf.ROLES:
            with imaplib.IMAP4_SSL('mail',2993,ssl_context=context,timeout=10) as imap:
                cert=imap.sock.getpeercert();sf.need(('DNS','mail') in cert['subjectAltName'] and
                    hashlib.sha256(imap.sock.getpeercert(True)).hexdigest()==p['mail']['leafDerSha256'])
                sf.need(imap.login(p['actors'][role]['login']+'@p0.home.arpa',msg['credentials'][role]['mailPassword'])[0]=='OK')
                status,rows=imap.status('INBOX','(MESSAGES UIDNEXT UIDVALIDITY)');sf.need(status=='OK' and len(rows)==1)
                row=rows[0];sf.need(len(row)<180 and re.search(rb'\bMESSAGES 1\b',row) and re.search(rb'\bUIDNEXT [1-9][0-9]*\b',row) and
                                   re.search(rb'\bUIDVALIDITY [1-9][0-9]*\b',row));counts.append(role.encode()+b':'+row)
        result['settledMail']=hashlib.sha256(b'\n'.join(counts)).hexdigest()
    sys.stdout.buffer.write(sf.raw(result))  # only to supervising process, after both drivers have exited


if __name__=='__main__':
    try: main()
    except BaseException: sys.exit(1)
