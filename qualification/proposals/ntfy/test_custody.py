"""Actual guest entry/owner-access selectors, tmpfs-only roots in a fresh user & mount namespace."""
import os
import json
import uuid
import sqlite3
import zlib
from contextlib import closing
import ntfy_observe as obs
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch
import ntfy_original as n
from test_original import NativeCLI,realm

HERE=Path(__file__).resolve().parent


class Mounts(unittest.TestCase):
    def test_protected_handoffs(self):
        # Launcher mounted tmpfs in this PRIVATE namespace before this process.
        mapping=[tuple(map(int,line.split())) for line in Path('/proc/self/uid_map').read_text().splitlines()];self.assertTrue(any(a==0 and b!=0 and c==1 for a,b,c in mapping))
        for path in ('/var/lib','/run','/usr/share','/usr/libexec'):
            self.assertEqual(set(sp.check_output(['findmnt','-n','-o','FSTYPE','--mountpoint',path]).splitlines()),{b'tmpfs'})
        n.LIB.mkdir();n.BUNDLE.mkdir();n.SITE.mkdir();sp.run(['mount','-t','tmpfs','-o','mode=0700','tmpfs',n.SITE],check=True)
        for before,after in [('site-commission.sh','site-commission'),('owner-access.sh','owner-access'),('ntfy_original.py','ntfy-original'),('native-contract.json','ntfy-contract.json')]:
            dest=n.LIB/after;shutil.copyfile(HERE/before,dest);dest.chmod(0o444 if after.endswith('json') else 0o755)
        for d in ('site-ntfy-templates','site-mail-templates'):(n.BUNDLE/d).mkdir()
        for f in ('identity-realm.json','identity-runtime.env','mail-seed.json','mail-users.json','ntfy-config.yml','caddy.json'):(n.BUNDLE/'site-ntfy-templates'/f).touch()
        (n.BUNDLE/'site-policy.list').touch();(n.SITE/'inputs').mkdir(mode=0o700)
        policy=b'P0-COMMISSION-NTFY1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nntfy-subscriber=ntfyreader\nntfy-visitor=ntfyvisitor\nLocal control only\n'
        def tool(name,*args,data=b'',ok=True):
            r=sp.run([n.LIB/name,*args],input=data,timeout=4,stdout=sp.PIPE,stderr=sp.DEVNULL);self.assertEqual(r.returncode==0,ok);return r.stdout
        tool('site-commission','enroll',n.SITE,data=policy);tool('site-commission','enroll',n.SITE,data=policy.replace(b'ntfyreader',b'anotherperson'),ok=False)
        for d in ('volumes','volumes/ntfy','site-render','site-render/slots','ntfy-original'):(n.SITE/d).mkdir(mode=0o700)
        os.chown(n.SITE/'volumes/ntfy',65532,65532);sid=b'00000000-0000-4000-8000-000000000003\n';n.save(n.SITE/'site-id',sid);n.save(n.SITE/'.site-id.sha256',(n.sha(sid)+'  -\n').encode());n.save(n.SITE/'site-render/complete',b'control');n.save(n.SITE/'ntfy-original/authorized',n.sha(policy).encode());n.RUN.mkdir(mode=0o700);n.save(n.RUN/'fresh',n.sha(policy).encode())
        config=b'listen-http: ":8080"\nbase-url: "https://ntfy.p0.home.arpa"\ncache-file: /var/cache/ntfy/cache.db\nattachment-cache-dir: /var/cache/ntfy/attachments\nauth-file: /var/cache/ntfy/auth.db\nauth-default-access: deny-all\nenable-signup: false\nenable-login: false\ncache-duration: 168h\n'
        n.save(n.SITE/'inputs/ntfy-config.yml',config);os.chown(n.SITE/'inputs/ntfy-config.yml',65532,65532);(n.BUNDLE/'images.tsv').write_text('ntfy.oci\t'+n.IMAGE+'\n')
        realm(n.SITE);adapter=n.Original(n.SITE,n.BUNDLE,n.RUN,(n.LIB/'ntfy-contract.json').read_bytes());cli=NativeCLI(adapter.sql);original=n.cmd
        with patch.object(n,'cmd',lambda a,*data:cli(a,*data) if str(a[0])=='/usr/bin/podman' else original(a,*data)):
            n.main(['install',str(n.SITE),str(n.BUNDLE)])
        (n.SITE/'inputs/identity-realm.json').unlink() # initializer retired bootstrap; verification must not require or recreate it
        tool('ntfy-original','prestart',n.SITE);tool('ntfy-original','install',n.SITE,n.BUNDLE,ok=False)
        with tempfile.TemporaryDirectory(dir='/run',prefix='p0-browser.') as wd:
            for i,(name,login) in enumerate(zip(n.PEOPLE,('ntfyreader','ntfyvisitor'))):
                for role in ('issuer','mailbox','token'):
                    k=name+'-'+role;dest=Path(wd)/k
                    self.assertEqual(tool('owner-access',k,dest),b'');b=n.read(dest).splitlines();tool('owner-access',k,dest,ok=False)
                    if role=='token':self.assertEqual(b,[('issuer-login='+login).encode(),('native-login='+name).encode(),b'personal-token='+n.read(adapter.home/k)])
                    else:self.assertEqual(b[0],('login='+login+('@p0.home.arpa' if role=='mailbox' else '')).encode())
            self.observer(adapter,Path(wd))
            tool('owner-access','ntfy-publisher-token',Path(wd)/'no',ok=False)
            original=n.read(adapter.home/'ntfy-visitor-token');(adapter.home/'ntfy-visitor-token').unlink();tool('ntfy-original','verify',n.SITE,n.BUNDLE,ok=False);tool('owner-access','ntfy-visitor-token',Path(wd)/'no',ok=False);self.assertFalse((adapter.home/'ntfy-visitor-token').exists())


    def observer(self,o,work):
        inputs=n.SITE/'inputs';users=[];routes=[dict(match=[dict(host=[h])]) for h in obs.HOSTS[2:]]
        n.save(inputs/'caddy.json',n.raw(dict(apps=dict(http=dict(servers=dict(srv0=dict(routes=routes)))))))
        for p in ('inputs/identity-ca.pem','inputs/mail-ca.pem','volumes/caddy-data/caddy/pki/authorities/local/root.crt'):
            dest=n.SITE/p;dest.parent.mkdir(exist_ok=True,parents=True);n.save(dest,b'Model CA')
        def inspect(name,fmt):
            if fmt=='{{.State.Pid}}':return '101'
            if '.Mounts' in fmt:return f'{inputs}/ntfy-config.yml /run/secrets/ntfy.yml false\n{o.volume} /var/cache/ntfy true'
            if '.NetworkSettings' in fmt:return '10.0.0.2'
            assert fmt=='{{.Image}} {{.State.Running}}' and name=='ntfy';return 'sha256:'+n.IMAGE+' true'
        actual=obs.quiet
        def outside(*args):
            if args[0]=='/usr/bin/nsenter':return n.raw(routes[int(args[-1])])
            if args[0]=='/usr/bin/podman':return b'10.0.0.2 ntfy'
            return actual(*args)
        with patch.object(obs,'endpoint',return_value='e'*64),patch.object(obs,'quiet',outside),patch.object(obs,'inspect',inspect):
            for phase in ('first-use','reboot','restore'):
                if phase=='reboot':
                    with closing(sqlite3.connect(o.volume/'cache.db')) as db:
                        cols=db.execute('PRAGMA table_info(messages)');vs={r[1]:1 if 'INT' in r[2] else '' for r in cols};vs.update(mid='ControlID001',sequence_id='original',event='message',topic=n.TOPIC,message='control',time=1,expires=604801);db.execute('INSERT INTO messages('+','.join(vs)+') VALUES('+','.join('?' for _ in vs)+')',list(vs.values()));db.commit()
                obs.observe(n,phase,work);dest=work/'handoff';p=json.loads(zlib.decompress(n.read(dest)));dest.unlink();self.assertEqual(p['phase'],phase);self.assertEqual(p['site'],o.binding()[0]);self.assertEqual(set(p['actors']),set(obs.ROLES));self.assertEqual(json.loads(p['pair']),routes)
                self.assertEqual(set(p) & {'mail','grants','publisher'},{'mail','grants','publisher'} if phase=='first-use' else set());self.assertEqual(len(p['cache']),int(phase!='first-use'))


if __name__=='__main__':unittest.main()
