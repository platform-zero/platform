"""Run under the isolated mapped-root control script, never against /var/lib/p0."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from contextlib import closing
import ntfy_original as n

HERE=Path(__file__).resolve().parent


class NativeCLI:
    """External container double. It consumes the *actual* argv/FD, and uses
    the selected ELF's DDL. No product code, password check or token generator.
    """
    def __init__(self,sql): self.sql=sql;self.calls=[]
    def __call__(self,argv,data=None):
        assert argv[:9]==['/usr/bin/podman','--remote=false','run','--rm','--pull=never','--network=none','--log-driver=none','--cap-drop=all','--security-opt=no-new-privileges']
        assert 'sha256:'+n.IMAGE in argv and '--read-only' in argv and '--user=65532:65532' in argv
        stage=Path(argv[argv.index('-v')+1].split(':')[0]);kind,config,*args=argv[argv.index('ntfy-stage')+1:];assert config=='--config=/run/secrets/ntfy.yml'
        assert not data or data.strip().decode() not in repr(argv); self.calls.append((kind,*args))
        path=stage/'auth.db';fresh=not path.exists()
        with closing(sqlite3.connect(path)) as db:
            if fresh:n.ddl(self.sql,'auth',db)
            if kind=='user':
                action,role,user=args;assert action=='add' and role=='--role=user' and len(data)==65
                db.execute("INSERT INTO user(id,user,pass,role,sync_topic,provisioned,created) VALUES(?,?,?,'user','mock-sync',0,1)",(user,user,'$2a$12$'+('x' if user==n.PUB else 'y' if user==n.PEOPLE[0] else 'z')*53))
            elif kind=='access':
                user,topic,mode=args;assert data is None and topic==n.TOPIC and mode in ('ro','wo');db.execute('INSERT INTO user_access VALUES(?,?,?,?,NULL,0)',(user,topic,mode=='ro',mode=='wo'))
            else:
                action,label,user=args;assert kind=='token' and action=='add' and label=='--label='+user and data is None
                # Fixed control-only wire strings; never registered at any product.
                token='tk_'+('X' if user==n.PEOPLE[0] else 'Y')*29
                db.execute('INSERT INTO user_token VALUES(?,?,?,0,\'invalid\',0,0)',(user,token,user));db.commit();return b'',f'token {token} created for user {user}, never expires\n'.encode()
            db.commit();return b'',b''


class Control(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/run');self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name)
        site=root/'site';site.mkdir();bundle=root/'bundle';bundle.mkdir();self.site=site
        for p in ('volumes','inputs','site-render','ntfy-original','volumes/ntfy'):(site/p).mkdir(mode=0o700)
        os.chown(site/'volumes/ntfy',65532,65532);pol=b'P0-COMMISSION-NTFY1\n';sid=b'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n'
        for name,val in [('commission.policy',pol),('site-id',sid),('site-render/complete',b'control'),('ntfy-original/authorized',n.sha(pol).encode())]:n.save(site/name,val)
        for name,val in [('inputs/.commission.sha256',pol),('.site-id.sha256',sid)]:n.save(site/name,(n.sha(val)+'  -\n').encode())
        n.save(site/'inputs/ntfy-config.yml',b'listen-http: ":8080"\nbase-url: "https://ntfy.p0.home.arpa"\ncache-file: /var/cache/ntfy/cache.db\nattachment-cache-dir: /var/cache/ntfy/attachments\nauth-file: /var/cache/ntfy/auth.db\nauth-default-access: deny-all\nenable-signup: false\nenable-login: false\ncache-duration: 168h\n');os.chown(site/'inputs/ntfy-config.yml',65532,65532)
        (bundle/'images.tsv').write_text('ntfy.oci\t'+n.IMAGE+'\n');self.o=n.Original(site,bundle,root/'run',(HERE/'native-contract.json').read_bytes());self.cli=NativeCLI(self.o.sql)
        self.o.run.mkdir(mode=0o700);n.save(self.o.run/'fresh',n.sha(pol).encode())
        self.stub=patch.object(n,'cmd',self.cli);self.stub.start();self.addCleanup(self.stub.stop)

    def test_original_and_cold(self):
        self.o.install();seal,rows=self.o.verify();self.assertEqual(rows,[]);self.assertEqual(len(self.cli.calls),7)
        out=self.o.home/'service-only';self.o.take_publisher(out);out.unlink();self.assertFalse((self.o.run/'publisher').exists())
        with self.assertRaises((OSError,ValueError)):self.o.take_publisher(out)
        # Add one neutral synthetic message as the external publisher boundary.
        with closing(sqlite3.connect(self.o.volume/'cache.db')) as db:
            cols=db.execute('PRAGMA table_info(messages)').fetchall(); values={r[1]:1 if 'INT' in r[2] else '' for r in cols}
            values.update(mid='AbCdEf012345',sequence_id='original',time=1000,expires=605800,event='message',topic=n.TOPIC,message='Private handover notice [ntfy-'+32*'0'+']');db.execute('INSERT INTO messages('+','.join(values)+') VALUES('+','.join('?' for _ in values)+')',list(values.values()));db.commit()
        for phase in ('reboot','restore'):
            new=n.Original(self.o.site,self.o.bundle,self.o.run,(HERE/'native-contract.json').read_bytes());s,r=new.verify();self.assertEqual(s,seal);self.assertEqual(r[0][0],'AbCdEf012345')
        with self.assertRaises(ValueError):self.o.install()
        self.assertEqual(len(self.cli.calls),7)

    def test_drift_refused_without_writes(self):
        self.o.install();db=self.o.volume/'auth.db'
        baseline=db.read_bytes()
        for sql in ("UPDATE user_access SET read=1 WHERE write=1", "DELETE FROM user_token", "UPDATE user SET role='admin' WHERE user='ntfy-visitor'", "UPDATE user_token SET token=label", "INSERT INTO user_access VALUES('u_everyone','%',1,1,NULL,0)"):
            with closing(sqlite3.connect(db)) as s:s.execute(sql);s.commit()
            changed=db.read_bytes()
            with self.assertRaises(ValueError):self.o.verify()
            self.assertEqual(changed,db.read_bytes());db.write_bytes(baseline)
        (self.o.volume/'cache.db').unlink()
        with self.assertRaises(ValueError):self.o.verify()
        self.assertFalse((self.o.volume/'cache.db').exists());self.assertEqual(len(self.cli.calls),7)

    def test_uncertain_issue_is_not_reentered(self):
        def lose(*args,**kw):
            ret=self.cli(*args,**kw)
            if self.cli.calls[-1][0]=='token':raise TimeoutError()
            return ret
        with patch.object(n,'cmd',lose),self.assertRaises(TimeoutError):self.o.install()
        before=len(self.cli.calls)
        with self.assertRaises(ValueError):self.o.install()
        self.assertEqual(len(self.cli.calls),before);self.assertFalse((self.o.home/'complete').exists())


if __name__=='__main__':unittest.main()
