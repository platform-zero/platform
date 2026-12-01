"""Offline only. Patch renders go to stdout in a disposable source copy, not the checkout."""
import copy
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
import re
import sqlite3
import subprocess as sp
import sys
import tempfile
import textwrap
import unittest

import native_fixture as n
from first_use import first_use_link

HERE = Path(__file__).resolve().parent
GUEST = '9933c23'
BROWSER = '38801f0'


def source(base, path):
    return sp.check_output(['git', 'show', base + ':' + path], cwd=HERE)


def preview(name, base):
    out = {}
    for part in re.split(rb'(?m)^--- a/', (HERE / name).read_bytes())[1:]:
        path = part.splitlines()[0].decode()
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            src = Path(tmp) / 'source'
            src.write_bytes(source(base, path))
            out[path] = sp.run(['patch', '--batch', '--fuzz=0', '-s', '-o', '-', src], cwd=tmp,
                               input=b'--- a/' + part, stdout=sp.PIPE, stderr=sp.DEVNULL, check=True).stdout
    return out


class Proposals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo = HERE.parents[2]
        cls.files = {name: (repo / name).read_bytes() for name in ('image/commission-policy.py', 'image/guest/site-commission.sh', 'image/guest/owner-access.sh', 'image/guest/prepare-site.sh', 'image/guest/site-render.sh', 'compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt')}

    def test_only_scoped_sources(self):
        for path, data in self.files.items():
            if path.endswith('.sh'):
                sp.run(['bash', '-n'], input=data, check=True)
        self.assertFalse(any(p.startswith(('graph/', 'src/main/', 'qualification/')) for p in self.files))
        browser = preview('browser.diff', BROWSER)
        self.assertEqual(set(browser), {'qualification/runners/' + p for p in ('guest_ntfy_edge.cjs', 'test_guest_ntfy_fixture.cjs')})
        for data in browser.values():
            sp.run(['node', '--check'], input=data, check=True)
        self.assertNotIn(b'labowner', browser['qualification/runners/guest_ntfy_edge.cjs'])

    def policy(self, code, opts):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            wd = Path(tmp); (wd/'notice').write_text('offline synthetic text\n')
            p = sp.run([sys.executable, '-IB', '-', '--owner-login', 'example', '--owner-email', 'example@p0.invalid',
                        '--planka-notice', 'notice', *opts, 'record'], cwd=tmp, input=code,
                       stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            return (wd/'record').read_bytes() if p.returncode == 0 else None

    def test_default_and_prior_versions_identical(self):
        path = 'image/commission-policy.py'
        for opts in ([], ['--private-owner-mail'], ['--private-owner-mail','--wiki-roster','one','two','three'],
                     ['--private-owner-mail','--seafile-roster','one','two']):
            a = self.policy(source(GUEST, path), opts)
            self.assertIsNotNone(a); self.assertEqual(self.policy(self.files[path], opts), a)

    def test_explicit_ntfy1(self):
        opts = ['--ntfy-roster', 'ntfyreader', 'ntfyvisitor']
        code = self.files['image/commission-policy.py']
        record = self.policy(code, ['--private-owner-mail', *opts]); self.assertTrue(record.startswith(b'P0-COMMISSION-NTFY1\n'))
        self.assertIn(b'ntfy-subscriber=ntfyreader\nntfy-visitor=ntfyvisitor\n', record)
        for invalid in (opts, ['--private-owner-mail', *opts, '--wiki-roster','one','two','three'],
                        *(['--private-owner-mail','--ntfy-roster','ntfyreader', bad] for bad in ('ntfyreader','example','root','p0verify'))):
            self.assertIsNone(self.policy(code, invalid))

    def test_r3_config(self):
        path = 'src/main/kotlin/net/datamancy/platform/CanonicalFreshNtfySource.kt'
        src = source(GUEST, path)
        self.assertEqual(src, source(BROWSER, path))  # includes historical inputs(grants) and manual reader
        tmpl = re.search(rb'fun closedConfig\(origin: String\): String = """(.*?)"""\.trimIndent\(\) \+ "\\n"', src, re.S)[1]
        base = textwrap.dedent(tmpl.decode()).strip().replace('$origin', 'https://ntfy.p0.home.arpa').encode() + b'\n'
        config = base + b'cache-duration: 168h\n'
        self.assertTrue(n.config_pin(config, base)); self.assertIn(b'auth-default-access: deny-all\n', base)
        for bad in (base, config.replace(b'168h', b'12h'), config+b'auth-tokens: []\n'):
            with self.assertRaises(n.Refused): n.config_pin(bad, base)
        self.assertIn(b'config + "cache-duration: 168h\\n"', next(v for k,v in self.files.items() if k.endswith('CanonicalGuestCompiler.kt')))


class Native(unittest.TestCase):
    def setUp(self):
        self.a, self.c = [sqlite3.connect(':memory:') for _ in range(2)]
        for db in (self.a,self.c):
            self.addCleanup(db.close); db.executescript('CREATE TABLE schemaVersion(id,version); INSERT INTO schemaVersion VALUES(1,1);')
        self.a.executescript('''CREATE TABLE user (id,user,pass,role,tier_id,deleted,provisioned,stats_messages);
          CREATE TABLE user_access(user_id,topic,read,write,owner_user_id,provisioned);
          CREATE TABLE user_token(user_id,token,label,expires,provisioned,last_access,last_origin);
          CREATE TABLE user_magic_link(test);''')
        self.c.execute('CREATE TABLE messages(id INTEGER PRIMARY KEY AUTOINCREMENT,mid,event,topic,message,time,expires,published)')
        self.a.execute("INSERT INTO user VALUES('u_everyone','*','','anonymous',NULL,NULL,0,0)")
        for name in n.USERS:
            self.a.execute("INSERT INTO user VALUES(?,?,?,'user',NULL,NULL,0,0)", ('id-'+name,name,'not-a-verifier-'+name))
        for name,topic,r,w in n.ACL:
            self.a.execute('INSERT INTO user_access VALUES(?,?,?,?,NULL,0)', ('id-'+name,topic,r,w))
        for name in (n.SUB,n.VIS):
            self.a.execute('INSERT INTO user_token VALUES(?,?,?,0,0,0,NULL)', ('id-'+name,'not-a-token-'+name,name))
        self.schemas = (n.db_schema(self.a), n.db_schema(self.c))  # synthetic release schema, not native proof
        self.event = ('ABCDEFGHIJKL','message',n.TOPIC,'Private handover notice [ntfy-'+32*'0'+']',1000,1000+n.WEEK)
        self.site = 'aaaaaaaa-0000-4000-8000-000000000000'
        self.people = {role:dict(login=login,mail=login+'@p0.home.arpa',groups=['ntfyweb'],sub=self.site[:-1]+str(i),
                                 firstUse=n.digest(['first-use-model',i]),personalToken=n.digest(['custody-model',i]))
                       for i,(role,login) in enumerate(((n.SUB,'ntfyreader'),(n.VIS,'ntfyvisitor')),1)}
        self.pins = {k:n.digest(k) for k in ('compiledBundle','policy','effectiveRoutePair','nativeTLS','config168h',
                     'emptyCacheSnapshot','initialAuthSnapshot','publisherVerifier','installIntent')}
        self.binding = n.fixture_binding(self.site,self.people,self.pins)
        self.pin = n.original(self.binding,self.a,self.c,self.schemas)

    def message(self):
        self.c.execute('INSERT INTO messages VALUES(NULL,?,?,?,?,?,?,1)', self.event)

    def readback(self, now=1001, binding=None):
        n.recovered(binding or self.binding,self.a,self.c,self.schemas,self.pin,self.event,now)

    def test_first_use_bound_to_original_person_once(self):
        actors = {k:dict(login=v['login'],email=v['mail'],groups=v['groups'],sub=v['sub'],temporary=True,emailVerified=False,
                         mailPassword=sha256(k.encode()).hexdigest(),requiredActions=['UPDATE_PASSWORD','CONFIGURE_TOTP'])
                  for k,v in self.people.items()}
        original = dict(actors=actors,mailCA=sha256(b'not-a-ca').hexdigest(),mailLeaf='f'*64)
        class MailModel:  # opaque sentinel only: no message, link, credential, or mail service
            def _inbox(_,ca,pin,pw,box): self.assertEqual(box, actors[n.VIS]['email']); return nullcontext('handle')
            def _await_link(_,handle,limit,parse): self.assertEqual(handle,'handle'); return parse(None)
            def _verification_link(_,raw,sub,email,client): return (sub,email,client)
        def cap(key): return first_use_link(MailModel(),original,n.VIS,b'not-a-ca',b'f'*64,key.encode())
        with self.assertRaises(n.Refused), cap(n.SUB): pass
        with cap(n.VIS) as link:
            self.assertEqual(link(), (actors[n.VIS]['sub'],actors[n.VIS]['email'],'p0v3-edge'))
            with self.assertRaises(n.Refused): link()
        with self.assertRaises(n.Refused): link()
        actors[n.VIS]['emailVerified'] = True
        with self.assertRaises(n.Refused), cap(n.VIS): pass

    def test_constructor_is_fresh_only_one_attempt(self):
        class SyntheticStage:
            def __init__(self): self.fresh = False; self.claimed = False; self.ops = []
            def require_fresh_opt_in_empty_volume(self): n.require(self.fresh and not self.claimed)
            def claim_install_intent(self): n.require(not self.claimed); self.claimed = True
            def stage_fresh_auth_with_absent_cache(self): self.ops.append('empty')
            def create_regular_user(self, name): self.ops.append(('user',name))
            def grant_exact(self, *acl): self.ops.append(acl)
            def issue_to_private_file(self, name): self.ops.append(('personal',name))
            def check_seal_and_commit_auth_once(self): self.ops.append('commit')
        stage = SyntheticStage()
        with self.assertRaises(n.Refused): n.install(stage)
        self.assertEqual(stage.ops, []); stage.fresh = True; n.install(stage)
        self.assertEqual(stage.ops, ['empty', *(('user',p) for p in n.USERS), *n.ACL,
                                     ('personal',n.SUB), ('personal',n.VIS), 'commit'])
        with self.assertRaises(n.Refused): n.install(stage)
        partial = SyntheticStage(); partial.fresh = True
        partial.issue_to_private_file = lambda _: n.require(False)
        with self.assertRaises(n.Refused): n.install(partial)
        before = partial.ops.copy()
        with self.assertRaises(n.Refused): n.install(partial)
        self.assertEqual(partial.ops,before)

    def test_two_read_only_boots(self):
        self.message(); self.a.execute('UPDATE user_token SET last_access=10'); self.a.execute('UPDATE user SET stats_messages=1')
        for db in (self.a,self.c): db.execute('PRAGMA query_only=ON')
        self.readback(); self.readback()

    def test_initial_store_not_empty_or_cleaned(self):
        self.message()
        for sql in ('SELECT 1','DELETE FROM messages'):
            self.c.execute(sql)
            with self.assertRaises(n.Refused): n.original(self.binding,self.a,self.c,self.schemas)

    def test_reject_changed_auth(self):
        self.message()
        for sql in ("UPDATE user SET role='admin' WHERE user='ntfy-visitor'", "UPDATE user SET pass='changed' WHERE user='ntfy-publisher'",
                    'DELETE FROM user_token', "UPDATE user_token SET token=label", "UPDATE user_token SET user_id='id-ntfy-publisher'",
                    "INSERT INTO user_access VALUES('u_everyone','*',1,1,NULL,0)", "UPDATE user_access SET read=1 WHERE write=1",
                    "UPDATE user_access SET user_id='id-ntfy-visitor' WHERE read=1", "INSERT INTO user_magic_link VALUES(1)",
                    "UPDATE schemaVersion SET version=2"):
            self.a.execute('SAVEPOINT trial'); self.a.execute(sql)
            with self.assertRaises(n.Refused): self.readback()
            self.a.execute('ROLLBACK TO trial'); self.a.execute('RELEASE trial')

    def test_reject_cache_loss_replacement_expiry(self):
        with self.assertRaises(n.Refused): self.readback()
        self.message()
        with self.assertRaises(n.Refused): self.readback(self.event[-1])
        self.c.execute("UPDATE messages SET mid='LKJIHGFEDCBA'")
        with self.assertRaises(n.Refused): self.readback()

    def test_reject_roster_or_custody_drift(self):
        self.message()
        for key in ('groups','firstUse','sub','personalToken'):
            p = copy.deepcopy(self.people); p[n.VIS][key] = ['users','ntfyweb'] if key=='groups' else p[n.SUB][key]
            with self.assertRaises(n.Refused): n.fixture_binding(self.site,p,self.pins)
        for key in self.pins:
            pin = n.fixture_binding(self.site,self.people,self.pins | {key:n.digest('changed')})
            with self.assertRaises(n.Refused): self.readback(binding=pin)


if __name__ == '__main__': unittest.main()
