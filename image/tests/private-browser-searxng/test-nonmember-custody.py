"""Memory-only authority, phase and one-use grant controls. No case/credentials on disk."""
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

N = NS(**runpy.run_path(str(Path(__file__).resolve().parents[3]/'qualification/runners/guest_searxng_nonmember.py')))
POLICY = (b'P0-COMMISSION-SEARXNG-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
          b'qbittorrent=not-accepted\nowner-mail=private-delivery\nsearxng-nonmember=searchvisitor\nfixture text')


class Custody(unittest.TestCase):
    def setUp(self):
        U = lambda d: d*8+'-'+d*4+'-4'+d*3+'-8'+d*3+'-'+d*12
        self.ca=b'synthetic-ca'; self.tmp='0'*64; self.mailpw='1'*64
        relay=N.raw({'policySha256':N.sha(POLICY)}); self.oracle=b'synthetic original result-pair commitment'
        self.p=dict(variant='searxng-nonmember-v1', siteId=U('1'), login=N.LOGIN, email=N.EMAIL, subject=U('2'),
            owner=U('3'), groups=[], policySha256=N.sha(POLICY),imageSha256='4'*64, originsSha256=N.sha(relay),
            ownerFirstUseIntentSha256='5'*64, mailCaSha256=N.sha(self.ca), mailLeafSha256='6'*64,
            initialSha256=N.sha(self.tmp.encode()), mailPasswordSha256=N.sha(self.mailpw.encode()))
        self.orig=dict(siteId=self.p['siteId'],subject=self.p['owner'],originsSha256=N.sha(relay),ownerFirstUseIntentSha256='5'*64)
        self.data={'relay-origins.json':relay, 'source-oracle.json':self.oracle}
        self.search=NS(checked=Mock()); self.pins={}; self.reads=0; self.opened=0
        @contextmanager
        def inbox(ca,pin,pw,mailbox):
            self.assertEqual((ca,pin,pw,mailbox),(self.ca,b'6'*64,self.mailpw.encode(),N.EMAIL)); self.opened+=1
            yield 'empty synthetic inbox'
        def message(client,seconds,parse):
            self.assertEqual(client,'empty synthetic inbox'); self.reads+=1; return parse('synthetic message')
        def link(msg,sub,recipient,client):
            self.assertEqual((msg,sub,recipient,client),('synthetic message',self.p['subject'],N.EMAIL,'p0v3-edge'))
            return 'synthetic redemption'
        self.mail=NS(_inbox=inbox,_await_link=message,_verification_link=link)
        def absent(_, *names):
            if set(names).intersection(self.data): raise ValueError('occupied')
        def save(helper,root,fd,name,value):
            absent(fd,name); self.data[name]=N.raw(value); return N.sha(self.data[name])
        self.identity=NS(absent=absent,private=lambda _,n:self.data[n],read_json=json.loads,save=save,
            browser_helper=lambda:NS(totp=lambda seed,alg:'synthetic otp'))

    def exercise(self, phase, grants=None, extra_initial=False, lose_ack=False):
        self.data.setdefault(phase+'.result.json',N.raw({'phase':phase,'observedOracleSha256':N.sha(self.oracle),
            'anonymousSearch':'gateway-login-required','csvGetStatus':403,'csvPostStatus':403}))
        p=self.p; pin=N.binding(p,self.orig); sent=[]; first=phase=='install'
        initial=dict(temporary=self.tmp,mailPassword=self.mailpw,mailCA=self.ca) if first or extra_initial else None
        # A small synthetic pipe checks the journal already exists at each grant release.
        steps=list(grants if grants is not None else N.ACTIONS if first else ['enrolled-password','original-otp'])
        pending=[dict(grant=k,**({'seed':'S'*32} if k=='enroll-totp' else {})) for k in steps]
        pending.append(N.observed(pin,phase))
        def send(value):
            self.assertIn(N.name(phase+'.intent'),self.data)
            if sent and first: self.assertIn(N.name(steps[len(sent)-1]+'.intent'),self.data)
            sent.append(value)
        @contextmanager
        def driver():
            yield NS(send=send,receive=lambda timeout:pending.pop(0))
            if lose_ack: raise ValueError('uncertain subprocess exit')
        with patch.object(N.time,'sleep'), patch.object(N.secrets,'token_hex',return_value='7'*64):
            result=N.run(self.search,self.identity,self.mail,root=None,fd=None,p=p,original=self.orig,phase=phase,
                         priors=self.pins,driver=driver,initial=initial)
        self.pins[phase]=result
        return sent

    def test_original_three_phases_no_reenrollment(self):
        self.exercise('install'); first={k:v for k,v in self.data.items() if k.startswith('search-nonmember.')}
        for phase in ('reboot','restore'):
            sent=self.exercise(phase); self.assertEqual(sent[1:], [{'value':'7'*64},{'value':'synthetic otp'}])
            for k,v in first.items(): self.assertEqual(v,self.data[k])
        self.assertEqual((self.reads,self.opened),(1,1)); self.assertEqual(len(set(self.pins.values())),3)
        N.check(self.search,self.identity,None,self.p,self.orig,'restore',self.pins)

    def test_lost_ack_not_replayed(self):
        with self.assertRaises(ValueError): self.exercise('install',lose_ack=True)
        with self.assertRaises(ValueError): self.exercise('install')
        self.assertEqual(self.reads,1); self.assertNotIn(N.name('install.result'),self.data)

    def test_premature_mail_release_refused_before_read(self):
        with self.assertRaises(ValueError): self.exercise('install', ['temporary-password','enroll-totp','redeem-mail','redeem-mail'])
        self.assertEqual(self.reads,0); self.assertNotIn(N.name('install.result'),self.data)

    def test_no_new_source_actor_or_seed_on_recovery(self):
        self.exercise('install')
        with self.assertRaises(ValueError): self.exercise('restore')
        with self.assertRaises(ValueError): self.exercise('reboot',extra_initial=True)
        self.p['subject']='99999999-9999-4999-8999-999999999999'
        with self.assertRaises(ValueError): self.exercise('reboot')
        self.assertNotIn(N.name('reboot.intent'),self.data); self.assertEqual(self.opened,1)

    def test_bad_owner_result_cannot_arm_browser(self):
        self.data['install.result.json']=N.raw({'observedOracleSha256':'0'*64,'anonymousSearch':'gateway-login-required',
                                                'csvGetStatus':403,'csvPostStatus':403})
        with self.assertRaises(ValueError): self.exercise('install')
        self.assertEqual(self.opened,0); self.assertNotIn(N.name('install.intent'),self.data)

    def test_original_transport_frame_and_public_only_recovery(self):
        frame=(b'N',0,(self.p['subject']+'\n'+self.tmp+'\n'+self.mailpw+'\n').encode())
        options=dict(original=self.orig,policy=POLICY,image_sha=self.p['imageSha256'],mail_ca=self.ca,
                     mail_leaf=self.p['mailLeafSha256'],owner_secret_pins=('8'*64,'9'*64))
        projection, initial=N.first_frame(frame,**options); self.assertEqual(projection,self.p)
        self.assertEqual(initial,dict(temporary=self.tmp,mailPassword=self.mailpw))
        for bad in [(b'A',0,frame[2]),(b'N',1,frame[2]),(b'N',0,frame[2]+b'\n'),
                    (b'N',0,frame[2].replace(self.p['subject'].encode(),self.p['owner'].encode()))]:
            with self.assertRaises(ValueError): N.first_frame(bad,**options)
        with self.assertRaises(ValueError): N.first_frame(frame,**{**options,'owner_secret_pins':(self.p['initialSha256'],'9'*64)})
        N.original_frame((b'N',0,(self.p['subject']+'\n').encode()),self.p,self.orig)
        with self.assertRaises(ValueError): N.original_frame(frame,self.p,self.orig)

    def test_relay_rejects_changed_prior_phase_authority(self):
        root=Path('/synthetic'); data={}; fr=(b'N',0,(self.p['subject']+'\n'+self.tmp+'\n'+self.mailpw+'\n').encode())
        def save(path,value):
            self.assertNotIn(path,data); data[path]=value
        data[root/'search-nonmember.policy']=POLICY; data[root/'keycloak/first-use.intent.json']=b'original fixture'
        data[root/'searxng/relay-origins.json']=N.raw(dict(siteId=self.p['siteId'],subject=self.p['owner'],policySha256=N.sha(POLICY)))
        authority=[self.p['imageSha256']]; m=(self.ca,self.p['mailLeafSha256'],('8'*64,'9'*64))
        argv=N.relay_inputs(data.__getitem__,save,root,'install',authority,fr,m); pin=argv[1]
        public=(b'N',0,(self.p['subject']+'\n').encode()); sealed=authority+[pin,'b'*64]
        self.assertEqual(N.relay_inputs(data.__getitem__,save,root,'reboot',sealed,public),argv+['--nonmember-install-sha256','b'*64])
        for stale in [authority+['c'*64,'b'*64],['c'*64,*sealed[1:]]]:
            with self.assertRaises(ValueError): N.relay_inputs(data.__getitem__,save,root,'reboot',stale,public)
        with self.assertRaises(ValueError): N.relay_inputs(data.__getitem__,save,root,'reboot',sealed,fr)

    def test_immutable_opt_in_not_notice_or_owner_substitute(self):
        N.opted_in(POLICY,N.sha(POLICY))
        for f in (POLICY.replace(b'SEARXNG-V1',b'V2'),POLICY.replace(b'searchvisitor',b'wikivisitor')):
            with self.assertRaises(ValueError): N.opted_in(f,N.sha(f))
        for change in [dict(groups=['users']),dict(subject=self.p['owner']),dict(login='labowner'),dict(email='reader@p0.home.arpa')]:
            with self.assertRaises(ValueError): N.binding({**self.p,**change},self.orig)


if __name__=='__main__': unittest.main()
