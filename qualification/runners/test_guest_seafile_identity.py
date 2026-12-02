"""Lane-local offline controls only. No listeners, processes under test, real mail or credentials."""
import base64
from contextlib import contextmanager
import copy
from email.message import EmailMessage
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import guest_https_relay as relay
import guest_keycloak_browser as kc
import guest_owner_mail as core
import guest_seafile_identity as sf


def hexval(n):
    return f'{n:064x}'


def uuid(n):
    return f'00000000-0000-4000-8000-{n:012x}'


def inputs():
    actors = {r: {'login': r, 'email': r + ('@p0.invalid' if i == 0 else '@p0.home.arpa'), 'subject': uuid(i+1)}
              for i, r in enumerate(sf.ROLES)}
    return {'site': uuid(0), 'actors': actors, 'groups': copy.deepcopy(sf.GROUPS), 'policySha256': hexval(70),
            'nativeCredentialSha256': {r: sf.sha(hexval(41+i).encode('ascii')) for i,r in enumerate(sf.ROLES)},
            'bundleSha256': hexval(71), 'mail': {'caSha256': sf.sha(b'test-ca'), 'leafDerSha256': hexval(72)},
            'endpoints': {h: {'authority': v, 'caSha256': hexval(i+80), 'leafDerSha256': hexval(i+90)}
                          for i, (h, v) in enumerate(sf.HOSTS.items())}}


def grants():
    return {r: {k: hexval(10*i+j+1) for j, k in enumerate(('temporary', 'replacement', 'mailPassword'))}
            for i, r in enumerate(sf.ROLES)}


class Pipe:
    def __init__(self, requests):
        self.items, self.sent = iter(requests), []

    def receive(self, timeout):
        return next(self.items)

    def send(self, msg):
        self.sent.append(msg)


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root, self.p = Path(tmp.name), inputs()
        self.helper = kc.browser_helper()

    def records(self, fd, phase, first=None, reboot=None):
        def save(name, value):
            return kc.save(self.helper, self.root, fd, name, value)
        start = sf.intent(self.p, phase, first, reboot)
        anchor = save(phase+'.intent.json', start)
        pins, used = {}, set()
        for i, role in enumerate(sf.ROLES):
            if phase == 'install':
                requests = [{'role': role, 'grant': a, **({'seed': 'ABC'[i]*32} if a=='enroll-totp' else {})}
                            for a in sf.ACTIONS]
                # A lost required-action/server acknowledgement cannot erase its intent.
                pipe = Pipe(requests+[{'role': role, 'binding': start['actorPin'], 'bearer': 'fixture-bearer-value'}])
                _, pins[role] = sf.exchange(pipe, phase, role, self.p, start['actorPin'], save=save, anchor=anchor,
                    credentials=grants()[role], helper=self.helper, receive_mail=lambda: 'test-link', used_seeds=used)
                self.assertEqual(len(pipe.sent), 5)
            else:
                pins[role] = sf.sha(kc.private(fd, role+'-enrolled.json'))
            pins[role] = save(phase+'-'+role+'.witness.json',sf.actor_witness(start,role,pins[role]))
        return save(phase+'.result.json', sf.result(start, pins))

    def test_browser_confirmation_stop_is_only_a_fixed_label(self):
        stage = 'seafile-identity-mail-confirmation-required'
        with self.assertRaisesRegex(sf.WitnessStopped, '^'+stage+'$'):
            sf.receive(Pipe([{'failureStage': stage}]), 1)
        with self.assertRaises(ValueError) as refused:
            sf.receive(Pipe([{'failureStage': stage+'\nprivate'}]), 1)
        self.assertNotIsInstance(refused.exception, sf.WitnessStopped)

    def test_actor_grant_and_final_reply_refusals_are_distinguished_without_a_grant(self):
        stage = 'seafile-identity-mail-session-unbound'
        for final, label in [({'failureStage': stage}, stage), (None, 'seafile-driver-reply-unavailable')]:
            pipe = Pipe([final] if final else [])
            with self.assertRaisesRegex(sf.WitnessStopped, '^'+label+'$'):
                sf.exchange(pipe, 'install', 'owner', self.p, sf.projection(self.p), save=lambda *_: self.fail('write'),
                    anchor=hexval(1), credentials=grants()['owner'], helper=self.helper,
                    receive_mail=lambda: self.fail('mail'), used_seeds=set())
            self.assertEqual(len(pipe.sent), 1)  # role binding only

    def test_projection_and_disjoint_inputs(self):
        sf.projection(self.p); c = grants(); sf.install_inputs(c)
        c['outsider']['mailPassword'] = c['owner']['temporary']
        with self.assertRaises(ValueError): sf.install_inputs(c)
        for change in [('groups','reader',['files-web','users']), ('actors','reader',self.p['actors']['outsider']),
                       ('endpoints','files.p0.home.arpa',self.p['endpoints']['keycloak-auth.p0.home.arpa'])]:
            p = copy.deepcopy(self.p); p[change[0]][change[1]] = change[2]
            with self.assertRaises(ValueError): sf.projection(p)

    def test_protocol_rejects_repeated_out_of_order_foreign_and_recovery_writes(self):
        for phase, requests in [('install', [('reader','change-password')]), ('install', [('outsider','temporary-password')]),
                ('install',[('reader','temporary-password')]*2), ('install',[('reader','temporary-password'),('reader','redeem-mail')]),
                ('restore',[('reader','enroll-totp')]), ('reboot',[('reader','redeem-mail')])]:
            pipe = Pipe([{'role': r, 'grant': g} for r,g in requests]); first = phase == 'install'
            with self.assertRaises(ValueError):
                sf.exchange(pipe,phase,'reader',self.p,sf.projection(self.p),save=(lambda *_: None) if first else None,
                    anchor=hexval(1),credentials=grants()['reader'],helper=self.helper,
                    receive_mail=(lambda:self.fail('no mail')) if first else None,used_seeds=set())
            self.assertLessEqual(len(pipe.sent), 2)

    def test_independent_recovery_source_and_per_phase_pins(self):
        with kc.fixture(self.root) as fd:
            first = self.records(fd,'install'); reboot = self.records(fd,'reboot',first)
            final = self.records(fd,'restore',first,reboot)
            def check(p=self.p, original=first, boot=reboot):
                return sf.check(kc,fd,p,'restore',final,original,boot)
            self.assertEqual(set(check()),set(sf.ROLES))
            for k in ('site','bundleSha256','policySha256','actors','endpoints','mail','nativeCredentialSha256'):
                p = copy.deepcopy(self.p)
                if k == 'site': p[k] = uuid(5)
                elif k == 'actors': p[k]['reader']['subject'] = uuid(6)
                elif k == 'endpoints': p[k]['files.p0.home.arpa']['leafDerSha256'] = hexval(55)
                elif k == 'mail': p[k]['caSha256'] = hexval(56)
                elif k == 'nativeCredentialSha256': p[k]['reader'] = hexval(55)
                else: p[k] = hexval(57)
                with self.assertRaises(ValueError): check(p)
            with self.assertRaises(ValueError): check(original=None)
            with self.assertRaises(ValueError): check(boot=hexval(88))
            saved = kc.private(fd,'reader-enrolled.json')
            (self.root/'reader-enrolled.json').write_bytes(kc.private(fd,'outsider-enrolled.json'))
            with self.assertRaises(ValueError): check()
            (self.root/'reader-enrolled.json').write_bytes(saved)
            (self.root/'install.result.json').unlink()
            with self.assertRaises(FileNotFoundError): check()

    def test_file_credentials_only_after_checked_phase_and_ordered_actor_request(self):
        with kc.fixture(self.root) as fd:
            first = self.records(fd,'install'); reboot = self.records(fd,'reboot',first)
        with tempfile.TemporaryDirectory() as files:
            file_path = Path(files)
            oracle = {'binding': sf.projection(self.p), 'sha256': hexval(23), 'repo': uuid(90), 'fileUuid': uuid(91)}
            with kc.fixture(file_path) as fd:
                file_pin = kc.save(self.helper,file_path,fd,'seafile-source.json',oracle)
            req = [{'role': r, 'grant': g} for r in sf.ROLES for g in ('enrolled-password','original-otp','seafile-password')]
            result = {'fileOracleSha256':file_pin,'gateway':'original-subject-login-email-groups','reader':'original-file-read-only',
                      'outsider':'signed-in-seahub-refusal','anonymous':'untouched-gateway-login'}
            native = {r:hexval(41+i) for i,r in enumerate(sf.ROLES)}
            def drive(pipe, phase_pin=reboot, passwords=native, pin=file_pin):
                return sf.file_exchange(kc,pipe,records=self.root,file_records=file_path,phase='reboot',p=self.p,
                    phase_pin=phase_pin,install_pin=first,file_pin=pin,native=passwords)
            pipe = Pipe(req)
            with self.assertRaises(ValueError): drive(pipe,first)
            with self.assertRaises(ValueError): drive(pipe,passwords={**native,'reader':hexval(74)})
            with self.assertRaises(ValueError): drive(pipe,pin=hexval(75))
            self.assertFalse(pipe.sent)
            with patch.object(sf.time,'sleep'):
                self.assertEqual(drive(Pipe(req+[result])),file_pin)
                with self.assertRaises(ValueError): drive(pipe)
            self.assertFalse(pipe.sent)

    def test_upload_stop_while_waiting_for_reader_releases_no_reader_grant(self):
        with kc.fixture(self.root) as fd:
            first = self.records(fd,'install')
        with tempfile.TemporaryDirectory() as files, patch.object(sf.time,'sleep'):
            req = [{'role':'owner','grant':g} for g in ('enrolled-password','original-otp','seafile-password')]
            label = 'seafile-upload-ticket-binding'
            pipe = Pipe(req+[{'failureStage':label}])
            with self.assertRaisesRegex(sf.WitnessStopped,'^'+label+'$'):
                sf.file_exchange(kc,pipe,records=self.root,file_records=Path(files),phase='install',p=self.p,
                    phase_pin=first,file_pin=None,native={r:hexval(41+i) for i,r in enumerate(sf.ROLES)})
            self.assertEqual(len(pipe.sent),4)
            self.assertTrue((self.root/'install.file-login.intent.json').is_file())
        with self.assertRaises(ValueError) as refused:
            sf.receive(Pipe([{'failureStage':label+'-arbitrary'}]),1)
        self.assertNotIsInstance(refused.exception,sf.WitnessStopped)

    def test_stopped_file_login_is_not_resumed_after_partial_exchange(self):
        with kc.fixture(self.root) as fd:
            first = self.records(fd,'install')
        with tempfile.TemporaryDirectory() as files:
            def drive(pipe):
                return sf.file_exchange(kc,pipe,records=self.root,file_records=Path(files),phase='install',p=self.p,
                    phase_pin=first,file_pin=None,native={r:hexval(41+i) for i,r in enumerate(sf.ROLES)})
            wrong = Pipe([{'role':'reader','grant':'enrolled-password'}]); replay = Pipe([])
            with self.assertRaises(ValueError): drive(wrong)
            self.assertEqual(len(wrong.sent),1)  # public phase admission only; no credential released
            self.assertTrue((self.root/'install.file-login.intent.json').is_file())
            with self.assertRaises(ValueError): drive(replay)
            self.assertFalse(replay.sent)

    def test_userinfo_is_live_issuer_readback_not_gateway_or_anonymous_data(self):
        a = self.p['actors']['outsider']; good = {'sub':a['subject'],'preferred_username':a['login'],'email':a['email'],'email_verified':True}
        for change, anon in [(None, (401,b'')), ({'sub':uuid(8)},(401,b'')), ({'preferred_username':'reader'},(401,b'')),
                  ({'email':'absent'},(401,b'')), ({'email_verified':False},(401,b'')), ({'email_verified':'true'},(401,b'')), (None,(200,b'')), (None,(403,a['email'].encode()))]:
            data = sf.raw({**good, **(change or {})})
            with patch.object(kc,'native_get',side_effect=[(200,data),anon]) as calls:
                if change is None and anon == (401,b''):
                    sf.userinfo(kc,'pinned',a,'fixture-bearer-value')
                    self.assertEqual(calls.call_args_list[-1].args,('pinned',kc.USERINFO))
                else:
                    with self.assertRaises(ValueError): sf.userinfo(kc,'pinned',a,'fixture-bearer-value')

    def test_recovery_refuses_first_use_material_before_admission_or_intent(self):
        for phase in ('reboot','restore'):
            options = dict(records=self.root,p=self.p,roots=dict.fromkeys(sf.HOSTS.values()),phase=phase,
                           module=None,browser=None,browser_sha=None,install_pin=hexval(1),
                           reboot_pin=hexval(2) if phase == 'restore' else None)
            for bad in ({'credentials':grants()}, {'mail':core}, {'roots':{**options['roots'],'mail':b'test'}}):
                with patch.object(kc,'bind_namespace') as admit, self.assertRaises(ValueError):
                    sf.run(kc,relay,**{**options,**bad})
                admit.assert_not_called(); self.assertFalse(list(self.root.iterdir()))

    def test_phase_intent_before_service_and_no_retry_after_uncertainty(self):
        # Never contact a listener or launch a browser. Interrupt at TLS admission.
        roots = dict.fromkeys([*sf.HOSTS.values(),'mail'],b'-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n')
        self.p['mail']['caSha256'] = sf.sha(roots['mail'])
        from unittest.mock import Mock
        def run():
            return sf.run(kc,relay,records=self.root,p=self.p,roots=roots,phase='install',module=None,browser=None,
                          browser_sha=None,credentials=grants(),mail=Mock())
        with patch.object(kc,'bind_namespace'), patch.object(relay,'admit_browser'), patch.object(relay,'relay_trust',side_effect=ValueError) as tls:
            with self.assertRaises(ValueError): run()
            self.assertEqual(sorted(f.name for f in self.root.iterdir()),['install.intent.json'])
            with self.assertRaisesRegex(ValueError,'^seafile-run-refused-no-replay$'): run()
            self.assertEqual(tls.call_count,1)

    def test_shared_mail_preserves_legacy_and_routes_only_original_v4_mail(self):
        mail = sf.FirstUseMail(core,self.p)
        with self.assertRaises(ValueError): sf.FirstUseMail(None,self.p)
        p = copy.deepcopy(self.p); p['actors']['reader'].update(login='p0verify',email=core.SENDER)
        with self.assertRaises(ValueError): sf.FirstUseMail(core,p)
        def message(a, client='p0v3-edge', **overrides):
            claims = {'iss':core.ISSUER,'sub':a['subject'],'typ':'verify-email','eml':a['email'],**overrides}
            payload = base64.urlsafe_b64encode(sf.raw(claims)).decode().rstrip('=')
            url = core.ISSUER+'/login-actions/action-token?key=unsigned.'+payload+'.fixture&client_id='+client
            msg = EmailMessage(); msg['From'] = core.SENDER; msg['To'] = a['email']; msg.set_content(url)
            return msg.as_bytes(), url
        a = self.p['actors']['reader']; raw, url = message(a)
        with self.assertRaises(ValueError): core.verification_link(raw,a['subject'],recipient=a['email'])
        legacy = {**a,'email': core.OWNER}; msg, link = message(legacy,'account-console')
        self.assertEqual(core.verification_link(msg,a['subject']),link)
        legacy['email'] = sorted(core.WIKI_READERS)[0]; msg, link = message(legacy,'wikijs')
        self.assertEqual(core.verification_link(msg,a['subject'],recipient=legacy['email']),link)
        @contextmanager
        def inbox(*args):
            self.assertEqual(args[-1],a['email']); yield object()
        def open_box(mailbox=a['email']):
            return mail.seafile_inbox(b'test-ca',self.p['mail']['leafDerSha256'].encode(),hexval(3).encode(),mailbox=mailbox)
        with patch.object(core,'_inbox',inbox):
            with self.assertRaises(ValueError), open_box(core.MAILBOX): pass
            for data in (raw,message(self.p['actors']['outsider'])[0],message(a,'wikijs')[0],message(a,'account-console')[0],
                         message(a,sub=uuid(9))[0],message(a,typ='other')[0]):
                with patch.object(core,'_await_link',side_effect=lambda client, seconds, parse: parse(data)), open_box() as fetch:
                    if data == raw: self.assertEqual(fetch(),url)
                    else:
                        with self.assertRaises(ValueError): fetch()
                    with self.assertRaises(ValueError): fetch()


if __name__ == '__main__': unittest.main()
