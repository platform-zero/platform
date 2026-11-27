"""Offline unit tests: no sockets, service requests, containers or native clients."""
import importlib.util
import email
from email import policy
from email.message import EmailMessage
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('mail_native', Path(__file__).resolve().parents[1] / 'runners/mailserver-native.py')
mail = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mail)


class MailNativeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.users = {'sender': {'address': 'alice@p0v3.example.org', 'password': 'a' * 64},
                      'recipient': {'address': 'bob@p0v3.example.org', 'password': 'b' * 64}}
        self.request = {'schemaVersion': 1, 'invocation': {'invocationId': 'case-unit', 'serviceId': 'mailserver',
            'surface': 'HEADLESS', 'variant': 'NATIVE', 'journey': 'workflow', 'binding': {'phase': 'INSTALL'},
            'requiredAssertions': sorted(mail.ASSERTIONS)}, 'context': {}, 'artifactDirectory': str(self.out), 'sourceOracle': None}
        self.clients = MagicMock()
        self.smtp = self.clients.smtp.return_value.__enter__.return_value
        self.smtp.sendmail.return_value = {}

    def test_current_invocation_records_real_submission_and_fresh_readback(self):
        with patch.object(mail, 'denials') as denied, patch.object(mail, 'read_message', return_value=('7', '55', b'synthetic readback')) as read:
            result = mail.execute(self.request, self.clients, self.users)
        denied.assert_called_once_with(self.clients, self.users)
        self.smtp.sendmail.assert_called_once()
        wire = self.smtp.sendmail.call_args.args[2]
        parsed = email.message_from_bytes(wire, policy=policy.default)
        self.assertEqual(result['oracle']['messageId'], parsed['Message-ID'])
        self.assertEqual(result['oracle']['attachmentSha256'], mail.digest(next(parsed.iter_attachments()).get_payload(decode=True)))
        self.assertEqual(result['oracle']['bodySha256'], mail.digest(parsed.get_body(preferencelist=('plain',)).get_content().replace('\r\n', '\n').encode()))
        self.assertEqual(mail.ASSERTIONS, set(result['assertions']))
        for name, digest in result['artifacts'].items():
            path = self.out / name
            self.assertEqual(digest, mail.digest(path.read_bytes()))
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
        self.assertEqual('7', result['oracle']['uid'])
        read.assert_called_once()

    def test_lost_data_ack_retains_intent_and_retry_never_sends_again(self):
        self.smtp.sendmail.side_effect = TimeoutError('unknown DATA result')
        with patch.object(mail, 'denials'), patch.object(mail, 'read_message') as read:
            with self.assertRaises(TimeoutError): mail.execute(self.request, self.clients, self.users)
            self.assertTrue((self.out / 'mail-send-intent.json').is_file())
            self.assertFalse((self.out / 'mail-send-outcome.json').exists())
            with self.assertRaises(FileExistsError): mail.execute(self.request, self.clients, self.users)
            self.smtp.sendmail.assert_called_once()
            read.assert_not_called()

    def test_restore_unknown_assertions_and_nonprivate_directory_fail_before_clients(self):
        self.request['invocation']['binding']['phase'] = 'RESTORE'
        with self.assertRaisesRegex(ValueError, 'original protected canonical source'):
            mail.execute(self.request, self.clients, self.users)
        self.clients.smtp.assert_not_called()
        self.request['invocation']['binding']['phase'] = 'INSTALL'
        self.request['invocation']['requiredAssertions'].append('fake-assertion')
        with self.assertRaisesRegex(ValueError, 'Unsupported mail assertions'):
            mail.execute(self.request, self.clients, self.users)
        self.request['invocation']['requiredAssertions'] = sorted(mail.ASSERTIONS)
        self.out.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'Private artifact directory required'):
            mail.execute(self.request, self.clients, self.users)
        # Satisfy RESTORE's preceding original-source contract too: directory
        # refusal must be observed at the actual private artifact guard.
        self.request['invocation']['binding']['phase'] = 'RESTORE'
        self.request['invocation']['requiredAssertions'] = sorted(mail.ASSERTIONS | mail.RESTORE)
        self.request['context']['canonicalRecipe'] = 'canonical-shared-core-v3'
        self.request['sourceOracle'] = {}
        with self.assertRaisesRegex(ValueError, 'Private artifact directory required'):
            mail.execute(self.request, self.clients, self.users)
        self.clients.smtp.assert_not_called()
        self.clients.imap.assert_not_called()

    def test_private_credential_files_are_not_links_or_world_readable(self):
        path = self.out / 'users.json'
        mail.save(path, self.users)
        self.assertEqual(self.users, mail.credentials({'credentialsFile': str(path)}))
        path.chmod(0o644)
        with self.assertRaises(ValueError): mail.private_json(path)
        path.chmod(0o600)
        linked = self.out / 'linked.json'
        linked.symlink_to(path)
        with self.assertRaises(ValueError): mail.private_json(linked)
        self.users['recipient'] = self.users['sender'].copy()
        path.write_text(json.dumps(self.users))
        with self.assertRaises(ValueError): mail.credentials({'credentialsFile': str(path)})

    def read_fixture(self, duplicate=False):
        message = EmailMessage(policy=policy.SMTP)
        message['Message-ID'] = '<fixture@p0v3.example.org>'
        message['Subject'] = 'Synthetic fixture'
        message.set_content('body\n')
        message.add_attachment(b'bytes', maintype='application', subtype='octet-stream', filename='synthetic.bin')
        raw = message.as_bytes()
        expected = {'messageId': message['Message-ID'], 'subject': message['Subject'],
                    'bodySha256': mail.digest(b'body\n'), 'attachmentSha256': mail.digest(b'bytes')}
        imap = self.clients.imap.return_value.__enter__.return_value
        imap.login.return_value = ('OK', [])
        imap.select.return_value = ('OK', [b'1'])
        imap.response.return_value = ('UIDVALIDITY', [b'10'])
        def uid(operation, *args):
            if operation == 'search': return 'OK', [b'7 8' if duplicate else b'7']
            return 'OK', [(b'7 (BODY[] {100})', raw), b')']
        imap.uid.side_effect = uid
        return expected, raw

    def test_native_readback_binds_uid_validity_body_attachment_and_exact_identity(self):
        expected, raw = self.read_fixture()
        self.assertEqual(('7', '10', raw), mail.read_message(self.clients, self.users['recipient'], expected, attempts=1))
        expected['attachmentSha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'Attachment bytes'): mail.read_message(self.clients, self.users['recipient'], expected, attempts=1)
        expected, _ = self.read_fixture(duplicate=True)
        with self.assertRaisesRegex(ValueError, 'Duplicate delivered'): mail.read_message(self.clients, self.users['recipient'], expected, attempts=1)

    def test_empty_search_retries_only_reads_then_fails(self):
        expected, _ = self.read_fixture()
        imap = self.clients.imap.return_value.__enter__.return_value
        imap.uid.side_effect = lambda *args: ('OK', [b''])
        pause = MagicMock()
        with self.assertRaises(TimeoutError): mail.read_message(self.clients, self.users['recipient'], expected, attempts=2, pause=pause)
        pause.assert_called_once_with(1)
        self.clients.smtp.assert_not_called()

    def test_native_endpoint_must_belong_to_the_invocation_generation(self):
        context = {'containerId': 'a' * 64, 'deploymentName': 'q-unit-mail', 'runtimeFingerprint': 'b' * 64, 'address': '10.89.1.5'}
        row = {'Id': context['containerId'], 'Config': {'Labels': {'io.p0v3.private-deployment': context['deploymentName'],
            'io.p0v3.runtime-fingerprint': context['runtimeFingerprint']}}, 'State': {'Running': True},
            'HostConfig': {'NetworkMode': 'private', 'PortBindings': {}}, 'NetworkSettings': {'Networks': {'q-unit-net': {'IPAddress': context['address']}}}}
        run = MagicMock(return_value=MagicMock(stdout=json.dumps([row]).encode()))
        result = mail.verify_endpoint(context, 'q-unit', run)
        self.assertEqual(context['containerId'], result['containerId'])
        self.assertEqual(mail.PODMAN + ['inspect', context['containerId']], run.call_args.args[0])
        self.assertEqual({'check': True, 'capture_output': True, 'timeout': 20,
                          'env': {'PATH': '/usr/bin:/bin',
                                  'HOME': os.environ.get('HOME', '/nonexistent')}},
                         run.call_args.kwargs)
        with self.assertRaises(ValueError): mail.verify_endpoint(context, 'q-foreign', run)
        row['HostConfig']['NetworkMode'] = 'host'
        run.return_value.stdout = json.dumps([row]).encode()
        with self.assertRaises(ValueError): mail.verify_endpoint(context, 'q-unit', run)
        row['HostConfig']['NetworkMode'] = 'private'
        row['Config']['Labels']['io.p0v3.runtime-fingerprint'] = 'c' * 64
        run.return_value.stdout = json.dumps([row]).encode()
        with self.assertRaises(ValueError): mail.verify_endpoint(context, 'q-unit', run)

    def canonical_mail_fixture(self, phase):
        """Synthetic sealed r9 member and owner-projected mail identity, no host probes."""
        generation = 'q-012345abcdef'
        name = generation + '-v2'
        graph = {'indexSha256': 'a' * 64, 'manifestSha256': 'b' * 64}
        processes = [{'id': 'mail', 'oneShot': False}]
        if phase == 'INSTALL':
            processes.append({'id': 'mail-init', 'oneShot': True})
        manifest = {'name': name, 'store': 'CANONICAL_V2', 'processes': processes,
            'fragmentBinding': {'recipe': 'canonical-shared-core-v3', 'phase': phase,
                'resources': {'fragments/v3/canonical/r9/index.yaml': graph['indexSha256'],
                    'fragments/v3/canonical/r9/manifest.yaml': graph['manifestSha256'],
                    'fragments/v3/mailserver/r1/fragment.yaml': 'c' * 64}}}
        manifest_file = self.out / ('selected-mail-' + phase.lower() + '.json')
        manifest_file.write_text(json.dumps(manifest))
        manifest_file.chmod(0o600)
        address, cid, fingerprint = '10.89.1.5', 'd' * 64, 'e' * 64
        leaf = b'original mail seed certificate leaf'
        context = {'canonicalRecipe': 'canonical-shared-core-v3',
            'selectedR9Graph': graph,
            'manifest': {'path': str(manifest_file), 'sha256': mail.digest(manifest_file.read_bytes()),
                         'runtimeFingerprint': fingerprint},
            'deploymentName': name, 'runtimeFingerprint': fingerprint, 'containerId': cid,
            'hostname': 'mail', 'approvedMailHost': 'mail', 'address': address,
            'imapPort': 2993, 'mailLeafSha256': mail.digest(leaf)}
        row = {'Id': cid, 'Name': 'p0v3-live-' + name + '-mail',
            'State': {'Running': True, 'Pid': 1234},
            'Config': {'Labels': {'io.p0v3.private-deployment': name,
                                  'io.p0v3.runtime-fingerprint': fingerprint}},
            'HostConfig': {'PortBindings': {}},
            'NetworkSettings': {'Networks': {'p0v3-live-' + name + '-mail-data':
                                            {'IPAddress': address}}}}
        return context, {'generationId': generation, 'phase': phase}, manifest, row, leaf

    def observe_canonical_mail(self, context, binding, row, leaf):
        # Every potential Podman/TLS operation is mocked; return a bounded
        # readback only if the selected graph, member, SNI and leaf all agree.
        observed = MagicMock(returncode=0, stdout=json.dumps([row]).encode())
        connection = MagicMock()
        connection.__enter__.return_value.getpeercert.return_value = leaf
        tls = object()
        with patch.object(mail.subprocess, 'run', return_value=observed) as podman, \
             patch.object(mail, 'NativeClients') as clients, \
             patch.object(mail, 'tls_socket', return_value=connection) as socket:
            clients.return_value.tls = tls
            result = mail.canonical_identity(context, binding)
            podman.assert_called_once_with(mail.CANONICAL_PODMAN +
                ['inspect', 'p0v3-live-' + context['deploymentName'] + '-mail'],
                capture_output=True, timeout=25)
            socket.assert_called_once_with(context['address'], 2993, 'mail', tls)
            return result

    def test_selected_mail_sni_exact_seed_san_install_and_cold_restore(self):
        for phase in ('INSTALL', 'RESTORE'):
            with self.subTest(phase=phase):
                context, binding, _, row, leaf = self.canonical_mail_fixture(phase)
                result = self.observe_canonical_mail(context, binding, row, leaf)
                self.assertEqual(binding['generationId'], result['sourceGenerationId'])
                self.assertEqual(row['Id'], result['mailContainerId'])
                self.assertEqual(context['runtimeFingerprint'], result['runtimeFingerprint'])

    def test_selected_mail_rejects_foreign_hostname_approval_network_cid_and_initializer(self):
        for phase, change in (('INSTALL', 'foreign-host'), ('INSTALL', 'foreign-approved'),
                              ('INSTALL', 'wrong-network'), ('INSTALL', 'wrong-cid'),
                              ('RESTORE', 'foreign-host'), ('RESTORE', 'replayed-initializer')):
            with self.subTest(phase=phase, change=change):
                context, binding, manifest, row, leaf = self.canonical_mail_fixture(phase)
                if change == 'foreign-host':
                    context['hostname'] = 'mail.datamancy.net'
                    context['approvedMailHost'] = 'mail.datamancy.net'
                elif change == 'foreign-approved':
                    context['approvedMailHost'] = 'mail.datamancy.net'
                elif change == 'wrong-network':
                    row['NetworkSettings']['Networks'] = {'foreign-network': {'IPAddress': context['address']}}
                elif change == 'wrong-cid':
                    row['Id'] = 'f' * 64  # Same selected name/labels/network, replaced CID.
                else:
                    manifest['processes'].append({'id': 'mail-init', 'oneShot': True})
                    path = Path(context['manifest']['path'])
                    path.write_text(json.dumps(manifest))
                    context['manifest']['sha256'] = mail.digest(path.read_bytes())
                with patch.object(mail.subprocess, 'run', return_value=MagicMock(
                         returncode=0, stdout=json.dumps([row]).encode())) as podman, \
                     patch.object(mail, 'NativeClients') as clients, \
                     patch.object(mail, 'tls_socket') as socket:
                    with self.assertRaises(ValueError):
                        mail.canonical_identity(context, binding)
                    socket.assert_not_called()
                    clients.assert_not_called()
                    if change == 'replayed-initializer':
                        podman.assert_not_called()

    def test_selected_mail_rejects_changed_served_leaf_after_private_tls_readback(self):
        context, binding, _, row, leaf = self.canonical_mail_fixture('RESTORE')
        observed = MagicMock(returncode=0, stdout=json.dumps([row]).encode())
        connection = MagicMock()
        connection.__enter__.return_value.getpeercert.return_value = b'foreign leaf'
        with patch.object(mail.subprocess, 'run', return_value=observed) as podman, \
             patch.object(mail, 'NativeClients') as clients, \
             patch.object(mail, 'tls_socket', return_value=connection) as socket:
            clients.return_value.tls = object()
            with self.assertRaisesRegex(ValueError, 'leaf certificate changed'):
                mail.canonical_identity(context, binding)
            podman.assert_called_once()
            socket.assert_called_once()
            connection.__enter__.return_value.getpeercert.assert_called_once_with(binary_form=True)
            self.assertEqual(mail.digest(leaf), context['mailLeafSha256'])

    def test_all_denials_are_native_protocol_failures_and_never_data(self):
        smtp = [MagicMock() for _ in range(4)]
        self.clients.smtp.side_effect = [MagicMock(__enter__=MagicMock(return_value=x)) for x in smtp]
        smtp[0].mail.return_value = (530, b'auth required')
        smtp[1].login.side_effect = mail.smtplib.SMTPAuthenticationError(535, b'denied')
        smtp[2].mail.return_value = (553, b'forged')
        smtp[3].mail.return_value = (250, b'ok')
        smtp[3].rcpt.return_value = (550, b'no relay')
        imap = self.clients.imap.return_value.__enter__.return_value
        imap.login.side_effect = mail.imaplib.IMAP4.error('[AUTHENTICATIONFAILED] denied')
        mail.denials(self.clients, self.users)
        for client in smtp: client.sendmail.assert_not_called()


if __name__ == '__main__':
    unittest.main()
