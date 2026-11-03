#!/usr/bin/env python3
"""Invocation-bound synthetic SMTP/IMAP workflow. No Internet delivery or retry of DATA.

RESTORE is deliberately refused until generation isolation/bootstrap evidence is wired;
readable messages alone are not proof of those controller-owned assertions.
"""
import sys
if not __debug__:
    raise SystemExit('Optimized Python is not supported')
import argparse
import email
from email.message import EmailMessage
from email import policy
import hashlib
import imaplib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import socket
import ssl
import stat
import subprocess
import time

ASSERTIONS = {'smtp-imap-readback', 'attachment-bytes', 'sender-relay-denial', 'authorization-denial'}
DOMAIN = 'p0v3.example.org'


def require(value, message):
    if not value:
        raise ValueError(message)


def private_json(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Absolute unlinked private input required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_nlink == 1 and info.st_uid == os.getuid() and info.st_size <= 1048576,
                'Unsafe private input')
        return json.load(stream)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    if not isinstance(data, bytes):
        data = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(data)


def tls_socket(address, port, hostname, context):
    raw = socket.create_connection((address, port), timeout=20)
    try:
        return context.wrap_socket(raw, server_hostname=hostname)
    except BaseException:
        raw.close()
        raise


def verify_endpoint(context, generation_id, run=subprocess.run):
    """Read-only native namespace/endpoint binding, not a caller-authored healthy flag."""
    require(re.fullmatch(r'q-[a-z0-9-]{1,64}', generation_id), 'Invalid generation binding')
    deployment = context['deploymentName']
    require(deployment.startswith(generation_id + '-') and re.fullmatch(r'[a-z][a-z0-9-]{0,95}', deployment),
            'Mail deployment is outside invocation generation')
    require(re.fullmatch(r'[a-f0-9]{64}', context['containerId']) and
            re.fullmatch(r'[a-f0-9]{64}', context['runtimeFingerprint']), 'Invalid native identity')
    observed = run(['/usr/bin/podman', 'inspect', context['containerId']], check=True, capture_output=True,
                   timeout=20, env={'PATH': '/usr/bin:/bin', 'HOME': os.environ.get('HOME', '/nonexistent')})
    require(len(observed.stdout) <= 1048576, 'Oversized native identity observation')
    rows = json.loads(observed.stdout)
    require(len(rows) == 1 and rows[0]['Id'] == context['containerId'], 'Foreign inspected container')
    row = rows[0]
    labels = row['Config']['Labels']
    require(labels.get('io.p0v3.private-deployment') == deployment and
            labels.get('io.p0v3.runtime-fingerprint') == context['runtimeFingerprint'] and
            row['State']['Running'] is True, 'Mail runtime identity changed')
    networks = row['NetworkSettings']['Networks']
    require(networks and any(net.get('IPAddress') == context['address'] for net in networks.values()) and
            not row['HostConfig'].get('PortBindings') and row['HostConfig'].get('NetworkMode') != 'host',
            'Mail endpoint is not the declared private container')
    return {'containerId': row['Id'], 'deploymentName': deployment, 'runtimeFingerprint': context['runtimeFingerprint'],
            'networks': sorted(networks), 'address': context['address']}


class NativeClients:
    def __init__(self, context):
        self.address = str(ipaddress.ip_address(context['address']))
        require(ipaddress.ip_address(self.address).is_private and not ipaddress.ip_address(self.address).is_unspecified,
                'Private numeric mail address required')
        self.hostname = context['hostname']
        require(re.fullmatch(r'[a-z][a-z0-9.-]{0,252}', self.hostname), 'Invalid TLS hostname')
        require(context['smtpPort'] == 2465 and context['imapPort'] == 2993, 'Only private implicit-TLS listeners supported')
        ca = Path(context['caFile'])
        require(ca.is_absolute() and ca.resolve() == ca and ca.is_file(), 'Explicit unlinked CA file required')
        require(digest(ca.read_bytes()) == context['caSha256'], 'CA digest changed')
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def smtp(self):
        outer = self
        class Client(smtplib.SMTP_SSL):
            def _get_socket(self, host, port, timeout):
                return tls_socket(outer.address, port, outer.hostname, outer.tls)
        return Client(self.hostname, 2465, local_hostname='probe.example.invalid', context=self.tls, timeout=20)

    def imap(self):
        outer = self
        class Client(imaplib.IMAP4_SSL):
            def _create_socket(self, timeout):
                return tls_socket(outer.address, self.port, outer.hostname, outer.tls)
        return Client(self.hostname, 2993, ssl_context=self.tls, timeout=20)


def credentials(context):
    users = private_json(context['credentialsFile'])
    require(set(users) == {'sender', 'recipient'}, 'Exact synthetic mail principals required')
    for user in users.values():
        require(set(user) == {'address', 'password'} and re.fullmatch(r'[a-z][a-z0-9-]{0,31}@p0v3\.example\.org', user['address'])
                and isinstance(user['password'], str) and 16 <= len(user['password']) <= 256 and
                '\r' not in user['password'] and '\n' not in user['password'], 'Invalid synthetic credential')
    require(users['sender']['address'] != users['recipient']['address'] and
            users['sender']['password'] != users['recipient']['password'], 'Distinct mail principals required')
    return users


def denials(clients, users):
    sender, recipient = users['sender'], users['recipient']
    with clients.smtp() as client:
        # Complete protocol greeting so a syntax/sequence rejection cannot masquerade as auth denial.
        client.ehlo_or_helo_if_needed()
        # Anonymous submission must be denied before DATA. No external delivery is attempted.
        code, _ = client.mail(sender['address'])
        if code == 250:
            code, _ = client.rcpt(recipient['address'])
        require(code in (530, 550, 553, 554), 'Anonymous submission was not denied')
    with clients.smtp() as client:
        try:
            client.login(sender['address'], 'incorrect-' + secrets.token_hex(16))
        except smtplib.SMTPAuthenticationError as error:
            require(error.smtp_code == 535, 'Unexpected auth denial')
        else:
            raise ValueError('Wrong SMTP password accepted')
    with clients.imap() as client:
        try:
            client.login(recipient['address'], sender['password'])
        except imaplib.IMAP4.error as error:
            require(re.search(r'AUTHENTICATIONFAILED|authentication failed|invalid credentials', str(error), re.I),
                    'IMAP transport/protocol error is not credential denial')
        else:
            raise ValueError('Wrong IMAP principal credential accepted')
    with clients.smtp() as client:
        client.login(sender['address'], sender['password'])
        require(client.mail(recipient['address'])[0] in (550, 553, 554), 'Forged sender accepted')
    with clients.smtp() as client:
        client.login(sender['address'], sender['password'])
        require(client.mail(sender['address'])[0] == 250, 'Valid sender rejected')
        require(client.rcpt('outside@example.invalid')[0] in (550, 553, 554), 'External relay accepted')


def read_message(clients, recipient, expected, attempts=30, pause=time.sleep):
    for attempt in range(attempts):
        with clients.imap() as client:
            require(client.login(recipient['address'], recipient['password'])[0] == 'OK', 'IMAP authentication failed')
            require(client.select('INBOX', readonly=True)[0] == 'OK', 'INBOX unavailable')
            validity = client.response('UIDVALIDITY')[1]
            require(validity and len(validity) == 1 and validity[0].isdigit(), 'Missing mailbox identity')
            status, found = client.uid('search', None, 'HEADER', 'Message-ID', '"' + expected['messageId'] + '"')
            require(status == 'OK' and len(found) == 1, 'IMAP search failed')
            candidates = found[0].split()
            require(len(candidates) <= 32, 'Ambiguous mail search')
            matches = []
            for uid in candidates:
                require(uid.isdigit(), 'Invalid UID')
                status, rows = client.uid('fetch', uid, '(BODY.PEEK[])')
                payloads = [row[1] for row in rows if isinstance(row, tuple) and len(row) == 2 and isinstance(row[1], bytes)]
                require(status == 'OK' and len(payloads) == 1 and len(payloads[0]) <= 1048576, 'Invalid bounded mail readback')
                raw = payloads[0]
                message = email.message_from_bytes(raw, policy=policy.default)
                if message.get_all('Message-ID') != [expected['messageId']]:
                    continue
                require(message.get_all('Subject') == [expected['subject']], 'Message subject identity mismatch')
                attachments = list(message.iter_attachments())
                require(len(attachments) == 1 and attachments[0].get_filename() == 'synthetic.bin', 'Attachment identity mismatch')
                require(digest(attachments[0].get_payload(decode=True)) == expected['attachmentSha256'], 'Attachment bytes differ')
                body = message.get_body(preferencelist=('plain',))
                require(body is not None and digest(body.get_content().replace('\r\n', '\n').encode()) == expected['bodySha256'], 'Message body differs')
                matches.append((uid.decode(), validity[0].decode(), raw))
            require(len(matches) <= 1, 'Duplicate delivered identity')
            if matches:
                return matches[0]
        if attempt + 1 < attempts:
            pause(1)
    raise TimeoutError('Mail not observed; SMTP submission must not be retried')


def execute(request, clients=None, users=None):
    require(request['schemaVersion'] == 1, 'Unknown request schema')
    invocation = request['invocation']
    require(invocation['serviceId'] == 'mailserver' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Unsupported mail journey')
    require(invocation['binding']['phase'] == 'INSTALL' and request.get('sourceOracle') is None,
            'RESTORE requires controller isolation and bootstrap-retirement integration; not implemented')
    require(set(invocation['requiredAssertions']) == ASSERTIONS, 'Unsupported mail assertions')
    require(re.fullmatch(r'case-[a-zA-Z0-9-]{1,96}', invocation['invocationId']), 'Invalid invocation identity')
    out = Path(request['artifactDirectory'])
    info = out.lstat()
    require(out.is_absolute() and out.resolve() == out and stat.S_ISDIR(info.st_mode) and
            stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), 'Private artifact directory required')
    users = users if users is not None else credentials(request['context'])
    if clients is None:
        binding = verify_endpoint(request['context'], invocation['binding']['generationId'])
        save(out / 'mail-endpoint.json', binding)
        clients = NativeClients(request['context'])
    denials(clients, users)
    nonce = secrets.token_hex(16)
    attachment = secrets.token_bytes(4096)
    body = 'Synthetic invocation mail ' + nonce + '\n'
    expected = {'messageId': '<' + nonce + '@' + DOMAIN + '>', 'subject': 'Qualified private mail ' + nonce,
                'bodySha256': digest(body.encode()), 'attachmentSha256': digest(attachment)}
    message = EmailMessage(policy=policy.SMTP)
    message['From'] = users['sender']['address']
    message['To'] = users['recipient']['address']
    message['Message-ID'] = expected['messageId']
    message['Subject'] = expected['subject']
    message.set_content(body)
    message.add_attachment(attachment, maintype='application', subtype='octet-stream', filename='synthetic.bin')
    encoded = message.as_bytes()
    # Durable CREATE_NEW BEFORE SMTP DATA. Interrupted/unknown effects never permit a retry.
    intent = {'invocationId': invocation['invocationId'], 'wireSha256': digest(encoded), 'fixture': expected}
    artifacts = {'mail-send-intent.json': save(out / 'mail-send-intent.json', intent)}
    if (out / 'mail-endpoint.json').is_file():
        artifacts['mail-endpoint.json'] = digest((out / 'mail-endpoint.json').read_bytes())
    with clients.smtp() as client:
        client.login(users['sender']['address'], users['sender']['password'])
        require(client.sendmail(users['sender']['address'], [users['recipient']['address']], encoded) == {}, 'SMTP recipients rejected')
    artifacts['mail-send-outcome.json'] = save(out / 'mail-send-outcome.json', {'accepted': True, 'invocationId': invocation['invocationId']})
    uid, validity, raw = read_message(clients, users['recipient'], expected)
    artifacts['mail-readback.eml'] = save(out / 'mail-readback.eml', raw)
    oracle = expected | {'uid': uid, 'uidValidity': validity, 'rawSha256': digest(raw)}
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'assertions': {key: True for key in sorted(ASSERTIONS)},
            'artifacts': artifacts, 'oracle': oracle}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    result = execute(private_json(args.request))
    save(Path(args.result), result)


if __name__ == '__main__':
    main()
