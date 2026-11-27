#!/usr/bin/env python3
"""Original SMTP/IMAP identities and message bytes. Never retry an uncertain DATA.

Canonical RESTORE reads original immutable Message-ID/UIDVALIDITY/UID/attachment only;
no replacement sender, IMAP mailbox, credential or initializer may be created.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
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
import sys
import time

ASSERTIONS = {'smtp-imap-readback', 'attachment-bytes', 'sender-relay-denial', 'authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--root=/mnt/media/p0-v3/release-runtime/graph',
          '--runroot=/run/p0-v3-release-runtime/store',
          '--network-config-dir=/mnt/media/p0-v3/release-runtime/network-config']
CANONICAL_PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
          '--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
          '--runroot=/run/p0-v3-canonical-v2/store',
          '--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks']
DOMAIN = 'p0v3.example.org'


def require(value, message):
    if not value:
        raise ValueError(message)


def private_bytes(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Absolute unlinked private input required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_nlink == 1 and info.st_uid == os.getuid() and info.st_size <= 1048576,
                'Unsafe private input')
        data = stream.read(1048577)
        require(len(data) == info.st_size, 'Changed private input')
        return data


def private_json(path):
    return json.loads(private_bytes(path))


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
    observed = run(PODMAN + ['inspect', context['containerId']], check=True, capture_output=True,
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


def canonical_identity(context, binding):
    """Observe the sealed source member and private original-Host/SNI TLS, not a callback."""
    generation = binding['generationId']
    require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'Foreign release generation')
    manifest = Path(context['manifest']['path'])
    spec = private_json(manifest)
    fingerprint = digest(manifest.read_bytes())
    selected = context.get('canonicalRecipe') == 'canonical-shared-core-v3'
    if selected:
        graph = context['selectedR9Graph']; binding_source = spec['fragmentBinding']
        require(set(graph) == {'indexSha256', 'manifestSha256'} and
                all(re.fullmatch(r'[a-f0-9]{64}', value) for value in graph.values()) and
                binding_source['recipe'] == 'canonical-shared-core-v3' and
                binding_source['phase'] == binding['phase'] and
                binding_source['resources']['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
                binding_source['resources']['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
                'fragments/v3/mailserver/r1/fragment.yaml' in binding_source['resources'],
                'Mail case not bound to selected immutable r9 index/manifest')
    require(fingerprint == context['manifest']['sha256'] and
            spec['name'] == generation + ('-v2' if selected else '-canonical-release-v2') and
            spec['store'] == 'CANONICAL_V2', 'Original canonical mail manifest changed')
    members = {p['id']: p for p in spec['processes']}
    require('mail' in members and members['mail'].get('oneShot', False) is False and
            (('mail-init' in members and members['mail-init']['oneShot']) if binding['phase'] == 'INSTALL'
             else 'mail-init' not in members) and
            context['deploymentName'] == spec['name'],
            'Original mail cold target replayed bootstrap or omitted original authority')
    result = subprocess.run(CANONICAL_PODMAN + ['inspect', 'p0v3-live-' + spec['name'] + '-mail'],
                            capture_output=True, timeout=25)
    require(result.returncode == 0 and len(result.stdout) < 1048576,
            'Original canonical mail container inspection unavailable')
    observed = json.loads(result.stdout)
    require(len(observed) == 1 and observed[0]['Name'].lstrip('/') ==
            'p0v3-live-' + spec['name'] + '-mail',
            'Original canonical mail container name changed')
    row = observed[0]
    # The selected owner also pins the acknowledged mail Quadlet launch CID;
    # a similarly named replacement may not inherit the source identity.
    require(not selected or row['Id'] == context['containerId'] and
            re.fullmatch(r'[a-f0-9]{64}', context['containerId']),
            'Original selected mail container ID changed')
    require(row['State']['Running'] is True and row['State']['Pid'] > 1 and
            row['Config']['Labels']['io.p0v3.private-deployment'] == spec['name'] and
            row['Config']['Labels']['io.p0v3.runtime-fingerprint'] == context['runtimeFingerprint'] and
            not row['HostConfig'].get('PortBindings') and
            context['runtimeFingerprint'] == context['manifest']['runtimeFingerprint'],
            'Original mail daemon replaced/published or fingerprint drift')
    networks = row['NetworkSettings']['Networks']
    require(context['address'] in {entry['IPAddress'] for entry in networks.values()} and
            set(networks) == {'p0v3-live-' + spec['name'] + '-mail-data'},
            'Mail listener is not the exact original generation-only private member')
    # QualificationNativeContexts derives BOTH fields from the selected sealed
    # mail-seed certificate (DNS SAN: mail), not a public ingress hostname.
    require(context['hostname'] == context['approvedMailHost'] == 'mail',
            'Non-approved original mail TLS hostname')
    with tls_socket(context['address'], context['imapPort'], context['hostname'],
                    NativeClients(context).tls) as connection:
        require(digest(connection.getpeercert(binary_form=True)) == context['mailLeafSha256'],
                'Mail original leaf certificate changed')
    return {'sourceGenerationId': generation, 'sourceDeployment': spec['name'],
            'sourceRecipeSha256': fingerprint, 'mailContainerId': row['Id'],
            'runtimeFingerprint': context['runtimeFingerprint']}


def source_isolation(context, original, binding):
    receipt = private_json(context['sourceIsolationReceiptFile'])
    require(receipt['sourceGenerationId'] == original['sourceGenerationId'] and
            receipt['targetGenerationId'] == binding['generationId'] and
            receipt['sourceDeployment'] == original['sourceDeployment'] and
            receipt['mailContainerId'] == original['mailContainerId'] and
            receipt['sourceRecipeSha256'] == original['sourceRecipeSha256'],
            'Original source isolation not bound to restored mail member')
    inspected = subprocess.run(CANONICAL_PODMAN + ['inspect', original['mailContainerId']],
                               capture_output=True, timeout=25)
    require(inspected.returncode == 0 and len(inspected.stdout) < 1048576,
            'Original source mail container inspection unavailable')
    rows = json.loads(inspected.stdout)
    require(len(rows) == 1 and rows[0]['Id'] == original['mailContainerId'] and
            rows[0]['Name'].lstrip('/') == 'p0v3-live-' + original['sourceDeployment'] + '-mail' and
            rows[0]['State']['Running'] is False and rows[0]['State']['Pid'] == 0 and
            rows[0]['Config']['Labels']['io.p0v3.runtime-fingerprint'] == original['runtimeFingerprint'],
            'Original SMTP/IMAP listener resumed or was replaced')
    return digest(Path(context['sourceIsolationReceiptFile']).read_bytes())


def execute(request, clients=None, users=None):
    require(request['schemaVersion'] == 1, 'Unknown request schema')
    invocation = request['invocation']
    require(invocation['serviceId'] == 'mailserver' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Unsupported mail journey')
    phase = invocation['binding']['phase']
    canonical = request.get('context', {}).get('canonicalRecipe') in (
        'canonical-release-v2', 'canonical-shared-core-v3')
    require(phase in ('INSTALL', 'RESTORE') and (canonical or phase == 'INSTALL') and
            (request.get('sourceOracle') is not None) == (phase == 'RESTORE'),
            'Only an original protected canonical source can be cold-read')
    require(set(invocation['requiredAssertions']) == ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()),
            'Unsupported mail assertions')
    require(re.fullmatch(r'case-[a-zA-Z0-9-]{1,96}', invocation['invocationId']), 'Invalid invocation identity')
    out = Path(request['artifactDirectory'])
    info = out.lstat()
    require(out.is_absolute() and out.resolve() == out and stat.S_ISDIR(info.st_mode) and
            stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), 'Private artifact directory required')
    context = request['context']
    if context.get('manifest') is not None:
        selected_name = invocation['binding']['generationId'] + '-v2'
        require(private_json(context['manifest']['path']).get('name') != selected_name or
                context.get('canonicalRecipe') == 'canonical-shared-core-v3',
                'Selected r9 mail cannot fall back to legacy INSTALL proof')
    users = users if users is not None else credentials(context)
    if clients is None:
        binding = canonical_identity(context, invocation['binding']) if canonical else \
            verify_endpoint(context, invocation['binding']['generationId'])
        save(out / 'mail-endpoint.json', binding)
        clients = NativeClients(context)
    if phase == 'RESTORE':
        original = request['sourceOracle']
        require(original == private_json(context['originalMailOracleFile']) and
                original['sourceGenerationId'] != invocation['binding']['generationId'] and
                original['fixture']['messageId'].startswith('<') and
                re.fullmatch(r'[a-f0-9]{64}', original['fixture']['rawSha256']),
                'Original mail fixture/source oracle replaced or reinitialized')
        if context.get('canonicalRecipe') == 'canonical-shared-core-v3':
            original_bytes = private_bytes(context['originalSourceManifestFile'])
            original_spec = json.loads(original_bytes)
            source_binding = original_spec['fragmentBinding']
            require(digest(original_bytes) == original['sourceRecipeSha256'] and
                    original_spec['name'] == original['sourceDeployment'] ==
                        original['sourceGenerationId'] + '-v2' and
                    source_binding['recipe'] == 'canonical-shared-core-v3' and
                    source_binding['phase'] == 'INSTALL' and
                    original_spec['volumes'] == private_json(context['manifest']['path'])['volumes'] and
                    source_binding['resources']['fragments/v3/canonical/r9/index.yaml'] ==
                        context['selectedR9Graph']['indexSha256'] and
                    source_binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] ==
                        context['selectedR9Graph']['manifestSha256'],
                    'Original source mail graph was replaced on isolated restore')
        isolation = source_isolation(context, original, invocation['binding'])
        denials(clients, users)
        uid, validity, raw = read_message(clients, users['recipient'], original['fixture'], attempts=1)
        require(uid == original['fixture']['uid'] and validity == original['fixture']['uidValidity'] and
                digest(raw) == original['fixture']['rawSha256'],
                'Original message UID/UIDVALIDITY/bytes changed on cold import')
        artifacts = {'mail-original-readback.eml': save(out / 'mail-original-readback.eml', raw),
                     'mail-source-isolation.json': save(out / 'mail-source-isolation.json',
                                                        {'sourceIsolationSha256': isolation})}
        return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                'assertions': {key: True for key in sorted(ASSERTIONS | RESTORE)},
                'artifacts': artifacts, 'oracle': original}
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
    if canonical:
        # Exact original bytes are retained outside this invocation's artifact directory;
        # RESTORE is forbidden to mint a replacement Message-ID, UID or original source.
        oracle = binding | {'fixture': oracle}
        original_file = Path(context['originalMailOracleFile'])
        require(original_file.is_absolute() and original_file.resolve() == original_file and
                original_file.parent != out and
                stat.S_IMODE(original_file.parent.stat().st_mode) == 0o700,
                'Separate owner-only original mail custody required')
        save(original_file, oracle)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(ASSERTIONS)},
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
