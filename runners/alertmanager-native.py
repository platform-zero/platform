#!/usr/bin/python3
"""Original alert delivery/resolution; durable silence identity across cold restore.

Resolved alerts are ephemeral and NEVER a cold-restore original. The original
silence is stored in selected alertmanager_data. No RESTORE POST or external receiver.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

HEX = re.compile(r'[a-f0-9]{64}\Z')
FINGERPRINT = re.compile(r'[a-f0-9]{16}\Z')
SILENCE_ID = re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z')
CASE = re.compile(r'[a-z][a-z0-9-]{0,95}\Z')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def private(path, maximum=1048576):
    path = Path(path)
    entry = path.lstat()
    need(path.is_absolute() and path == path.resolve() and stat.S_ISREG(entry.st_mode) and
         stat.S_IMODE(entry.st_mode) == 0o600 and entry.st_uid == os.getuid() and
         entry.st_nlink == 1 and 0 < entry.st_size <= maximum, 'Foreign/private Alertmanager input')
    return path.read_bytes()


def decode(path):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            need(name not in result, 'Duplicate native alert JSON key')
            result[name] = value
        return result
    return json.loads(private(path), object_pairs_hook=unique)


def emit(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    need(0 < len(data) <= 1048576, 'Oversized private Alertmanager evidence')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as file:
        file.write(data); file.flush(); os.fsync(file.fileno())
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return hashlib.sha256(data).hexdigest()


def original_config(client):
    status, response = client.request('alertmanager', 'private-config', 'GET', '/api/v2/status')
    need(status == 200 and isinstance(response, dict) and isinstance(response.get('config'), dict),
         'Actual Alertmanager status/config response required')
    config = response['config'].get('original')
    need(isinstance(config, str) and 'private-inert' in config and
         'receiver: private-inert' in config and all(word not in config for word in
             ('email_configs:', 'smtp_', 'webhook_configs:', 'pagerduty_configs:',
              'opsgenie_configs:', 'sns_configs:', 'slack_configs:', 'msteams_configs:')),
         'Alertmanager acquired an outward receiver or changed fixed private route')
    return hashlib.sha256(config.encode()).hexdigest()


def alert_matches(alert, labels):
    return (isinstance(alert, dict) and alert.get('labels') == labels and
            isinstance(alert.get('fingerprint'), str) and FINGERPRINT.fullmatch(alert['fingerprint']) is not None)


def no_active_alert(client, labels):
    # An ended alert is NOT a durable object. Check actual active absence after the
    # acknowledged resolution, without claiming historical alert readback.
    for attempt in range(15):
        status, rows = client.request('alertmanager', 'alert-resolved-readback-' + str(attempt),
            'GET', '/api/v2/alerts?active=true&silenced=true&inhibited=true&unprocessed=true')
        need(status == 200 and isinstance(rows, list) and len(rows) <= 4096,
             'Actual bounded Alertmanager active-alert query required')
        if not any(isinstance(row, dict) and row.get('labels') == labels for row in rows):
            return
        if attempt != 14:
            time.sleep(1)
    raise ValueError('Original alert still active after acknowledged resolution')


def original_silence(client, oracle, operation):
    silence_id = oracle['silenceId']
    need(isinstance(silence_id, str) and SILENCE_ID.fullmatch(silence_id),
         'Missing API-issued original silence identity')
    status, row = client.request('alertmanager', operation, 'GET', '/api/v2/silence/' + silence_id)
    need(status == 200 and isinstance(row, dict) and row.get('id') == silence_id and
         row.get('status', {}).get('state') == 'active' and
         row.get('matchers') == oracle['silenceMatchers'] and
         row.get('createdBy') == oracle['silenceCreatedBy'] and
         row.get('comment') == oracle['silenceComment'] and
         isinstance(row.get('startsAt'), str) and isinstance(row.get('endsAt'), str) and
         datetime.fromisoformat(row['startsAt'].replace('Z', '+00:00')) ==
             datetime.fromisoformat(oracle['silenceStartedAt'].replace('Z', '+00:00')) and
         datetime.fromisoformat(row['endsAt'].replace('Z', '+00:00')) ==
             datetime.fromisoformat(oracle['silenceEndsAt'].replace('Z', '+00:00')) and
         datetime.fromisoformat(row['startsAt'].replace('Z', '+00:00')) < datetime.now(timezone.utc) <
             datetime.fromisoformat(row['endsAt'].replace('Z', '+00:00')),
         'Selected native Alertmanager lost the SAME active original persisted silence')
    return row


def carried_original_alert_proof(request, oracle):
    """Carry *completed INSTALL* delivery/resolution, not a fresh RESTORE alert.

    C1 independently pins the stopped source result and original oracle. The
    adapter also checks the exact original invocation, observation and effect
    intents before attributing the required generic semantic names to INSTALL.
    """
    context = request['context']; current = request['invocation']
    source_intent = Path(context['sourceInvocation'])
    source_observation = Path(context['sourceObservation'])
    source_dir = source_intent.parent
    local_oracle = Path(context['sourceOracleFile'])
    expected = context['sourceOracleFileSha256']
    need(source_intent.name == 'intent.json' and
         source_dir.name == 'alertmanager--workflow--headless--native' and
         source_observation == source_dir / 'native-result.json' and
         local_oracle == Path(request['artifactDirectory']) / 'owner-proofs/source-oracle.json' and
         isinstance(expected, str) and HEX.fullmatch(expected) and
         hashlib.sha256(private(local_oracle)).hexdigest() == expected and
         hashlib.sha256(private(source_dir / 'oracle.json')).hexdigest() == expected and
         decode(source_dir / 'oracle.json') == oracle,
         'Original alert oracle is not the protected INSTALL predecessor')
    intent = decode(source_intent)
    observed_bytes = private(source_observation)
    observation = decode(source_observation)
    completed = decode(source_dir / 'result.json')
    binding = intent['binding']; target = current['binding']
    install_assertions = {'alert-delivery','alert-resolution','durable-silence-readback',
                          'authorization-denial'}
    need(intent['serviceId'] == observation['serviceId'] == 'alertmanager' and
         intent['surface'] == observation['surface'] == 'HEADLESS' and
         intent['variant'] == observation['variant'] == 'NATIVE' and
         intent['invocationId'] == observation['invocationId'] and
         intent['journey'] == 'workflow' and
         binding['phase'] == observation['phase'] == 'INSTALL' and
         binding['generationId'] == observation['generationId'] == oracle['sourceGenerationId'] and
         binding['generationId'] != target['generationId'] and
         binding.get('trialId') and binding['trialId'] == target.get('trialId') and
         binding.get('candidate') == target.get('candidate') and
         set(intent['requiredAssertions']) == install_assertions and
         observation['schemaVersion'] == 2 and
         set(observation['assertions']) == install_assertions and
         all(observation['assertions'][name] is True for name in install_assertions) and
         completed['invocation'] == intent and completed['passed'] is True and
         completed['finished'] is True and completed['exitCode'] == 0 and
         completed['observationSha256'] == hashlib.sha256(observed_bytes).hexdigest() and
         completed['artifactHashes'] == observation['artifacts'] and
         completed['artifactHashes']['oracle.json'] == expected,
         'Original INSTALL did not complete authentic delivery and resolution')
    artifacts = completed['artifactHashes']
    for filename in ('alert-open.intent.json','alert-resolve.intent.json',
                     'silence-create.intent.json','alertmanager-original-proof.json'):
        digest = hashlib.sha256(private(source_dir / filename)).hexdigest()
        need(HEX.fullmatch(artifacts[filename]) and artifacts[filename] == digest and
             observation['artifacts'][filename] == digest,
             'Original alert effect or proof is outside the completed INSTALL artifact closure')
    opened = decode(source_dir / 'alert-open.intent.json')
    resolved = decode(source_dir / 'alert-resolve.intent.json')
    silenced = decode(source_dir / 'silence-create.intent.json')
    proof = decode(source_dir / 'alertmanager-original-proof.json')
    need(opened['schemaVersion'] == resolved['schemaVersion'] == silenced['schemaVersion'] == 1 and
         opened['labels'] == oracle['labels'] and HEX.fullmatch(opened['postedBodySha256']) and
         resolved['fingerprint'] == silenced['sourceFingerprint'] == oracle['fingerprint'] and
         HEX.fullmatch(resolved['bodySha256']) and HEX.fullmatch(silenced['bodySha256']) and
         proof['phase'] == 'INSTALL' and proof['sourceGenerationId'] == binding['generationId'] and
         proof['originalAlertFingerprint'] == oracle['fingerprint'] and
         proof['silenceId'] == oracle['silenceId'] and proof['configSha256'] == oracle['configSha256'],
         'Original delivery/resolution/silence attribution changed')


def workflow(request, client):
    need(request.get('schemaVersion') == 1, 'Unknown native Alertmanager schema')
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    need(invocation['serviceId'] == 'alertmanager' and invocation['surface'] == 'HEADLESS' and
         invocation['variant'] == 'NATIVE' and phase in ('INSTALL', 'RESTORE') and
         CASE.fullmatch(invocation['invocationId']), 'Foreign Alertmanager native invocation')
    assertions = {'durable-silence-readback', 'authorization-denial'}
    if phase == 'INSTALL':
        assertions |= {'alert-delivery', 'alert-resolution'}
    else:
        # Generic journey names here mean *carried original INSTALL proofs*.
        # No target alert-delivery/resolution POST or resurrected in-memory alert.
        assertions |= {'original-alert-delivery-proof', 'original-alert-resolution-proof',
                       'alert-delivery', 'alert-resolution',
                       'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == assertions, 'Alertmanager semantic requirements changed')
    configuration_sha = original_config(client)
    root = Path(request['artifactDirectory'])
    need(root.is_absolute() and root == root.resolve() and stat.S_IMODE(root.stat().st_mode) == 0o700 and
         root.stat().st_uid == os.getuid(), 'Unowned Alertmanager case root')
    if phase == 'INSTALL':
        need(request['sourceOracle'] is None and context['receivers'] == ['private-inert'],
             'Original Alertmanager may not inherit a foreign source or outward receiver')
        uid = hashlib.sha256(invocation['invocationId'].encode()).hexdigest()[:16]
        labels = {'alertname': 'P0SyntheticAcceptance', 'scope': 'synthetic-only', 'case': uid}
        baseline, initial = client.request('alertmanager', 'alert-baseline', 'GET', '/api/v2/alerts')
        need(baseline == 200 and isinstance(initial, list) and
             not any(isinstance(a, dict) and a.get('labels') == labels for a in initial),
             'Uncertain or replayed synthetic alert exists: reconcile, never resend')
        start = datetime.now(timezone.utc)
        alert = {'labels': labels, 'annotations': {'summary': 'P0 private synthetic-only qualification'},
                 'startsAt': start.isoformat(), 'endsAt': (start + timedelta(minutes=10)).isoformat()}
        # Durable local intent BEFORE the one A13 one-use native POST, even if ACK is lost.
        attempt = {'schemaVersion': 1, 'labels': labels, 'startedAt': alert['startsAt'],
                   'postedBodySha256': hashlib.sha256(json.dumps([alert], sort_keys=True,
                       separators=(',', ':')).encode()).hexdigest()}
        attempt_sha = emit(root / 'alert-open.intent.json', attempt)
        status, _ = client.request('alertmanager', 'alert-open', 'POST', '/api/v2/alerts', [alert])
        need(status in (200, 202), 'Alertmanager POST outcome uncertain; never retry')
        active, events = client.request('alertmanager', 'alert-observe', 'GET', '/api/v2/alerts')
        need(active == 200 and isinstance(events, list), 'Cannot reconcile real Alertmanager alert')
        matches = [a for a in events if alert_matches(a, labels)]
        need(len(matches) == 1, 'Actual original synthetic alert delivery missing')
        original = matches[0]
        fingerprint = original['fingerprint']
        # Explicit resolution is another one-use journalled operation, never a retry of open.
        resolution = dict(alert, endsAt=datetime.now(timezone.utc).isoformat())
        resolve_sha = emit(root / 'alert-resolve.intent.json', {'schemaVersion': 1,
            'fingerprint': fingerprint, 'bodySha256': hashlib.sha256(json.dumps([resolution],
                sort_keys=True, separators=(',', ':')).encode()).hexdigest()})
        resolved, _ = client.request('alertmanager', 'alert-resolve', 'POST', '/api/v2/alerts', [resolution])
        need(resolved in (200, 202), 'Alert resolution uncertain; never retry')
        no_active_alert(client, labels)
        silence_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        silence = {'matchers': [{'name': 'case', 'value': uid, 'isRegex': False, 'isEqual': True}],
                   'startsAt': silence_start.isoformat(),
                   'endsAt': (silence_start + timedelta(days=365)).isoformat(),
                   'createdBy': 'p0v3-qualification',
                   'comment': 'Original private synthetic-only qualification ' + uid}
        silence_sha = emit(root / 'silence-create.intent.json', {'schemaVersion': 1,
            'sourceFingerprint': fingerprint, 'bodySha256': hashlib.sha256(json.dumps(silence,
                sort_keys=True, separators=(',', ':')).encode()).hexdigest()})
        created, response = client.request('alertmanager', 'silence-create', 'POST',
            '/api/v2/silences', silence)
        need(created == 200 and isinstance(response, dict) and
             isinstance(response.get('silenceID'), str) and SILENCE_ID.fullmatch(response['silenceID']),
             'Original durable silence POST uncertain; NEVER retry or invent an ID')
        oracle = {'kind': 'alertmanager-original-durable-silence',
                  'sourceGenerationId': invocation['binding']['generationId'],
                  'labels': labels, 'fingerprint': fingerprint, 'configSha256': configuration_sha,
                  'startedAt': alert['startsAt'], 'resolvedAt': resolution['endsAt'],
                  'receiver': 'private-inert', 'silenceId': response['silenceID'],
                  'silenceStartedAt': silence['startsAt'], 'silenceEndsAt': silence['endsAt'],
                  'silenceCreatedBy': silence['createdBy'], 'silenceComment': silence['comment'],
                  'silenceMatchers': silence['matchers']}
        actual = original_silence(client, oracle, 'original-silence-readback')
        oracle['silenceStartedAt'] = actual['startsAt']
        oracle['silenceEndsAt'] = actual['endsAt']
        artifacts = {'alert-open.intent.json': attempt_sha, 'alert-resolve.intent.json': resolve_sha,
                     'silence-create.intent.json': silence_sha}
    else:
        oracle = request['sourceOracle']
        need(isinstance(oracle, dict) and set(oracle) == {
             'kind','sourceGenerationId','labels','fingerprint','configSha256','startedAt','resolvedAt',
             'receiver','silenceId','silenceStartedAt','silenceEndsAt','silenceCreatedBy',
             'silenceComment','silenceMatchers'} and
             oracle['kind'] == 'alertmanager-original-durable-silence' and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             oracle['receiver'] == 'private-inert' and oracle['configSha256'] == configuration_sha and
             isinstance(oracle['fingerprint'], str) and FINGERPRINT.fullmatch(oracle['fingerprint']) and
             isinstance(oracle['labels'], dict) and
             oracle['labels'] == {'alertname': 'P0SyntheticAcceptance', 'scope': 'synthetic-only',
                                  'case': oracle['labels'].get('case')} and
             isinstance(oracle['labels']['case'], str) and
             re.fullmatch(r'[a-f0-9]{16}', oracle['labels']['case']) and
             oracle['silenceMatchers'] == [{'name': 'case', 'value': oracle['labels']['case'],
                                            'isRegex': False, 'isEqual': True}] and
             oracle['silenceCreatedBy'] == 'p0v3-qualification' and
             oracle['silenceComment'] == 'Original private synthetic-only qualification ' +
                oracle['labels']['case'] and
             context.get('bootstrapReplayed') is False and
             HEX.fullmatch(context.get('targetIsolationProofSha256', '')),
             'Restored Alertmanager must preserve original silence, configuration and source isolation')
        need(not any((root / file).exists() for file in ('alert-open.intent.json',
             'alert-resolve.intent.json','silence-create.intent.json')),
             'RESTORE cannot replay alert or silence effects')
        carried_original_alert_proof(request, oracle)
        original_silence(client, oracle, 'restored-original-silence-readback')
        artifacts = {}
    denied, _ = client.request('alertmanager', 'unprivileged-alert-write-denial',
        'POST' if phase == 'INSTALL' else 'GET', '/api/v2/alerts',
        [{'labels': {'alertname': 'P0UnauthorizedNeverCreate'}}] if phase == 'INSTALL' else None,
        unauthorized=True)
    need(denied in (401, 403), 'Unprivileged client retained Alertmanager authority')
    proof = {'originalAlertFingerprint': oracle['fingerprint'], 'silenceId': oracle['silenceId'],
             'configSha256': oracle['configSha256'], 'phase': phase,
             'sourceGenerationId': oracle['sourceGenerationId'],
             'targetIsolationProofSha256': context.get('targetIsolationProofSha256')}
    artifacts['alertmanager-original-proof.json'] = emit(root / 'alertmanager-original-proof.json', proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(assertions)}, 'artifacts': artifacts}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = decode(args.request)
        # A13 owns real one-use native client transport. The adapter may not fall back to
        # host http.client, raw sockets, a dummy 200, or an invented proof file.
        from observability_native import NativeQualificationTransport
        result = workflow(request, NativeQualificationTransport(request))
        emit(args.result, result)
    except Exception:
        raise SystemExit('Native Alertmanager original-state effect uncertain or unauthorized; no replay') from None


if __name__ == '__main__':
    main()
