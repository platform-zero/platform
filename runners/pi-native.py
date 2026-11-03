#!/usr/bin/env python3
"""Genuine scoped Pi model request and original session readback.

This adapter does not fabricate TUIOS working/settled events or uncertain-tool
replay evidence from a successful print response. Those required assertions
remain false, so this alone cannot qualify the full Pi journey.
"""
import sys
if not __debug__:
    raise SystemExit('optimized Python is not supported')
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import uuid

_spec = importlib.util.spec_from_file_location('managed_lane_native', Path(__file__).with_name('worklane-native.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require


def response(document, challenge, session_file=False):
    records = [json.loads(line) for line in document.splitlines() if line.strip()]
    messages = [record['message'] for record in records
                if record.get('type') in (('message',) if session_file else ('message_end',))
                and record.get('message', {}).get('role') == 'assistant']
    require(len(messages) == 1, 'expected exactly one completed model response')
    message = messages[0]
    require(message.get('provider') == 'openai' and message.get('model') == 'gpt-6-sol'
            and message.get('stopReason') == 'stop', 'provider/model or completion mismatch')
    require(all(item.get('type') != 'toolCall' for item in message['content']), 'tool call in tool-free probe')
    text = ''.join(item.get('text', '') for item in message['content'] if item.get('type') == 'text').strip()
    require(text == challenge, 'authenticated response did not satisfy fresh challenge')
    usage = message.get('usage', {})
    require(usage.get('input', 0) + usage.get('cacheRead', 0) > 0 and usage.get('output', 0) > 0, 'model response has no usage evidence')
    return hashlib.sha256(text.encode()).hexdigest()


def request_model(native, lane, challenge, session=None, denied=False):
    auth = '/home/dev/.pi/qualified-denied-' + uuid.uuid4().hex if denied else '/run/worklane-pi'
    flags = ['--provider', 'openai', '--model', 'gpt-6-sol', '--mode', 'json', '--print',
             '--no-tools', '--no-extensions', '--no-skills', '--no-prompt-templates',
             '--no-mcp', '--no-context-files', '--no-approve']
    flags += ['--session', session] if session else ['--no-session']
    # env -i inside the selected container is as important as the host scrub:
    # neither a host key nor a different inherited provider may satisfy denial.
    return native.pm('exec', '--user', 'dev', '--workdir', '/home/dev', lane['container_name'],
                     'env', '-i', 'HOME=/home/dev', 'PATH=/usr/local/bin:/usr/bin:/bin',
                     'PI_OFFLINE=1', 'PI_TELEMETRY=0', 'PI_CODING_AGENT_DIR=' + auth,
                     'pi', *flags, 'Return exactly this synthetic token and no other text: ' + challenge,
                     ok=not denied)


def exercise(native, request):
    native.rootless()
    lane, _ = native.lane(native.c['laneId'])
    phase = request['invocation']['binding']['phase']
    require(phase in ('INSTALL', 'RESTORE'), 'unknown phase')
    if phase == 'INSTALL':
        require(request.get('sourceOracle') is None, 'install may not adopt a source oracle')
        challenge = 'p0v3-' + uuid.uuid4().hex
        session = '/home/dev/.pi/agent/sessions/qualified-' + uuid.uuid4().hex + '.jsonl'
        result = request_model(native, lane, challenge, session)
        digest = response(result.stdout, challenge)
        # Independently read Pi's actual saved message, not our copy of stdout.
        saved = native.exec(lane, 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())', session).stdout
        require(response(saved, challenge, True) == digest, 'Pi session persistence differs from response')
        oracle = {'sessionFile': session, 'challenge': challenge, 'responseSha256': digest,
                  'provider': 'openai', 'model': 'gpt-6-sol'}
    else:
        oracle = request['sourceOracle']
        require(re.fullmatch(r'/home/dev/\.pi/agent/sessions/qualified-[a-f0-9]{32}\.jsonl', oracle['sessionFile'])
                and re.fullmatch(r'p0v3-[a-f0-9]{32}', oracle['challenge']), 'unsafe source oracle')
        saved = native.exec(lane, 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())', oracle['sessionFile']).stdout
        require(oracle['provider'] == 'openai' and oracle['model'] == 'gpt-6-sol'
                and response(saved, oracle['challenge'], True) == oracle['responseSha256'], 'original Pi history was not restored')
        # Readback never resumes the historical session or its tools. A separate
        # tool-free request checks fresh restored credentials without replay.
        challenge = 'p0v3-' + uuid.uuid4().hex
        response(request_model(native, lane, challenge).stdout, challenge)
    denied = request_model(native, lane, 'synthetic-denied', denied=True)
    require(denied.returncode != 0 and 'No API key found for openai' in denied.stdout + denied.stderr,
            'missing-credential denial was not established')
    actual = {'authenticated-model-request': True, 'provider-model-binding': True, 'authorization-denial': True}
    if phase == 'RESTORE':
        actual['source-oracle-readback'] = True
    return actual, oracle


if __name__ == '__main__':
    try:
        raise SystemExit(base.main('pi', exercise))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        raise SystemExit('Pi native operation failed; no model/tool retry performed')
