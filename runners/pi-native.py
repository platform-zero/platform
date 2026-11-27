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
import os
import stat
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import uuid
import time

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


TUIOS_SOCKET = '''import json,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(8)
s.connect('/run/user/1000/tuios/tuios.sock')
value=json.load(sys.stdin); s.sendall(json.dumps(value).encode()+b'\\n')
line=bytearray()
while b'\\n' not in line:
    chunk=s.recv(65536)
    if not chunk or len(line)+len(chunk)>1048576: raise SystemExit('invalid native TUIOS response')
    line.extend(chunk)
reply,_,rest=bytes(line).partition(b'\\n')
if rest: raise SystemExit('extra native response bytes')
sys.stdout.write(reply.decode())
'''


def tuios_call(native, lane, verb, params):
    correlation = 'managed-pi-' + uuid.uuid4().hex
    request = {'id': correlation, 'verb': verb, 'params': params}
    output = native.exec(lane, TUIOS_SOCKET, input=json.dumps(request)).stdout
    reply = json.loads(output)
    require(reply.get('id') == correlation and 'error' not in reply and 'result' in reply,
            'native TUIOS correlation or verb failed')
    return reply['result']


def working_settled(native, lane, challenge):
    proof = json.loads(native.wl('pi-inspect', lane['id']).stdout)
    require(proof['lane_id'] == lane['id'] and proof['session'] == lane['session_name']
            and proof['observation_only'] is True and proof['proof']['window_id'], 'no live native Pi process proof')
    window = proof['proof']['window_id']
    session = lane['session_name']
    schema = tuios_call(native, lane, 'list-verbs', {})
    require('send-text' in json.dumps(schema) and 'send-keys' in json.dumps(schema),
            'native TUIOS does not support explicitly targeted prompt delivery')
    tuios_call(native, lane, 'send-text', {'session': session, 'window': window,
                                         'text': 'Return exactly this token and no other text: ' + challenge})
    tuios_call(native, lane, 'send-keys', {'session': session, 'window': window, 'keys': ['enter']})
    observed = []
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        state = tuios_call(native, lane, 'get-agent-state', {'session': session, 'window': window})
        status = state.get('state') if isinstance(state, dict) else None
        require(status in ('working', 'idle', 'needs_input', 'done', 'errored'), 'unknown native Pi hook state')
        observed.append(status)
        if status == 'idle' and 'working' in observed:
            pane = tuios_call(native, lane, 'capture-pane', {'session': session, 'window': window})
            require(challenge in json.dumps(pane), 'settled native Pi pane lacks fresh model response')
            after = json.loads(native.wl('pi-inspect', lane['id']).stdout)
            require(after['proof'] == proof['proof'] and after['activity'] == 'idle',
                    'native Pi identity changed during working/settled')
            return {'windowId': window, 'workingObserved': True, 'settledObserved': True}
        if status in ('done', 'errored'): break
        time.sleep(0.05)
    raise ValueError('real Pi working/settled hook transition was not observed; no retry')


# Review-pinned original-only extension; a changed platform source cannot silently
# become an arbitrary model-supplied tool on a qualified native lane.
ORIGINAL_EXTENSION_SHA256 = 'b5ed1b09c4010c0ea3a687995deb20fac92f52ebb5f17e5b066860a1e2e6bce5'
STAGE_UNCERTAIN = '''import hashlib,os,stat,sys
scope,extension=sys.argv[1:]
nonce=scope.rsplit('-',1)[-1]
if not scope.startswith('/home/dev/.pi/qualified-uncertain-') or len(nonce)!=32 or not all(c in '0123456789abcdef' for c in nonce): sys.exit(10)
base=os.path.dirname(scope)
if not stat.S_ISDIR(os.lstat(base).st_mode) or os.geteuid()!=os.stat('/home/dev').st_uid: sys.exit(11)
os.mkdir(scope,0o700)
p=os.path.join(scope,'extension.ts')
data=sys.stdin.buffer.read(32769)
if not data or len(data)>32768: sys.exit(12)
f=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
try:
 os.write(f,data);os.fsync(f)
finally: os.close(f)
d=os.open(scope,os.O_RDONLY|os.O_DIRECTORY)
try: os.fsync(d)
finally: os.close(d)
print(hashlib.sha256(data).hexdigest())
'''
READ_UNCERTAIN = '''import hashlib,json,os,stat,sys
scope,session=sys.argv[1:]
def take(path,limit):
 f=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  s=os.fstat(f)
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or s.st_size<2 or s.st_size>limit: sys.exit(11)
  value=os.read(f,limit+1)
  if len(value)!=s.st_size: sys.exit(12)
  return value
 finally: os.close(f)
items={n:take(os.path.join(scope,n),2048) for n in ('tool-effect.intent.json','original-marker.txt','tool-effect.result.json')}
items['session']=take(session,262144)
print(json.dumps({n:{'sha256':hashlib.sha256(b).hexdigest(),'text':b.decode('utf-8')} for n,b in items.items()}))
'''


def original_uncertain(native, lane, request, window):
    extension = (Path(__file__).resolve().parents[2] /
                 'platform/src/main/resources/runtime/pi_original_uncertain_tool.ts')
    source = extension.read_bytes()
    require(extension.is_file() and not extension.is_symlink() and
            hashlib.sha256(source).hexdigest() == ORIGINAL_EXTENSION_SHA256 and
            len(source) <= 32768, 'Reviewed original Pi tool source changed')
    nonce = uuid.uuid4().hex
    scope = '/home/dev/.pi/qualified-uncertain-' + nonce
    guest_extension = scope + '/extension.ts'
    history = '/home/dev/.pi/agent/sessions/qualified-' + uuid.uuid4().hex + '.jsonl'
    staged = native.exec(lane, STAGE_UNCERTAIN, scope, guest_extension,
                         input=source.decode('utf-8')).stdout.strip()
    require(staged == ORIGINAL_EXTENSION_SHA256, 'Guest tool source differs from reviewed extension')
    flags = ['--provider','openai','--model','gpt-6-sol','--mode','json','--print',
             '--no-extensions','--no-skills','--no-prompt-templates','--no-mcp','--no-context-files',
             '--no-builtin-tools','--tools','p0v3_original_uncertain_marker',
             '--extension',guest_extension,'--session',history,'--no-approve']
    command = native.pm('exec','--user','dev','--env','P0V3_UNCERTAIN_NONCE='+nonce,
        '--env','P0V3_UNCERTAIN_CASE_DIR='+scope,lane['container_name'],
        'env','-i','HOME=/home/dev','PATH=/usr/local/bin:/usr/bin:/bin','PI_OFFLINE=1',
        'PI_TELEMETRY=0','PI_CODING_AGENT_DIR=/run/worklane-pi',
        'P0V3_UNCERTAIN_NONCE='+nonce,'P0V3_UNCERTAIN_CASE_DIR='+scope,
        'pi',*flags,'Call p0v3_original_uncertain_marker exactly once with nonce '+nonce,
        ok=False)
    require(command.returncode in (137,-9), 'Original Pi tool did not terminate before toolResult; no retry')
    observed = json.loads(native.exec(lane, READ_UNCERTAIN, scope, history).stdout)
    require(set(observed)=={'tool-effect.intent.json','original-marker.txt','tool-effect.result.json','session'},
            'Guest tool journal incomplete')
    intent = json.loads(observed['tool-effect.intent.json']['text'])
    marker = json.loads(observed['original-marker.txt']['text'])
    effect = json.loads(observed['tool-effect.result.json']['text'])
    records = [json.loads(line) for line in observed['session']['text'].splitlines() if line.strip()]
    calls = [item for record in records for item in record.get('message',{}).get('content',[])
             if isinstance(item,dict) and item.get('type')=='toolCall']
    acknowledgements = [record for record in records if record.get('message',{}).get('role')=='toolResult']
    require(len(calls)==1 and not acknowledgements and
            calls[0].get('id')==intent.get('toolCallId')==effect.get('toolCallId') and
            calls[0].get('name')=='p0v3_original_uncertain_marker' and
            calls[0].get('arguments',{}).get('nonce')==nonce and
            intent.get('nonce')==effect.get('nonce')==marker.get('nonce')==nonce and
            effect.get('intentSha256')==observed['tool-effect.intent.json']['sha256'] and
            effect.get('markerSha256')==observed['original-marker.txt']['sha256'] and
            effect.get('nativeAttempted') is True and
            effect.get('disposition')=='effect-observed-before-tool-result-ack' and
            re.fullmatch('[A-Za-z0-9_-]{1,128}',calls[0]['id']),
            'Original tool effect was not independently journaled before absent ACK')
    root = Path(request['artifactDirectory'])
    attempt = root / 'pi-original-tool-attempt.result.json'
    payload = {'schemaVersion':1,'sourceGeneration':request['invocation']['binding']['generationId'],
        'sourceBundleSha256':request['context']['sourceBundleSha256'],
        'sourceLaneId':lane['id'],'sourcePiWindowId':window,'sessionFile':history,
        'uncertainHistorySha256':observed['session']['sha256'],'uncertainToolCalls':[calls[0]['id']],
        'nativeAttemptIntentSha256':observed['tool-effect.intent.json']['sha256'],
        'nativeAttemptResultSha256':observed['tool-effect.result.json']['sha256'],
        'nativeAttemptVerified':True,'resultAcknowledged':False}
    fd=os.open(attempt,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(json.dumps(payload,sort_keys=True).encode());out.flush();os.fsync(out.fileno())
    return history, observed['session']['text'], payload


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
        hook = working_settled(native, lane, 'p0v3-' + uuid.uuid4().hex)
        uncertain_path, uncertain_session, attempt = original_uncertain(native,lane,request,hook['windowId'])
        oracle = {'laneId': lane['id'], 'laneSession': lane['session_name'], 'sessionFile': session,
                  'challenge': challenge, 'responseSha256': digest,
                  'provider': 'openai', 'model': 'gpt-6-sol', 'hookWindowId': hook['windowId'],
                  'uncertainSessionFile': uncertain_path}
    else:
        oracle = request['sourceOracle']
        receipt = base.restore_receipt(native, request, oracle)
        require(oracle['laneId'] != lane['id'] and oracle['laneSession'] != lane['session_name']
                and receipt['sourcePiWindowId'] == oracle['hookWindowId'],
                'restored Pi adopted source lane or process identity')
        require(re.fullmatch(r'/home/dev/\.pi/agent/sessions/qualified-[a-f0-9]{32}\.jsonl', oracle['sessionFile'])
                and re.fullmatch(r'p0v3-[a-f0-9]{32}', oracle['challenge']), 'unsafe source oracle')
        saved = native.exec(lane, 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())', oracle['sessionFile']).stdout
        require(oracle['provider'] == 'openai' and oracle['model'] == 'gpt-6-sol'
                and response(saved, oracle['challenge'], True) == oracle['responseSha256'], 'original Pi history was not restored')
        # Readback never resumes the historical session or its tools. A separate
        # tool-free request checks fresh restored credentials without replay.
        challenge = 'p0v3-' + uuid.uuid4().hex
        target_session = '/home/dev/.pi/agent/sessions/qualified-' + uuid.uuid4().hex + '.jsonl'
        response(request_model(native, lane, challenge, target_session).stdout, challenge)
        hook = working_settled(native, lane, 'p0v3-' + uuid.uuid4().hex)
        require(hook['windowId'] == receipt['targetPiWindowId'] and
                hook['windowId'] != oracle['hookWindowId'], 'restored Pi reuses historical window')
    denied = request_model(native, lane, 'synthetic-denied', denied=True)
    require(denied.returncode != 0 and 'No API key found for openai' in denied.stdout + denied.stderr,
            'missing-credential denial was not established')
    actual = {'authenticated-model-request': True, 'provider-model-binding': True,
              'authorization-denial': True, 'working-settled-hooks': True}
    if phase == 'RESTORE':
        actual['source-oracle-readback'] = True
        actual['restore-isolation'] = True
        actual['bootstrap-not-replayed'] = True
    # Unknown tool attempts are not replayed: only actual original session records can establish this.
    history = oracle['uncertainSessionFile']
    require(re.fullmatch(r'/home/dev/\.pi/agent/sessions/qualified-[a-f0-9]{32}\.jsonl', history)
            and history != oracle['sessionFile'], 'uncertain session path is not independent original Pi history')
    original = (uncertain_session if phase == 'INSTALL' else native.exec(lane,
        'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())', history).stdout)
    records = [json.loads(line) for line in original.splitlines() if line.strip()]
    require(records and all(isinstance(record.get('message', {}), dict) for record in records),
            'invalid original Pi session journal')
    attempted = {item['id'] for record in records for item in record.get('message', {}).get('content', [])
                 if isinstance(item, dict) and item.get('type') == 'toolCall' and isinstance(item.get('id'), str)}
    acknowledged = {record.get('message', {}).get('toolCallId') for record in records
                    if record.get('message', {}).get('role') == 'toolResult'}
    uncertain = attempted - acknowledged
    require(uncertain and all(re.fullmatch('[A-Za-z0-9_-]{1,128}', identifier) for identifier in uncertain),
            'no original uncertain tool attempt to preserve')
    if phase == 'INSTALL':
        oracle['uncertainToolCalls'] = sorted(uncertain)
        oracle['uncertainHistorySha256'] = hashlib.sha256(original.encode()).hexdigest()
    else:
        require(uncertain == set(receipt['uncertainToolCalls']) == set(oracle['uncertainToolCalls'])
                and hashlib.sha256(original.encode()).hexdigest() == oracle['uncertainHistorySha256'],
                'original pending tool history changed or was replayed')
        require(re.fullmatch(r'/home/dev/\.pi/agent/sessions/qualified-[a-f0-9]{32}\.jsonl', target_session)
                and target_session not in (history, oracle['sessionFile']), 'new target session reused source history')
        fresh = native.exec(lane, 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())', target_session).stdout
        require(not any(item.get('type') in ('toolCall', 'toolResult') and
                        item.get('id', item.get('toolCallId')) in uncertain
                        for record in (json.loads(line) for line in fresh.splitlines() if line.strip())
                        for item in record.get('message', {}).get('content', []) if isinstance(item, dict)),
                'uncertain historical tool attempt replayed in fresh target session')
    actual['uncertain-tool-no-replay'] = True
    return actual, oracle


if __name__ == '__main__':
    try:
        raise SystemExit(base.main('pi', exercise))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        raise SystemExit('Pi native operation failed; no model/tool retry performed')
