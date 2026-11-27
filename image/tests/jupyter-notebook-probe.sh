#!/bin/bash
# Native authenticated API and kernel protocol; all credentials stay inside the disposable guest.
set -Eeuo pipefail
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
name=p0-slice-jupyter-notebook
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}} {{.Config.User}}' "$name") == 'none 10000:10000' ]]
[[ -z $(podman port "$name") ]]
state=/var/lib/p0/state/jupyter-notebook
[[ $(stat -c '%u:%a' "$state" "$state/token") == $'0:700\n10000:400' ]]
# Keep all request data and Python errors private; publish only controlled failure coordinates.
report=$(mktemp /run/p0-notebook-probe.XXXXXXXX)
trap 'rm -f -- "$report"' EXIT
rc=0
timeout 40 podman exec -i "$name" /opt/conda/bin/python - "$1" >"$report" 2>&1 <<'PY' || rc=$?
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import traceback
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4
from tornado.httpclient import HTTPRequest
from tornado.websocket import websocket_connect

def report_failure(kind, failure, trace):
    lines = ','.join(str(f.lineno) for f in traceback.extract_tb(trace) if f.filename == '<stdin>')
    status = failure.code if isinstance(failure, HTTPError) else 0
    print(f'P0-NOTEBOOK failure lines={lines} HTTP={status}')

sys.excepthook = report_failure
phase = sys.argv[1]
assert phase in ('notebook-origin', 'notebook-retained')
token = Path('/p0/token').read_text()
assert re.fullmatch('[a-f0-9]{64}', token)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = build_opener(ProxyHandler({}), NoRedirect())


def api(path, method='GET', body=None, credential=token, status=200):
    headers = {'Content-Type': 'application/json'}
    if credential:
        headers['Authorization'] = 'token ' + credential
    data = None if body is None else json.dumps(body).encode()
    try:
        with opener.open(Request('http://127.0.0.1:8888/api/' + path, data=data, headers=headers, method=method), timeout=5) as response:
            assert response.status == status
            result = response.read(32769)
            assert len(result) <= 32768
            return json.loads(result) if result else None
    except HTTPError as failure:
        if failure.code != status:
            raise


async def execute(kernel):
    session = uuid4().hex
    msg_id = uuid4().hex
    ws = await websocket_connect(HTTPRequest('ws://127.0.0.1:8888/api/kernels/' + kernel + '/channels?session_id=' + session,
        headers={'Authorization': 'token ' + token, 'Origin': 'http://127.0.0.1:8888'}, connect_timeout=4, request_timeout=8),
        max_message_size=32768)
    try:
        await ws.write_message(json.dumps({'channel': 'shell', 'header': {'msg_id': msg_id, 'msg_type': 'execute_request',
            'username': 'fixture', 'session': session, 'version': '5.3', 'date': datetime.now(timezone.utc).isoformat()},
            'parent_header': {}, 'metadata': {}, 'buffers': [], 'content': {'code': 'print(6 * 7)', 'silent': False,
            'store_history': False, 'user_expressions': {}, 'allow_stdin': False, 'stop_on_error': True}}))
        seen = ok = False
        for _ in range(40):
            reply = json.loads(await ws.read_message())
            if reply['parent_header'].get('msg_id') != msg_id:
                continue
            if reply['msg_type'] == 'stream':
                seen |= reply['content'] == {'name': 'stdout', 'text': '42\n'}
            if reply['msg_type'] == 'execute_reply':
                ok = reply['content']['status'] == 'ok'
            if seen and ok:
                return
        raise AssertionError('missing kernel output')
    finally:
        ws.close()


api('contents', credential=None, status=403)
api('contents', credential='0' * 64, status=403)
api('kernels', method='POST', body={'name': 'python3'}, credential=None, status=403)
assert api('kernels') == []
path = 'contents/offline.ipynb'
cell = {'cell_type': 'code', 'id': 'p0-witness', 'metadata': {}, 'source': 'print(6 * 7)',
        'execution_count': None, 'outputs': []}
if phase == 'notebook-origin':
    api(path, method='PUT', body={'type': 'notebook', 'format': 'json', 'content':
        {'nbformat': 4, 'nbformat_minor': 5, 'cells': [cell], 'metadata': {}}}, status=201)
observed, = api(path)['content']['cells']
# nbformat JSON can serialize multiline fields as lists of lines.
assert ''.join(observed['source']).rstrip('\n') == cell['source']
assert all(observed[k] == cell[k] for k in ('cell_type', 'id', 'execution_count', 'outputs'))
kernel = api('kernels', method='POST', body={'name': 'python3'}, status=201)['id']
assert re.fullmatch('[0-9a-f-]{36}', kernel)
try:
    asyncio.run(asyncio.wait_for(execute(kernel), 18))
finally:
    api('kernels/' + kernel, method='DELETE', status=204)
assert api('kernels') == []
PY
if (( rc != 0 )); then
    grep -m1 -E '^P0-NOTEBOOK failure lines=[0-9,]* HTTP=[0-9]+$' "$report" || :
    (exit "$rc")
fi
printf 'P0-NOTEBOOK %s native token, authorization denials, persisted notebook and executed kernel witness=42\n' "$1"
