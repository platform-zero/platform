#!/usr/bin/python3
"""Native Jupyter REST/kernel WebSocket journey, never a mocked production adapter."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def private_bytes(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Canonical private path required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
                and info.st_nlink == 1 and info.st_size <= 1048576, 'Unsafe private input')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(1048577)
        require(len(data) <= 1048576, 'Oversized input')
        return data
    finally:
        os.close(fd)


def load(path):
    return json.loads(private_bytes(path), object_pairs_hook=unique)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def save(path, value):
    data = encoded(value) + b'\n'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(data).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class WebSocket:
    """Bounded RFC6455 text channel; no extension, redirect, binary or replay fallback."""
    def __init__(self, endpoint, path, token, tls):
        parsed = urllib.parse.urlsplit(endpoint)
        self.socket = tls.wrap_socket(socket.create_connection((parsed.hostname, parsed.port or 443), timeout=20),
                                      server_hostname=parsed.hostname)
        self.deadline = time.monotonic() + 90
        self.buffer = bytearray()
        try:
            nonce = base64.b64encode(secrets.token_bytes(16)).decode()
            request = ('GET ' + path + ' HTTP/1.1\r\nHost: ' + parsed.netloc + '\r\nUpgrade: websocket\r\n'
                       'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ' + nonce +
                       '\r\nAuthorization: token ' + token + '\r\nOrigin: ' + endpoint + '\r\n\r\n')
            self.socket.sendall(request.encode('ascii'))
            header = bytearray()
            while not header.endswith(b'\r\n\r\n'):
                header += self.read(1)
                require(len(header) <= 16384, 'Oversized WebSocket handshake')
            lines = header.decode('ascii').split('\r\n')
            require(lines[0].split(' ', 2)[:2] == ['HTTP/1.1', '101'], 'Kernel WebSocket refused')
            headers = {}
            for line in lines[1:-2]:
                key, value = line.split(':', 1)
                require(key.lower() not in headers, 'Duplicate WebSocket header')
                headers[key.lower()] = value.strip()
            accept = base64.b64encode(hashlib.sha1((nonce + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            require(headers.get('sec-websocket-accept') == accept and headers.get('upgrade', '').lower() == 'websocket'
                    and 'upgrade' in headers.get('connection', '').lower().split(', ') and
                    'sec-websocket-extensions' not in headers, 'Invalid kernel WebSocket handshake')
        except BaseException:
            self.socket.close()
            raise

    def read(self, size):
        result = bytearray()
        while len(result) < size:
            remaining = self.deadline - time.monotonic()
            require(remaining > 0, 'Kernel deadline exceeded')
            self.socket.settimeout(min(remaining, 20))
            data = self.socket.recv(size - len(result))
            require(data, 'Kernel WebSocket closed')
            result += data
        return bytes(result)

    def send(self, payload, opcode=1):
        require(len(payload) <= 1048576, 'Oversized kernel frame')
        mask = secrets.token_bytes(4)
        size = len(payload)
        prefix = bytes([0x80 | opcode])
        prefix += bytes([0x80 | size]) if size < 126 else (bytes([0x80 | 126]) + struct.pack('!H', size)
                  if size <= 65535 else bytes([0x80 | 127]) + struct.pack('!Q', size))
        self.socket.sendall(prefix + mask + bytes(value ^ mask[index % 4] for index, value in enumerate(payload)))

    def receive(self):
        message = bytearray()
        fragmented = False
        while True:
            first, second = self.read(2)
            final, opcode = bool(first & 128), first & 15
            require(first & 112 == 0 and second & 128 == 0, 'Unsupported kernel frame flags')
            length = second & 127
            if length == 126:
                length = struct.unpack('!H', self.read(2))[0]
            elif length == 127:
                length = struct.unpack('!Q', self.read(8))[0]
            require(length <= 1048576 and len(message) + length <= 1048576, 'Oversized kernel message')
            if opcode >= 8:
                require(final and length <= 125, 'Invalid control frame')
                payload = self.read(length)
                if opcode == 9:
                    self.send(payload, 10); continue
                if opcode == 10:
                    continue
                raise ValueError('Kernel channel closed')
            require((opcode == 1 and not fragmented) or (opcode == 0 and fragmented), 'Unexpected kernel message type')
            message += self.read(length)
            if final:
                return json.loads(message, object_pairs_hook=unique)
            fragmented = True

    def close(self):
        self.socket.close()


class NotebookClient:
    def __init__(self, endpoint, ca_file, token_file, websocket=WebSocket):
        parsed = urllib.parse.urlsplit(endpoint)
        require((parsed.scheme, parsed.hostname, parsed.port) in {
            ('https', 'notebooks.datamancy.net', None), ('https', 'notebooks.datamancy.net', 443),
            ('https', 'notebook', 8443)} and parsed.path in ('', '/') and not parsed.query and
            not parsed.fragment and not parsed.username and not parsed.password, 'Unapproved notebook origin')
        self.endpoint = endpoint.rstrip('/')
        self.token = private_bytes(token_file).decode().strip()
        require(re.fullmatch('[a-f0-9]{64}', self.token), 'Invalid scoped notebook token')
        self.tls = ssl.create_default_context(cadata=private_bytes(ca_file).decode('ascii'))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.tls), NoRedirect())
        self.websocket = websocket

    def request(self, path, method='GET', value=None, authenticated=True):
        require(path.startswith('/api/') and not any(ord(c) < 33 for c in path), 'Invalid notebook API path')
        headers = {'Content-Type': 'application/json'}
        if authenticated:
            headers['Authorization'] = 'token ' + self.token
        request = urllib.request.Request(self.endpoint + path, data=None if value is None else encoded(value), method=method, headers=headers)
        try:
            response = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read(4194305)
            require(len(data) <= 4194304, 'Oversized notebook response')
            return response.code, data

    def api(self, path, method='GET', value=None):
        status, data = self.request(path, method, value)
        require(status in (200, 201, 204), 'Notebook API failed')
        return json.loads(data, object_pairs_hook=unique) if data else None

    def execute(self, marker):
        require(re.fullmatch('p0v3-[a-f0-9]{32}', marker), 'Invalid execution marker')
        kernel = self.api('/api/kernels', 'POST', {'name': 'python3'})
        identity = kernel.get('id')
        require(isinstance(identity, str) and re.fullmatch('[a-f0-9-]{36}', identity), 'Invalid native kernel identity')
        ws = None
        try:
            session, message = str(uuid.uuid4()), str(uuid.uuid4())
            ws = self.websocket(self.endpoint, '/api/kernels/' + identity + '/channels?session_id=' + session, self.token, self.tls)
            ws.send(encoded({'header': {'msg_id': message, 'username': 'qualification', 'session': session,
                'msg_type': 'execute_request', 'version': '5.3'}, 'parent_header': {}, 'metadata': {}, 'channel': 'shell',
                'content': {'code': 'print(' + repr(marker) + ')', 'silent': False, 'store_history': False,
                            'user_expressions': {}, 'allow_stdin': False, 'stop_on_error': True}, 'buffers': []}))
            output, reply, idle = '', False, False
            for _ in range(256):
                event = ws.receive()
                if event.get('parent_header', {}).get('msg_id') != message:
                    continue
                kind, content = event.get('msg_type', event.get('header', {}).get('msg_type')), event['content']
                if kind == 'stream':
                    require(content['name'] == 'stdout', 'Unexpected kernel error stream')
                    output += content['text']
                    require(len(output) <= 4096, 'Unbounded kernel output')
                elif kind == 'execute_reply':
                    require(content['status'] == 'ok', 'Kernel execution failed')
                    reply = True
                elif kind == 'error':
                    raise ValueError('Kernel reported an error')
                elif kind == 'status' and content['execution_state'] == 'idle':
                    idle = True
                if reply and idle:
                    require(output == marker + '\n', 'Native kernel output mismatch')
                    return output
            raise ValueError('Kernel message bound exceeded')
        finally:
            if ws is not None:
                ws.close()
            # Exactly one termination of the known new kernel; no retry after ambiguity.
            self.api('/api/kernels/' + identity, 'DELETE')


def exercise(client, phase, original):
    if phase == 'INSTALL':
        require(original is None, 'Install cannot use recovered fixture')
        marker = 'p0v3-' + secrets.token_hex(16)
        output = client.execute(marker)
        filename = marker + '.ipynb'
        notebook = {'nbformat': 4, 'nbformat_minor': 5, 'metadata': {}, 'cells': [{'cell_type': 'code',
            'id': secrets.token_hex(8), 'metadata': {}, 'source': 'print(' + repr(marker) + ')', 'execution_count': 1,
            'outputs': [{'output_type': 'stream', 'name': 'stdout', 'text': output}]}]}
        client.api('/api/contents/' + filename, 'PUT', {'type': 'notebook', 'format': 'json', 'content': notebook})
        stored = client.api('/api/contents/' + filename)['content']
        require(stored['cells'][0]['outputs'] == notebook['cells'][0]['outputs'], 'Saved native output changed')
        oracle = {'filename': filename, 'marker': marker, 'sha256': hashlib.sha256(encoded(stored)).hexdigest()}
    else:
        require(phase == 'RESTORE' and isinstance(original, dict) and set(original) == {'filename', 'marker', 'sha256'}, 'Invalid recovery oracle')
        require(re.fullmatch('p0v3-[a-f0-9]{32}', original['marker']) and original['filename'] == original['marker'] + '.ipynb'
                and re.fullmatch('[a-f0-9]{64}', original['sha256']), 'Invalid source notebook')
        oracle = original
        filename = oracle['filename']
        stored = client.api('/api/contents/' + filename)['content']
        # Distinct ephemeral execution tests the restored runtime without overwriting saved source output.
        client.execute('p0v3-' + secrets.token_hex(16))
    assertions = {'kernel-execution': True,
        'saved-notebook': hashlib.sha256(encoded(stored)).hexdigest() == oracle['sha256'],
        'authorization-denial': client.request('/api/contents/' + filename, authenticated=False)[0] in (401, 403)}
    if phase == 'RESTORE':
        assertions['source-oracle-readback'] = assertions['saved-notebook']
    return assertions, oracle


def run(request, result_path, client_factory=NotebookClient):
    require(request.get('schemaVersion') == 1, 'Unsupported request')
    invocation = request['invocation']
    require(invocation['serviceId'] == 'jupyter-notebook' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Unsupported notebook journey')
    required = invocation['requiredAssertions']
    require(isinstance(required, list) and required and len(set(required)) == len(required) and
            all(isinstance(item, str) and re.fullmatch('[a-z][a-z0-9-]{0,95}', item) for item in required), 'Invalid assertions')
    directory = Path(request['artifactDirectory'])
    require(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
            stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid(), 'Unsafe artifact directory')
    result_path = Path(result_path)
    require(result_path.is_absolute() and result_path.parent == directory and
            result_path.name not in {'notebook-intent.json', 'notebook-observation.json'} and not result_path.exists(), 'Fresh result required')
    context = request['context']
    require(set(context) - {'sourceObservation', 'sourceInvocation'} == {'endpoint', 'caFile', 'tokenFile'} and
            request['url'] in (None, context['endpoint']), 'Invalid notebook context')
    save(directory / 'notebook-intent.json', {'invocationId': invocation['invocationId'], 'phase': invocation['binding']['phase']})
    client = client_factory(context['endpoint'], context['caFile'], context['tokenFile'])
    assertions, oracle = exercise(client, invocation['binding']['phase'], request.get('sourceOracle'))
    actual = {name: assertions.get(name, False) is True for name in required}
    observation = {'invocationId': invocation['invocationId'], 'assertions': actual, 'oracle': oracle}
    digest = save(directory / 'notebook-observation.json', observation)
    save(result_path, {'schemaVersion': 1, **observation, 'artifacts': {'notebook-observation.json': digest}})
    return all(actual.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        return 0 if run(load(args.request), args.result) else 1
    except Exception:
        print('Native notebook journey failed; protected intent retained.', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
