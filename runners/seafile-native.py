#!/usr/bin/python3
"""Invocation-bound native Seafile bytes/sharing adapter. No retries or synthetic successes.

Desktop sync conflicts and controller recovery attestation are deliberately not inferred
from API readback. Unsupported required assertions are returned false (exit 1).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def private_bytes(path, maximum=1048576):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Noncanonical private input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= maximum,
                'Unsafe private input')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        require(len(data) <= maximum, 'Oversized private input')
        return data
    finally:
        os.close(fd)


def read_json(path):
    return json.loads(private_bytes(path), object_pairs_hook=unique)


def save(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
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


class Client:
    def __init__(self, endpoint, ca_file):
        parsed = urllib.parse.urlsplit(endpoint)
        require((parsed.scheme, parsed.hostname, parsed.port) in
                {('https', 'files.datamancy.net', None), ('https', 'files.datamancy.net', 443),
                 ('https', 'files', 8443)} and parsed.path in ('', '/') and
                not parsed.query and not parsed.fragment and not parsed.username and not parsed.password,
                'Unapproved Seafile origin')
        self.endpoint = endpoint.rstrip('/')
        self.origin = urllib.parse.urlsplit(self.endpoint)
        ca = private_bytes(ca_file).decode('ascii')
        tls = ssl.create_default_context(cadata=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=tls), NoRedirect())
        self.tokens = {}

    def url(self, path):
        require(isinstance(path, str) and not any(ord(c) < 33 or ord(c) == 127 for c in path)
                and '\\' not in path, 'Malformed native URL')
        parsed = urllib.parse.urlsplit(path)
        if parsed.scheme or parsed.netloc:
            require((parsed.scheme, parsed.netloc) == (self.origin.scheme, self.origin.netloc)
                    and not parsed.fragment, 'Foreign native download origin')
            return path
        require(path.startswith('/') and not path.startswith('//') and not parsed.fragment,
                'Malformed native API path')
        return self.endpoint + path

    def request(self, path, role=None, method='GET', form=None, body=None, content_type=None):
        headers = {}
        if role:
            headers['Authorization'] = 'Token ' + self.tokens[role]
        if form is not None:
            require(body is None, 'Ambiguous body')
            body = urllib.parse.urlencode(form).encode()
            content_type = 'application/x-www-form-urlencoded'
        if content_type:
            headers['Content-Type'] = content_type
        request = urllib.request.Request(self.url(path), data=body, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read(16777217)
            require(len(data) <= 16777216, 'Native response exceeded bound')
            return response.code, data

    def api(self, path, role=None, method='GET', form=None):
        status, data = self.request(path, role, method, form)
        require(status in (200, 201), 'Native Seafile API failed')
        return json.loads(data, object_pairs_hook=unique)

    def login(self, credentials):
        require(set(credentials) == {'owner', 'reader', 'outsider'}, 'Three scoped principals required')
        names = []
        for role, entry in credentials.items():
            require(isinstance(entry, dict) and set(entry) == {'username', 'password'} and
                    all(isinstance(value, str) and value for value in entry.values()), 'Invalid credentials')
            names.append(entry['username'])
        require(len(set(names)) == 3, 'Distinct principals required')
        for role, entry in credentials.items():
            result = self.api('/api2/auth-token/', method='POST', form=entry)
            token = result.get('token')
            require(isinstance(token, str) and re.fullmatch('[a-f0-9]{40}', token), 'Invalid native token')
            self.tokens[role] = token

    def file_path(self, repo, filename):
        return '/api2/repos/' + repo + '/file/?' + urllib.parse.urlencode({'p': '/' + filename})

    def download(self, repo, filename, role='owner'):
        link = self.api(self.file_path(repo, filename), role)
        status, data = self.request(link, role)
        require(status == 200, 'Native download failed')
        return data

    def denied(self, repo, filename, role):
        return self.request(self.file_path(repo, filename), role)[0] in (403, 404)

    def share(self, repo, username, grant):
        query = urllib.parse.urlencode({'share_type': 'personal', 'user': username, 'permission': 'r'})
        self.api('/api2/shared-repos/' + repo + '/?' + query, 'owner', 'PUT' if grant else 'DELETE')

    def upload(self, repo, filename, payload):
        link = self.api('/api2/repos/' + repo + '/upload-link/', 'owner')
        boundary = 'p0v3' + secrets.token_hex(16)
        body = ('--' + boundary + '\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n--' + boundary +
                '\r\nContent-Disposition: form-data; name="file"; filename="' + filename +
                '"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + payload + ('\r\n--' + boundary + '--\r\n').encode()
        status, data = self.request(link + ('&' if '?' in link else '?') + 'ret-json=1', 'owner', 'POST',
                                    body=body, content_type='multipart/form-data; boundary=' + boundary)
        require(status == 200 and json.loads(data)[0]['name'] == filename, 'Upload not acknowledged')


def validate_oracle(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'repository', 'filename', 'sha256', 'bytes', 'readerRevoked'}, 'Invalid source oracle')
    require(isinstance(oracle['repository'], str) and re.fullmatch('[a-f0-9-]{36}', oracle['repository']) and
            isinstance(oracle['filename'], str) and re.fullmatch('p0v3-[a-f0-9]{32}\\.bin', oracle['filename']) and
            isinstance(oracle['sha256'], str) and re.fullmatch('[a-f0-9]{64}', oracle['sha256']) and
            type(oracle['bytes']) is int and oracle['bytes'] == 65536 and oracle['readerRevoked'] is True,
            'Malformed source oracle')


def exercise(client, credentials, phase, source_oracle):
    require(phase in ('INSTALL', 'RESTORE'), 'Unsupported execution phase')
    if phase == 'RESTORE':
        validate_oracle(source_oracle)
    else:
        require(source_oracle is None, 'Install cannot consume a restore oracle')
    client.login(credentials)
    assertions = {}
    if phase == 'INSTALL':
        filename = 'p0v3-' + secrets.token_hex(16) + '.bin'
        payload = secrets.token_bytes(65536)
        result = client.api('/api2/repos/', 'owner', 'POST', {'name': filename[:-4], 'desc': 'Synthetic qualification bytes'})
        repo = result.get('repo_id')
        require(isinstance(repo, str) and re.fullmatch('[a-f0-9-]{36}', repo), 'Invalid library identity')
        client.upload(repo, filename, payload)
        oracle = {'repository': repo, 'filename': filename, 'sha256': hashlib.sha256(payload).hexdigest(),
                  'bytes': len(payload), 'readerRevoked': True}
        assertions['authorization-denial'] = client.denied(repo, filename, 'outsider')
        require(assertions['authorization-denial'], 'Outsider obtained document authority')
        client.share(repo, credentials['reader']['username'], True)
        shared = client.download(repo, filename, 'reader') == payload
        require(shared, 'Shared reader bytes differ')
        client.share(repo, credentials['reader']['username'], False)
        assertions['sharing-revocation'] = client.denied(repo, filename, 'reader')
    else:
        oracle = source_oracle
        repo, filename = oracle['repository'], oracle['filename']
        assertions['authorization-denial'] = client.denied(repo, filename, 'outsider')
        assertions['sharing-revocation'] = client.denied(repo, filename, 'reader')
    readback = client.download(repo, filename)
    assertions['file-bytes'] = len(readback) == oracle['bytes'] and hashlib.sha256(readback).hexdigest() == oracle['sha256']
    if phase == 'RESTORE':
        assertions['source-oracle-readback'] = assertions['file-bytes'] and assertions['sharing-revocation']
    return assertions, oracle


def run(request, result_path, client_factory=Client):
    require(request.get('schemaVersion') == 1, 'Unsupported request')
    invocation = request['invocation']
    require(invocation['serviceId'] == 'seafile' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Unsupported native journey')
    required = invocation['requiredAssertions']
    require(isinstance(required, list) and required and len(set(required)) == len(required) and
            all(isinstance(item, str) and re.fullmatch('[a-z][a-z0-9-]{0,95}', item) for item in required), 'Invalid assertion contract')
    directory = Path(request['artifactDirectory'])
    require(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
            stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid(), 'Private artifact directory required')
    result_path = Path(result_path)
    require(result_path.is_absolute() and result_path.parent == directory and
            result_path.name not in {'files-intent.json', 'files-observation.json'} and not result_path.exists(), 'Fresh result path required')
    context = request['context']
    require(set(context) - {'sourceObservation', 'sourceInvocation'} == {'endpoint', 'caFile', 'credentialsFile'} and request['url'] in (None, context['endpoint']), 'Exact scoped context required')
    credentials = read_json(context['credentialsFile'])
    # This remains after timeout/failure: another invocation may not repeat these writes.
    save(directory / 'files-intent.json', {'invocationId': invocation['invocationId'], 'phase': invocation['binding']['phase']})
    client = client_factory(context['endpoint'], context['caFile'])
    assertions, oracle = exercise(client, credentials, invocation['binding']['phase'], request.get('sourceOracle'))
    actual = {name: assertions.get(name, False) is True for name in required}
    evidence = {'invocationId': invocation['invocationId'], 'assertions': actual, 'oracle': oracle}
    digest = save(directory / 'files-observation.json', evidence)
    save(result_path, {'schemaVersion': 1, **evidence, 'artifacts': {'files-observation.json': digest}})
    return all(actual.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        return 0 if run(read_json(args.request), args.result) else 1
    except Exception:
        # Native URLs/tokens/passwords and exceptions can contain bearer material.
        print('Native files journey failed; protected intent retained.', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
