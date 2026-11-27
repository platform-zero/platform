#!/usr/bin/python3
"""Native Hub principal IDs, two isolated original homes, quota denial and server retirement.

No administrator token, direct database write, container hook or health-only success.
Browser creates the original Notebook once; this native adapter reads actual Hub SQLite
user identities and on-disk notebook, exercises real scoped Hub HTTP sessions, retires
Bob's allocated server without deleting his original home, never replays on RESTORE.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from html.parser import HTMLParser
from http.cookies import SimpleCookie
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from urllib.parse import quote, urlencode, urlsplit


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_browser = sibling('jupyterhub-browser.py')


class _Xsrf(HTMLParser):
    def __init__(self):
        super().__init__(); self.values = []
    def handle_starttag(self, tag, attributes):
        if tag.lower() != 'input': return
        pairs = dict(attributes)
        if pairs.get('name') == '_xsrf': self.values.append(pairs.get('value'))


class HubSession:
    def __init__(self, context, phase, username, password):
        _a08.require(username in {'alice', 'bob', 'outsider'} and
            re.fullmatch(r'[a-f0-9]{64}', password), 'Foreign Hub principal or password')
        self.transport = _a08.ScopedHttps(context, 'notebooks.datamancy.net', phase)
        self.username = username
        self.cookies = {}
        status, body, _ = self.request('GET', '/hub/login')
        _a08.require(status == 200 and len(body) <= 1048576, 'Native Hub login form not available')
        parser = _Xsrf(); parser.feed(body.decode('utf-8'))
        _a08.require(len(parser.values) == 1 and isinstance(parser.values[0], str) and
            1 <= len(parser.values[0]) <= 256, 'Hub browser XSRF challenge missing')
        payload = urlencode({'username': username, 'password': password, '_xsrf': parser.values[0]}).encode()
        status, _, headers = self.request('POST', '/hub/login', payload,
            {'Content-Type': 'application/x-www-form-urlencoded'})
        _a08.require(status == 302 and any(key.lower() == 'location' and
            (value.startswith('/') and not value.startswith('//') or
             urlsplit(value).hostname == 'notebooks.datamancy.net') for key, value in headers),
            'Original native Hub authentication did not bind approved origin')
        account_status, model, _ = self.request('GET', '/hub/api/user')
        _a08.require(account_status == 200 and json.loads(model).get('name') == username,
            'Hub did not authenticate distinct original principal')

    def request(self, method, path, body=None, supplied=None):
        headers = {'Accept': 'application/json'}
        if self.cookies:
            headers['Cookie'] = '; '.join(key + '=' + value for key, value in sorted(self.cookies.items()))
            xsrf = self.cookies.get('_xsrf')
            if xsrf and method in {'POST', 'PUT', 'DELETE'}: headers['X-XSRFToken'] = xsrf
        headers.update(supplied or {})
        status, data, response_headers = self.transport.request(method, path, body, headers)
        for key, raw in response_headers:
            if key.lower() != 'set-cookie': continue
            parsed = SimpleCookie(); parsed.load(raw)
            for name, part in parsed.items():
                _a08.require(re.fullmatch(r'[a-zA-Z0-9_-]{2,80}', name) and
                    re.fullmatch(r'[a-zA-Z0-9_=:|%/+.~-]{0,1024}', part.value) and
                    part['domain'] in ('', 'notebooks.datamancy.net'), 'Foreign Hub session cookie')
                self.cookies[name] = part.value
                _a08.require(len(self.cookies) <= 16, 'Unbounded native Hub cookie authority')
        return status, data, response_headers

    def user(self):
        status, body, _ = self.request('GET', '/hub/api/user')
        _a08.require(status == 200, 'Native authenticated Hub principal lost')
        model = json.loads(body, object_pairs_hook=_a08.unique)
        _a08.require(model['name'] == self.username, 'Hub principal mutated while reading')
        return model


def hub_users(context):
    path = Path(context['hubDatabaseReadOnlyFile'])
    _a08.require(path.is_absolute() and path.resolve() == path and path.is_file() and
        not path.is_symlink() and path.stat().st_uid == os.getuid() and
        stat.S_IMODE(path.stat().st_mode) == 0o600, 'Original native Hub database not read-only bound')
    db = sqlite3.connect('file:' + quote(str(path), safe='/') + '?mode=ro', uri=True, timeout=3)
    try:
        db.execute('PRAGMA query_only=ON')
        rows = db.execute("SELECT id,name FROM users WHERE name IN ('alice','bob','outsider')").fetchall()
        users = {name: key for key, name in rows}
        _a08.require(set(users) == {'alice', 'bob', 'outsider'} and
            len(set(users.values())) == 3 and all(type(value) is int and value > 0 for value in users.values()),
            'Original native Hub principal IDs not unique or missing')
        return users
    finally:
        db.close()


def bob_home(context, original_name):
    root = Path(context['bobHomeReadOnlyPath'])
    _a08.require(root.is_absolute() and root.resolve() == root and root.is_dir() and
        not root.is_symlink() and root.stat().st_uid == os.getuid() and
        stat.S_IMODE(root.stat().st_mode) & 0o022 == 0,
        'Bob original notebook home not separately owned')
    state = root / '.p0-hub-state'
    _a08.require(state.is_file() and not state.is_symlink() and state.read_text() == 'stopped\n' and
        not (root / 'work' / original_name).exists(),
        'Retired Bob server or isolated original home unexpectedly running/shared')


def execute(request):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown native Hub invocation')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'jupyterhub' and invocation['surface'] == 'HEADLESS' and
        invocation['variant'] == 'NATIVE' and phase in ('INSTALL', 'RESTORE'),
        'Foreign Hub native target')
    expected = {'authorization-denial', 'isolated-homes', 'principal-provisioning', 'quota-denial', 'retirement'}
    if phase == 'RESTORE': expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Hub native assertion contract changed')
    context = request['context']
    accounts = _browser.hub_inputs(request)
    _a08.require(set(accounts) == {'alice', 'bob', 'outsider'}, 'No original three Hub principals')
    if phase == 'RESTORE':
        original = request['sourceOracle']
        _a08.require(isinstance(original, dict) and set(original) == {'browserSource', 'nativeUsers', 'retiredServer'},
            'Foreign original Hub source oracle')
        oracle = original
        _browser.validate(oracle['browserSource'])
        receipt = _a08.startup(request, oracle, set())
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'] and
            _browser.original_browser_source(request, phase, receipt) == oracle['browserSource'],
            'Hub native original DB/homes or original browser notebook not privately imported')
    else:
        _a08.require(request['sourceOracle'] is None, 'Hub install inherited a restore oracle')
        browser = _browser.original_browser_source(request, phase)
        oracle = {'browserSource': browser, 'nativeUsers': {}, 'retiredServer': 'bob'}
    users = hub_users(context)
    if phase == 'RESTORE':
        _a08.require(users == oracle['nativeUsers'] and oracle['retiredServer'] == 'bob',
            'Original native Hub principal IDs or retired service were reconstructed')
    else:
        oracle['nativeUsers'] = users
    alice = HubSession(context, phase, 'alice', accounts['alice'])
    bob = HubSession(context, phase, 'bob', accounts['bob'])
    outsider = HubSession(context, phase, 'outsider', accounts['outsider'])
    _a08.require(all(session.user()['name'] == name for session, name in
        [(alice, 'alice'), (bob, 'bob'), (outsider, 'outsider')]),
        'Original three Hub credentials did not provision distinct native principals')
    source = oracle['browserSource']
    original_bytes = _browser.native_file(context, source)
    _a08.require(_a08.sha(original_bytes) == source['rawSha256'],
        'Original notebook in Alice isolated native home changed')
    outside_path = '/user/alice/api/contents/' + quote(source['notebookName'], safe='')
    status, data, _ = outsider.request('GET', outside_path)
    _a08.require(status in (401, 403, 404) and source['output'].encode() not in data,
        'Outsider reached Alice original native Contents API')
    if phase == 'INSTALL':
        _a08.artifact(request['artifactDirectory'], 'hub-quota-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'principal': 'outsider'}))
        denied, reason, _ = outsider.request('POST', '/hub/api/users/outsider/server', b'')
        _a08.require(denied == 403 and b'No allocated notebook for this principal' in reason and
            not outsider.user().get('server'),
            'Spawning quota was not denied by the native FixedContainerSpawner itself')
        _a08.artifact(request['artifactDirectory'], 'hub-retirement-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'principal': 'bob',
                          'preserveHome': True}))
        stopped, _, _ = bob.request('DELETE', '/hub/api/users/bob/server')
        _a08.require(stopped in (202, 204), 'Native Bob retirement outcome uncertain; do not retry')
        until = time.monotonic() + 45
        while time.monotonic() < until and bob.user().get('server'):
            time.sleep(1)
        _a08.require(not bob.user().get('server'), 'Bob notebook server did not retire cleanly')
    else:
        _a08.require(not bob.user().get('server') and not outsider.user().get('server'),
            'Retired Bob or forbidden outsider native server was relaunched on RESTORE')
    bob_home(context, source['notebookName'])
    _a08.require(_a08.sha(_browser.native_file(context, source)) == source['rawSha256'],
        'Retirement destroyed original Alice notebook custody')
    proof = {'phase': phase, 'nativePrincipalIds': users,
             'originalAliceNotebookSha256': source['rawSha256'],
             'originalNotebookCellId': source['cellId'], 'retiredServer': 'bob',
             'outsiderQuotaDenied': True}
    artifact = _a08.artifact(request['artifactDirectory'], 'jupyterhub-native-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'jupyterhub-native-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        value = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(value))
    except Exception:
        raise SystemExit('Original Hub account/home or server retirement uncertain; retain intents') from None


if __name__ == '__main__':
    main()
