"""Exercise qBittorrent's documented tag API over its native HTTPS entrance."""
import base64
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
import json
import re
import secrets
import socket
import ssl
from urllib.parse import urlencode

HOST = 'qbittorrent-native.p0.home.arpa'
ORIGIN = 'https://' + HOST
API = '/api/v2'


class ForwardedTLS(HTTPSConnection):
    def __init__(self, port, ca):
        super().__init__(HOST, timeout=12, context=ssl.create_default_context(cafile=str(ca)))
        self.loopback_port = port

    def connect(self):
        raw = socket.create_connection(('127.0.0.1', self.loopback_port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class Native:
    def __init__(self, local_port, path, credential=False):
        self.port, self.ca, self.basic, self.session = local_port, path / 'edge-ca.pem', None, None
        if credential:
            self.username, self.password = re.fullmatch(
                r'login=([a-z][a-z0-9]{2,23})\ninitial-password=([a-f0-9]{64})\n',
                (path / 'owner-native').read_text()).groups()
            self.basic = 'Basic ' + base64.b64encode(f'{self.username}:{self.password}'.encode()).decode()

    def request(self, method, path, form=None):
        h = {'Origin': ORIGIN, 'Referer': ORIGIN + '/', 'User-Agent': 'P0 disposable native client'}
        if self.basic:
            h['Authorization'] = self.basic
        if self.session:
            h['Cookie'] = self.session
        if form is not None:
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        c = ForwardedTLS(self.port, self.ca)
        try:
            c.request(method, API + path, urlencode(form).encode('ascii') if form is not None else None, h)
            r = c.getresponse()
            body = r.read(65537)
            if len(body) > 65536:
                raise RuntimeError('qBittorrent native response too large')
            return r.status, body, r.headers
        finally:
            c.close()

    def login(self):
        status, body, headers = self.request('POST', '/auth/login', {'username': self.username, 'password': self.password})
        assert (status == 204 and not body) or (status == 200 and body.strip() in (b'', b'Ok.')), f'native qBittorrent form login returned {status}'
        cookies = SimpleCookie()
        for value in headers.get_all('Set-Cookie', []):
            cookies.load(value)
        sid, = [c for c in cookies.values() if c.key.startswith('QBT_SID')]
        assert sid['httponly'] and sid['path'] == '/', 'invalid native session cookie'
        self.session = f'{sid.key}={sid.coded_value}'

    def tags(self):
        status, body, _ = self.request('GET', '/torrents/tags')
        assert status == 200, f'native tag read returned {status}'
        tags = json.loads(body)
        assert isinstance(tags, list) and all(isinstance(x, str) for x in tags)
        return tags


def run(port, path):
    writer, reader, basic, anonymous = [Native(port, path, credential=k < 3) for k in range(4)]
    writer.login()
    tag = 'handoff-' + secrets.token_hex(8)
    before = writer.tags()
    assert tag not in before
    assert writer.request('POST', '/torrents/createTags', {'tags': tag})[0] in (200, 204)
    reader.login()
    assert reader.session != writer.session
    assert set(reader.tags()) == {*before, tag}
    no_auth = anonymous.request('GET', '/torrents/tags')[0]
    no_session = basic.request('GET', '/torrents/tags')[0]
    no_delete = basic.request('POST', '/torrents/deleteTags', {'tags': tag})[0]
    assert (no_auth, no_session, no_delete) == (401, 403, 403), (no_auth, no_session, no_delete)
    assert set(reader.tags()) == {*before, tag}
    assert writer.request('POST', '/torrents/deleteTags', {'tags': tag})[0] in (200, 204)
    assert set(reader.tags()) == set(before)
    assert writer.request('POST', '/auth/logout', {})[0] in (200, 204)
    assert writer.request('GET', '/torrents/tags')[0] == 403
    print(json.dumps(dict(journey='qbittorrent-native-tags', tag=tag, independentSession=True,
                          unauthorized=no_auth, missingSession=[no_session, no_delete], removed=True)), flush=True)


if __name__ == '__main__':
    import os
    from pathlib import Path
    if os.environ.get('PW_CA_FRESH')!='1' or os.environ['PW_WEB_PORT']!='443' or os.getuid()==0:
        raise PermissionError('requires isolated CA client')
    run(443, Path(os.environ['PW_SITE']))
