#!/usr/bin/env python3
"""Offline transport contract test; not a P0, Caddy or Keycloak witness.

python3 -B image/tests/test-private-browser-transport.py SCRATCH \
  --playwright /existing/local/node_modules/playwright --browser /selected/chromium

SCRATCH must be owner-private; test creates and removes one private child.
The upstream TLS fixture and the real Chromium run in *different* private
loopback-only net namespaces. A raw PTY mimics only the virtio character device.
"""
import argparse
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import os
from pathlib import Path
import pty
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import tty

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('transport', ROOT / 'test-private-browser-transport.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)
DEVS = ['unshare', '-Urnmpf', '--mount-proc', '--kill-child', '--propagation', 'private']
PW = r'''
const {chromium} = require(process.argv[2]);
const fs = require('node:fs');
const net = require('node:net');
const https = require('node:https');
const {execFileSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fixture = process.env.P0_BROWSER_FIXTURE;
const url = process.env.P0_BROWSER_URL;
const mark = value => fs.writeFileSync('fixture-result', value, {mode: 0o600});
async function check(home, trusted) {
  const browser = await chromium.launch({
    executablePath: process.env.P0_BROWSER_EXECUTABLE,
    chromiumSandbox: true, timeout: 12000,
    args: ['--no-proxy-server', '--disable-quic',
      '--host-resolver-rules=MAP auth.p0.home.arpa 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
    env: {...process.env, HOME: home},
  });
  try {
    const page = await browser.newPage({ignoreHTTPSErrors: false});
    if (!trusted) {
      try {await page.goto(url, {waitUntil: 'domcontentloaded', timeout: 15000});}
      catch (e) {if (String(e).includes('ERR_CERT_AUTHORITY_INVALID')) return; throw e;}
      throw Error('unexpected trust');
    }
    mark('trusted HTTPS');
    const r = await page.goto(url, {timeout: 15000});
    if (!r.ok() || !(await page.locator('body').innerText()).includes('private relay fixture')) throw Error('bad page');
    mark('concurrent streams');
    await Promise.all(Array.from({length: 6}, async (_, i) => {
      const p = await browser.newPage({ignoreHTTPSErrors: false});
      try {
        const r = await p.goto(url + '/large?i=' + i, {timeout: 20000});
        if (!r.ok() || (await r.body()).length !== 512 * 1024) throw Error('truncated response');
      } finally {await p.close();}
    }));
    mark('wrong hostname');
    try {await page.goto('https://127.0.0.1/', {timeout: 15000});}
    catch (e) {if (String(e).includes('ERR_CERT_COMMON_NAME_INVALID')) return; throw e;}
    throw Error('unexpected hostname acceptance');
  } finally {await browser.close();}
}
(async () => {
  try {
    mark('contract');
    if (process.getuid() !== 1000 || url !== 'https://auth.p0.home.arpa' || process.env.P0_BROWSER_LOGIN !== 'labowner') throw Error('contract');
    if (fixture !== '/tmp/p0-keycloak' || fs.realpathSync(fixture) !== fixture ||
        (fs.statSync(fixture).mode & 0o777) !== 0o700) throw Error('fixture path');
    const ca = fixture + '/identity-ca.pem';
    for (const file of [ca, ...['initial.txt', 'replacement.txt', 'site.json'].map(s => fixture + '/' + s)]) {
      const st = fs.lstatSync(file);
      if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid() || (st.mode & 0o777) !== 0o600) throw Error('mode');
    }
    const site = JSON.parse(fs.readFileSync(fixture + '/site.json'));
    if (site.disposable !== true || site.ownerLogin !== 'labowner' || site.ownerEmail !== 'labowner@p0.invalid' ||
        site.subject !== '12345678-1234-4abc-abcd-123456789abc' ||
        site.caSha256 !== createHash('sha256').update(fs.readFileSync(ca)).digest('hex') ||
        fs.readFileSync(fixture + '/initial.txt', 'utf8') !== 'login=labowner\ninitial-password=' + 'a'.repeat(64) + '\n' ||
        !/^[0-9a-f]{64}\n$/.test(fs.readFileSync(fixture + '/replacement.txt', 'utf8'))) throw Error('handoff');
    await new Promise((resolve, reject) => {
      const c = net.connect({host:'192.0.2.1', port:443});
      c.on('connect', () => {c.destroy(); reject(Error('route'));});
      c.on('error', e => e.code === 'ENETUNREACH' ? resolve() : reject(e));
    });
    mark('native fixture TLS');
    await new Promise((resolve, reject) => {
      const req = https.get(url, {ca: fs.readFileSync(ca), timeout: 8000}, res => {
        res.resume(); res.on('end', () => res.statusCode === 200 ? resolve() : reject(Error('HTTP status')));
      });
      req.on('timeout', () => req.destroy(Error('native fixture Timeout')));
      req.on('error', reject);
    });
    const temp = fs.mkdtempSync('/tmp/.browser-');
    const home = temp + '/home';
    const db = home + '/.pki/nssdb';
    fs.mkdirSync(db, {recursive: true, mode: 0o700});
    for (const d of ['tmp', 'config', 'cache', 'data', 'runtime']) fs.mkdirSync(temp + '/' + d, {mode: 0o700});
    Object.assign(process.env, {HOME: home, TMPDIR: temp + '/tmp', XDG_CONFIG_HOME: temp + '/config',
      XDG_CACHE_HOME: temp + '/cache', XDG_DATA_HOME: temp + '/data', XDG_RUNTIME_DIR: temp + '/runtime'});
    mark('NSS create');
    execFileSync('/usr/bin/certutil', ['-N', '-d', 'sql:' + db, '--empty-password'],
      {timeout: 10000, stdio: ['ignore', 'ignore', 'pipe']});
    mark('untrusted');
    await check(home, false);
    mark('NSS add');
    execFileSync('/usr/bin/certutil', ['-A', '-d', 'sql:' + db, '-t', 'C,,', '-n', 'offline-fixture', '-i', ca],
      {timeout: 10000, stdio: ['ignore', 'ignore', 'pipe']});
    mark('trusted');
    await check(home, true);
    mark('verified fixture HTTPS, concurrent streams, and both TLS negatives');
  } catch(e) {
    // Fixed classification only, never exception text, URL contents, or handoff values.
    const indicators = ['No usable sandbox', 'Failed to move to new namespace', 'Operation not permitted',
      'ERR_CONNECTION_RESET', 'ERR_CONNECTION_REFUSED', 'ERR_TIMED_OUT', 'ERR_CERT_COMMON_NAME_INVALID',
      'ERR_NAME_NOT_RESOLVED', 'ERR_CERT_AUTHORITY_INVALID', 'ERR_EMPTY_RESPONSE', 'ERR_CONNECTION_CLOSED',
      'bad page', 'truncated response', 'unexpected hostname acceptance',
      'Target page, context or browser has been closed', 'ERR_SSL_PROTOCOL_ERROR', 'Timeout', 'unexpected trust',
      'SEC_ERROR_BAD_DATABASE', 'SEC_ERROR_IO', 'SEC_ERROR_LEGACY_DATABASE', 'SEC_ERROR_READ_ONLY', 'Permission denied'];
    const indicator = indicators.find(x => String(e).includes(x));
    const site = ['browserType.launch', 'page.goto', 'newPage'].find(x => String(e).includes(x));
    if (indicator) mark(fs.readFileSync('fixture-result', 'utf8') + ': ' + [site, indicator].filter(Boolean).join(' '));
    if (typeof e.status === 'number' || e.code) mark(fs.readFileSync('fixture-result', 'utf8') + ': ' +
      ([e.status, e.code, e.signal, String(e.stderr).match(/\b(?:SEC|PR)_[A-Z_]+\b/)?.[0]]).filter(Boolean).join(' '));
    process.exitCode = 1;
  }
})();
'''


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        body = b'x' * (512 * 1024) if self.path.startswith('/large?') else b'<body>private relay fixture</body>'
        try:
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass  # Expected when the browser rejects fixture TLS/ends a speculative connection.


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass

    def get_request(self):
        conn, peer = self.socket.accept()
        self.connections += 1
        conn.settimeout(15)
        return conn, peer

    def process_request_thread(self, conn, peer):
        # Do not block other accepts on a speculative browser connection.
        try:
            conn = self.context.wrap_socket(conn, server_side=True)
            self.handshakes += 1
            super().process_request_thread(conn, peer)
        except OSError:
            conn.close()


def generate_tls(work):
    args = ['openssl', 'req', '-batch', '-new', '-newkey', 'rsa:2048', '-noenc', '-days', '2']
    tr.quiet([*args, '-x509', '-subj', '/CN=Offline transport fixture CA', '-addext', 'basicConstraints=critical,CA:true',
              '-keyout', work / 'fixture-ca.key', '-out', work / 'fixture-ca.pem'], 'fixture CA')
    tr.quiet([*args, '-subj', '/CN=auth.p0.home.arpa', '-keyout', work / 'fixture.key', '-out', work / 'fixture.csr'], 'fixture CSR')
    tr.private_file(work / 'fixture.ext', b'basicConstraints=critical,CA:false\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:auth.p0.home.arpa\n')
    tr.quiet(['openssl', 'x509', '-req', '-in', work / 'fixture.csr', '-CA', work / 'fixture-ca.pem',
              '-CAkey', work / 'fixture-ca.key', '-CAcreateserial', '-days', '2', '-extfile', work / 'fixture.ext',
              '-out', work / 'fixture.pem'], 'fixture leaf')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(work / 'fixture.pem', work / 'fixture.key')
    return ctx


def transfer(read, write):
    with suppress(OSError):
        while data := read(tr.CHUNK):
            while data:
                n = write(data)
                if not n:
                    return
                data = data[n:]


def fixture(work, module, browser, outside_net):
    # Guard before *any* TCP bind, even if this helper is invoked directly.
    inside_net = os.readlink('/proc/self/ns/net')
    tr.require(os.getuid() == 0 and inside_net != outside_net and os.getpid() == 1, 'fixture outside private namespace')
    tr.quiet(['ip', 'link', 'set', 'lo', 'up'], 'fixture loopback')
    context = generate_tls(work)
    handoff = work / 'fixture-handoff'
    payload = b'a' * 64 + b'\n12345678-1234-4abc-abcd-123456789abc\n' + (work / 'fixture-ca.pem').read_bytes()
    for invalid in (payload + (work / 'fixture-ca.key').read_bytes(), payload.replace(b'4abc-abcd', b'1abc-abcd')):
        try:
            tr.handoff(invalid, work)
        except tr.TransportError:
            pass
        else:
            raise tr.TransportError('invalid fixture handoff accepted')
        tr.require(not (work / 'keycloak').exists(), 'invalid handoff wrote fixture files')
    tr.private_file(handoff, payload)
    tr.private_file(work / 'client.cjs', PW.encode())
    perl = tr.GUEST.read_bytes().split(b"<<'PERL'\n", 1)[1].rsplit(b'\nPERL\n', 1)[0]
    master, slave = pty.openpty()
    tty.setraw(slave)
    with Server((tr.LOOP, tr.PORT), Handler) as http, socket.socket(socket.AF_UNIX) as listener:
        http.context = context
        http.connections = http.handshakes = 0
        threading.Thread(target=http.serve_forever, daemon=True).start()
        listener.bind(str(work / 'browser.sock'))
        listener.listen(1)
        listener.settimeout(10)
        ns = [*DEVS, sys.executable, '-B', str(ROOT / 'test-private-browser-transport.py'), '--isolated', str(work),
              inside_net, str(browser), '10', '70', '/usr/bin/node', str(work / 'client.cjs'), str(module)]
        with subprocess.Popen(ns) as witness:
            try:
                with listener.accept()[0] as wire:
                    relay = subprocess.Popen(['/usr/bin/perl', '-', os.ttyname(slave), tr.LOOP, handoff],
                                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    try:
                        relay.stdin.write(perl)
                        relay.stdin.close()
                        threading.Thread(target=transfer, args=(wire.recv, lambda data: os.write(master, data)), daemon=True).start()
                        threading.Thread(target=transfer, args=(lambda n: os.read(master, n), wire.send), daemon=True).start()
                        result = witness.wait(timeout=85)
                        mark = work / 'fixture-result'
                        state = mark.read_text() if mark.exists() else 'not started'
                        print('Offline fixture:', state, flush=True)
                        tr.require(result == 0 and state.startswith('verified fixture'),
                                   f'offline protocol test failed (TCP accepts {http.connections}, TLS handshakes {http.handshakes})')
                    finally:
                        relay.kill()
                        relay.wait()
            finally:
                if witness.poll() is None:
                    witness.kill()
                    witness.wait()
                os.close(master)
                os.close(slave)


def main():
    os.umask(0o077)
    if sys.argv[1:2] == ['--fixture']:
        path, module, browser, outside = sys.argv[2:]
        fixture(Path(path), Path(module), Path(browser), outside)
        return
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('scratch', type=Path)
    ap.add_argument('--playwright', type=Path, required=True)
    ap.add_argument('--browser', type=Path, required=True)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='t-', dir=args.scratch.resolve(strict=True)) as work:
        os.chmod(work, 0o700)
        return subprocess.run([*DEVS, sys.executable, '-B', str(Path(__file__).resolve()), '--fixture', work,
                               args.playwright.resolve(), args.browser.resolve(strict=True),
                               os.readlink('/proc/self/ns/net')]).returncode


if __name__ == '__main__':
    sys.exit(main())
