"""Private v2 phase worker. Only the sealed loopback relay supplies stdin; no direct guest access."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PHASES = ('install', 'reboot', 'restore')
ROLES = ('poster', 'recipient', 'outsider')
HOST = 'social.p0.home.arpa'
HEX = r'[a-f0-9]{64}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'


def need(ok):
    if not ok:
        raise ValueError('Mastodon phase refused')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def record(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def private(path):
    need(path.resolve() == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.getuid() and
             stat.S_IMODE(s.st_mode) == 0o600 and 0 < s.st_size <= 16384)
        b = f.read(16385); need(len(b) == s.st_size); return b


def save(path, raw):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def unpack(raw, phase, policy):
    need(phase in PHASES and len(raw) <= 16384 and re.fullmatch(HEX, policy))
    site, pol, leaf, *rest = raw.split(b'\n', 6 if phase == 'install' else 3)
    ca = rest.pop()
    need(re.fullmatch(rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', site) and
         pol == policy.encode() and re.fullmatch(HEX.encode(), leaf) and re.fullmatch(CERT, ca) and
         len(rest) == (3 if phase == 'install' else 0) and len(set(rest)) == len(rest) and
         all(re.fullmatch(HEX.encode(), s) for s in rest))
    return dict(siteId=site.decode(), policySha256=policy, host=HOST, caSha256=sha(ca), leafSha256=leaf.decode()), ca, rest


def view_check(oracle, views):
    need(set(views) == set(ROLES) and oracle['visibility'] == 'direct' and
         all(re.fullmatch('[1-9][0-9]{0,19}', oracle[n+'Id']) for n in (*ROLES, 'status', 'media')) and
         len({oracle[r+'Id'] for r in ROLES}) == 3 and re.fullmatch(HEX, oracle['mediaSha256']))
    for role in ROLES:
        view = views[role]
        base = dict(viewerId=oracle[role+'Id'], statusId=oracle['statusId'])
        if role == 'outsider':
            need(view.get('denied') in (403, 404) and view == dict(base, denied=view['denied']))
        else:
            need(view == dict(base, visibility='direct', mediaId=oracle['mediaId'], mediaSha256=oracle['mediaSha256']))


def checks(root, phase, sitepin):
    raw = private(root/'mastodon-original.json'); oracle = json.loads(raw); original = sha(raw)
    need(sha(private(root.parent/'site-custody.json')) == sitepin)
    expected = {'original-slots.json','mastodon-original.json','install-poster-upload.intent','install-poster-publish.intent'}
    for p in PHASES[:PHASES.index(phase)+1]:
        expected.update([p+'.intent.json', p+'.result.json', *(f'{p}-{r}-login.intent' for r in ROLES)])
        intent = private(root/(p+'.intent.json'))
        need(intent == record(dict(phase=p, siteSha256=sitepin, originalPin=None if p=='install' else original)))
        result = json.loads(private(root/(p+'.result.json')))
        need(set(result) == {'intentSha256','originalPin','views'} and result['intentSha256'] == sha(intent) and result['originalPin']==original)
        view_check(oracle, result['views'])
        for role in ROLES:
            need(private(root/f'{p}-{role}-login.intent') == b'mastodon-ui-v1\n')
    for action in ('upload','publish'):
        need(private(root/f'install-poster-{action}.intent') == b'mastodon-ui-v1\n')
    need(all(f.name in expected for f in root.iterdir()) and (root/'original-slots.json').is_file())
    return original


def fingerprints(root):
    pins = {}
    for path in root.iterdir():
        need(len(pins) < 19)  # 4 enduring files plus 5 per serving phase
        pins[path.name] = sha(private(path))
    return pins


def worker(phase, root, policy, module, elf, elfpin):
    identity = SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    relay = SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    identity.bind_namespace(); relay.admit_browser(elf, elfpin, module)
    binding, ca, slots = unpack(sys.stdin.buffer.read(16385), phase, policy)
    need(root.name == 'mastodon' and root == root.resolve() and root.parent.stat().st_uid == os.getuid() and
         stat.S_IMODE(root.parent.stat().st_mode) == 0o700)
    first = phase == 'install'; site = root.parent/'site-custody.json'; sitepin = sha(record(binding))
    if first:
        root.mkdir(mode=0o700); save(site, record(binding))
    with identity.fixture(root):
        if first:
            secrets = dict(zip(ROLES, (s.decode() for s in slots), strict=True)); save(root/'original-slots.json', record(secrets)); original = None
        else:
            need(private(site) == record(binding)); original = checks(root, PHASES[PHASES.index(phase)-1], sitepin)
            secrets = json.loads(private(root/'original-slots.json'))
        intent = record(dict(phase=phase, siteSha256=sitepin, originalPin=original)); save(root/(phase+'.intent.json'),intent)
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='p0-social-') as tmp:
            d = Path(tmp); capath = d/'social-ca.pem'; capath.write_bytes(ca)
            trust = relay.PinnedIssuer(identity.trust_context(capath), HOST, binding['leafSha256'])
            with socket.create_connection(('127.0.0.1',443),timeout=8) as sock, trust.wrap_socket(sock,server_hostname=HOST):
                pass
            driver = HERE/'guest_mastodon_driver.cjs'
            with identity.isolated_environment(d) as dbs:
                identity.empty_nss(dbs)
                with relay.driver(identity,driver,module,elf,'untrusted') as pipe: need(pipe.receive(60) == {'untrusted':True})
                for db in dbs:
                    identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n','social-site','-t','C,,','-i',capath)
                with relay.driver(identity,driver,module,elf,'run') as pipe:
                    pipe.send(dict(phase=phase,root=str(root),originalPin=original,secrets=secrets)); pipe.process.stdin.close()
                    result = pipe.receive(300)
        raw = private(root/'mastodon-original.json')
        need(set(result) == {'originalPin','views'} and result['originalPin'] == sha(raw) and (first or original == sha(raw)))
        view_check(json.loads(raw),result['views'])
        save(root/(phase+'.result.json'), record(dict(result, intentSha256=sha(intent)))); checks(root,phase,sitepin)


if __name__ == '__main__':
    try:
        need(__debug__ and sys.flags.isolated and len(sys.argv)==7)
        worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6])
    except BaseException: sys.exit(1)  # no raw browser/guest diagnostics
