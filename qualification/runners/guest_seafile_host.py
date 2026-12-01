#!/usr/bin/python3 -IB
"""Pin and connect the V4 real-browser witness to the appliance's private relay."""
import base64
import hashlib
import secrets
import os
from pathlib import Path
import re
import runpy
import stat
import sys

RUNNERS = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNERS))
import guest_keycloak_browser as kc
import guest_seafile_identity as sf

WORKER = RUNNERS.parents[1] / 'image/tests/private-browser-seafile/worker.py'
HEX = re.compile('[a-f0-9]{64}')
ROLES = {'owner': 'labowner', 'reader': 'filesreader', 'outsider': 'filesoutsider'}


def born(path, data):
    with path.open('xb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    with kc.fixture(path.parent) as fd:
        os.fsync(fd)


def read(path):
    with kc.fixture(path.parent) as fd:
        return kc.private(fd, path.name)


def fingerprints(root):
    out = {}
    for d in (root, root / 'actors', root / 'files'):
        for p in d.iterdir():
            if p == root / 'actors' or p == root / 'files':
                continue
            s = p.lstat()
            sf.need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1)
            out[str(p.relative_to(root))] = hashlib.sha256(read(p)).hexdigest()
    return out


def result(root, phase):
    raw = read(root / (phase + '.result.json'))
    r = kc.read_json(raw)
    sf.need(set(r) == {'identity', 'file'} | ({'settledMail'} if phase == 'install' else set()) and
            all(isinstance(s, str) and HEX.fullmatch(s) for s in r.values()) and sf.raw(r) == raw)
    sf.need(sf.sha(read(root/'actors'/(phase+'.result.json'))) == r['identity'] and
            sf.sha(read(root/'files/seafile-source.json')) == r['file'])
    return r


def handoff(data, first):
    lines = data.decode('ascii').split('\n')
    sf.need(lines[-1] == '' and len(lines) == (27 if first else 18))
    site, policy, image, *lines = lines[:-1]
    leaves, mail_leaf = lines[:3], lines[3]
    def pem(encoded):
        raw = base64.b64decode(encoded, validate=True)
        sf.need(0 < len(raw) <= 8192 and base64.b64encode(raw).decode() == encoded)
        return raw.decode('ascii')
    roots = dict(zip(sf.HOSTS.values(), map(pem, lines[4:7]), strict=True))
    if first:
        roots['mail'] = pem(lines[7])
    mail = {'leafDerSha256': mail_leaf, 'caSha256': sf.sha(roots['mail'].encode()) if first else lines[7]}
    endpoints = {host: {'authority': authority, 'leafDerSha256': leaf, 'caSha256': sf.sha(roots[authority].encode())}
                 for (host, authority), leaf in zip(sf.HOSTS.items(), leaves, strict=True)}
    stride = 5 if first else 2
    actors, native_pins, credentials, native = {}, {}, {}, {}
    for i, (r, login) in enumerate(ROLES.items()):
        sub, pin, *grants = lines[8+i*stride:8+(i+1)*stride]
        actors[r] = {'subject': sub, 'login': login, 'email': login + ('@p0.invalid' if r=='owner' else '@p0.home.arpa')}
        native_pins[r] = pin
        if first:
            temp, mailbox, password = grants
            credentials[r] = {'temporary':temp, 'mailPassword':mailbox, 'replacement':secrets.token_hex(32)}
            native[r] = password
    p = dict(site=site, policySha256=policy, bundleSha256=image, actors=actors, groups=sf.GROUPS,
             endpoints=endpoints, mail=mail, nativeCredentialSha256=native_pins)
    return {'projection':p, 'roots':roots, **({'credentials':credentials, 'native':native} if first else {})}


def run(phase, root, policy, image, module, browser, elf, prior, data):
    sf.need(phase in sf.PHASES and all(HEX.fullmatch(v) for v in (policy,image,elf)))
    first = phase == 'install'
    sf.need(len(data) <= 16384 and bool(prior) != first)
    msg = handoff(data, first)
    p = msg['projection']
    sf.projection(p)
    sf.need(p['policySha256'] == policy and p['bundleSha256'] == image and
            {r: v['login'] for r, v in p['actors'].items()} == ROLES)
    roots = msg['roots']
    sf.need(set(roots) == set(sf.HOSTS.values()) | ({'mail'} if first else set()) and
            all(sf.sha(roots[e['authority']].encode('ascii')) == e['caSha256'] for e in p['endpoints'].values()))
    custody = root.parent / 'site-custody.json'
    if first:
        root.mkdir(mode=0o700)
        for d in ('actors','files'):
            (root/d).mkdir(mode=0o700)
        born(custody, sf.raw(p))
        sf.install_inputs(msg['credentials'])
        born(root/'native.json', sf.raw(msg['native']))
        pins, native = {}, msg['native']
    else:
        sf.need(HEX.fullmatch(prior) and sf.raw(p) == read(custody) and
                sf.sha(sf.raw(fingerprints(root))) == prior)
        install = result(root,'install')
        pins = {'install': install['identity'], 'file': install['file']}
        if phase == 'restore':
            pins['reboot'] = result(root,'reboot')['identity']
        native = kc.read_json(read(root/'native.json'))
    sf.need(set(native) == set(ROLES) and {k:sf.sha(v.encode('ascii')) for k,v in native.items()} == p['nativeCredentialSha256'])
    packet = dict(phase=phase, p=p, roots=roots, pins=pins, native=native, browserPin=elf)
    if first:
        packet['credentials'] = msg['credentials']
    try:
        out = runpy.run_path(str(WORKER))['phase_worker'](sf.raw(packet), RUNNERS, root/'actors', root/'files',
                                                          module=module, browser=browser)
    except sf.WitnessStopped as error:
        born(root/(phase+'.failure-stage'), (str(error)+'\n').encode('ascii'))
        raise
    born(root/(phase+'.result.json'), sf.raw(out))
    result(root, phase)


def main():
    os.umask(0o077)
    if len(sys.argv) != 9 or os.getuid() == 0 or any(not stat.S_ISFIFO(os.fstat(d).st_mode) for d in (0,)):
        raise ValueError('invalid V4 worker launch')
    phase, root, policy, image, module, browser, elf, prior = sys.argv[1:]
    run(phase, Path(root), policy, image, Path(module), Path(browser), elf,
        None if prior == '-' else prior, sys.stdin.buffer.read(16385))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit('Seafile V4 witness stopped; do not replay')
