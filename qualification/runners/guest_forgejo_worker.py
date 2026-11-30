"""Service body for the v2 loopback relay, NOT a controller/CLI or evidence authority.

Caller verifies the reviewed source closure, independent site & phase binding, pre/post
fingerprints, clean boots/stopped source and archive. This entry has no boot/disk API.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import tempfile
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
# Same pinned closure in isolated (-I) execution; no PYTHONPATH plugin lookup.
relay = SimpleNamespace(**runpy.run_path(str(HERE / 'guest_https_relay.py')))
guest = SimpleNamespace(**runpy.run_path(str(HERE / 'guest_keycloak_browser.py')))
HOST = 'forgejo.p0.home.arpa'
NAMES = {'owner': 'fjowner', 'collaborator': 'fjcollab', 'nonmember': 'fjvisitor'}
ACTIONS = ['owner-password', 'repository', 'issue', 'collaboration', 'collaborator-password', 'comment', 'nonmember-password']
HEX = r'[a-f0-9]{64}'


def need(ok):
    if not ok:
        raise ValueError('Forgejo guest custody refused')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def save(fd, name, raw):
    with os.fdopen(os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=fd), 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    os.fsync(fd)


def check_record(record):
    tag = re.fullmatch(r'shift-([a-f0-9]{32})', record['repository'])
    need(tag and set(record) == {*NAMES, 'repository', 'title', 'body', 'comment', 'access', 'issue', 'issueId', 'commentId'} and record['access'] in ('read','write') and
         all(record[k] == v for k, v in NAMES.items()) and
         [record[k] for k in ('title', 'body', 'comment')] == [s + tag[1] for s in ('Shift check ', 'Handoff note ', 'Reviewed note ')] and
         all(isinstance(record[k], str) and re.fullmatch('[1-9][0-9]{0,18}', record[k]) for k in ('issue', 'issueId', 'commentId')))
    return sha(encode([record[k] for k in (*NAMES, 'repository', 'title', 'body', 'comment', 'access', 'issue', 'issueId', 'commentId')]))


def initial_passwords(files):
    need(isinstance(files, dict) and files.keys() == NAMES.keys())
    values = {}
    for role, login in NAMES.items():
        m = re.fullmatch(rb'login=' + login.encode() + rb'\ninitial-password=([\x20-\x7e]{64})\n', files[role])
        need(m); values[role] = m[1].decode('ascii')
    need(len(set(values.values())) == 3)
    return values


def readback(fd, phase, binding, pin):
    attempt = guest.private(fd, phase + '.attempt')
    need(attempt == encode({'binding': binding, 'sourcePin': None if phase == 'install' else pin}))
    return encode({'phase': phase, 'attemptSha256': sha(attempt), 'originalSha256': pin})


def phase_inputs(phase, fd, binding, original_pin, initial):
    guest.absent(fd, phase + '.attempt', phase + '.readback')
    first = phase == 'install'
    if first:
        need(original_pin is None)
        original = None; pin = None; passwords = initial_passwords(initial)
    else:
        need(phase in ('reboot', 'restore') and initial is None and re.fullmatch(HEX, original_pin))
        raw = guest.private(fd, 'install.original'); need(sha(raw) == original_pin)
        sealed = guest.read_json(raw); need(sealed['binding'] == binding)
        original = sealed['record']; pin = check_record(original)
        passwords = {role: guest.private(fd, role + '.replacement').decode('ascii') for role in NAMES}
        need(all(re.fullmatch(HEX, p) for p in passwords.values()) and
             {k: sha(v.encode()) for k,v in passwords.items()} == sealed['replacementHashes'])
    if not first:
        check_intents(fd)
        need(guest.private(fd, 'install.readback') == readback(fd, 'install', binding, original_pin))
    if phase == 'restore':
        need(guest.private(fd, 'reboot.readback') == readback(fd, 'reboot', binding, original_pin))
    return original, pin, passwords


def exchange(pipe, phase, root, fd, binding, original_pin, initial):
    first = phase == 'install'
    original, pin, passwords = phase_inputs(phase, fd, binding, original_pin, initial)
    # Phase-level uncertain attempt also blocks reuse of a retired initial handoff.
    save(fd, phase + '.attempt', encode({'binding': binding, 'sourcePin': original_pin}))
    pipe.send(dict(phase=phase, original=original, pin=pin, journalRoot=str(root) if first else None))
    replacements = {}
    for role in NAMES:
        for op in (('initial', 'replacement') if first else ('original',)):
            need(pipe.receive(90) == {'role': role, 'op': op})
            if op == 'replacement':
                value = secrets.token_hex(32)
                need(value not in passwords.values() and value not in replacements.values())
                save(fd, role + '.replacement', value.encode()); replacements[role] = value
            else:
                value = passwords[role]
            pipe.send({'value': value})
    reply = pipe.receive(180)
    need(set(reply) == {'record','pin'} and check_record(reply['record']) == reply['pin'])
    if not first:
        need(original == reply['record'] and reply['pin'] == pin)
    check_intents(fd)
    return encode(dict(binding=binding, record=reply['record'], replacementHashes={
        k:sha(v.encode()) for k,v in (replacements if first else passwords).items()}))


def check_intents(fd):
    for a in ACTIONS:
        need(guest.private(fd, 'forgejo-' + a + '.intent') == ('forgejo-install-v1\n' + a + '\n').encode())


def unpack(raw, phase, policy):
    need(phase in ('install','reboot','restore') and len(raw) <= 16384 and re.fullmatch(HEX, policy))
    site, pol, leaf, tail = raw.split(b'\n', 3)
    m = re.match(rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n', tail)
    need(m and pol == policy.encode() and re.fullmatch(guest.UUID.encode(), site) and re.fullmatch(HEX.encode(), leaf))
    ca = m[0]; tail = tail[m.end():]; initial = None
    if phase == 'install':
        initial = {}
        for role, login in NAMES.items():
            frame = re.match(b'login=' + login.encode() + rb'\ninitial-password=[ -~]{64}\n', tail)
            need(frame); initial[role] = frame[0]; tail = tail[frame.end():]
        initial_passwords(initial)
    need(not tail)
    return dict(case='forgejo--workflow--web--browser', siteId=site.decode(), policySha256=policy,
                caSha256=sha(ca), leafSha256=leaf.decode()), ca, initial


def verify_phase(root, phase, known_pin, policy):
    # Owner reopens the private envelope, actual intents and distinct readback bytes;
    # never turn a child's exit status or claimed success packet into a result.
    with guest.fixture(root) as fd:
        raw = guest.private(fd,'install.original'); pin = sha(raw); sealed = guest.read_json(raw)
        need(set(sealed) == {'binding','record','replacementHashes'} and raw == encode(sealed) and
             (known_pin == pin or known_pin is None and phase == 'install'))
        check_record(sealed['record']); check_intents(fd)
        binding = sealed['binding']; need(binding['policySha256'] == policy)
        need(sealed['replacementHashes'] == {k:sha(guest.private(fd,k+'.replacement')) for k in NAMES})
        phases = ('install','reboot','restore'); seen = phases[:phases.index(phase)+1]
        expected = {'install.original', *(k+'.replacement' for k in NAMES), *('forgejo-'+a+'.intent' for a in ACTIONS)}
        for p in seen:
            expected.update((p+'.attempt',p+'.readback'))
            need(guest.private(fd,p+'.readback') == readback(fd,p,binding,pin))
        need(set(os.listdir(fd)) == expected)
        fingerprints = {k:sha(guest.private(fd,k)) for k in expected}
    return binding, pin, fingerprints[phase+'.readback'], fingerprints


def worker(phase, root, binding, ca, initial, original_pin, module, elf, browser_sha):
    # Inputs are from an independently pinned v2 first-use/reboot/cold-restore
    # handoff, not a user-supplied origin, session, browser or replacement CA.
    need(phase in ('install', 'reboot', 'restore') and set(binding) == {'case','siteId','policySha256','caSha256','leafSha256'} and
         binding['case'] == 'forgejo--workflow--web--browser' and
         re.fullmatch(guest.UUID, binding['siteId']) and all(re.fullmatch(HEX, binding[k]) for k in ('policySha256','caSha256','leafSha256')) and
         sha(ca) == binding['caSha256'])
    guest.bind_namespace(); relay.admit_browser(elf, browser_sha, module)
    with guest.fixture(root) as fd, tempfile.TemporaryDirectory() as tmp, guest.isolated_environment(Path(tmp)) as dbs:
        # Reject a foreign/replayed phase before even the unauthenticated relay check.
        phase_inputs(phase, fd, binding, original_pin, initial)
        guest.empty_nss(dbs)
        endpoints = {HOST: {'authority':'caddy', 'caSha256':binding['caSha256'], 'leafDerSha256':binding['leafSha256']}}
        # Exact APP-only variant in the shared proposal. No fake issuer or issuer route.
        trusts = relay.relay_trust(guest, Path(tmp), endpoints, {'caddy':ca}, forgejo_only=True)
        driver = HERE / 'guest_forgejo_driver.cjs'
        with relay.driver(guest, driver, module, elf, 'untrusted') as pipe:
            need(pipe.receive(60) == {'untrusted':True})
        for db in dbs:
            guest.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n','forgejo-site-ca','-t','C,,','-i',trusts['caddy'][0])
        with relay.driver(guest, driver, module, elf, 'run') as pipe:
            raw = exchange(pipe, phase, root, fd, binding, original_pin, initial)
        pin = sha(raw)
        if phase == 'install': save(fd, 'install.original', raw)
        else: need(original_pin == pin)
        witness = readback(fd, phase, binding, pin)
        save(fd, phase + '.readback', witness)
        return pin, sha(witness)


def main(argv, stdin):
    need(len(argv)==8 and argv[0]=='--v2-guest')
    _, phase, directory, policy, module, elf, browser_sha, pin = argv
    need(pin=='-' if phase=='install' else re.fullmatch(HEX,pin))
    root=Path(directory); need(root.name=='forgejo' and root.resolve(strict=True)==root)
    binding, ca, initial = unpack(stdin.read(16385),phase,policy)
    with guest.fixture(root.parent) as fd:
        need(guest.private(fd,'site-custody.json')==encode(binding))
    worker(phase,root,binding,ca,initial,None if phase=='install' else pin,Path(module),Path(elf),browser_sha)


if __name__=='__main__':
    try: main(sys.argv[1:],sys.stdin.buffer)
    except Exception: raise SystemExit('Forgejo guest phase stopped; preserve original intents') from None
