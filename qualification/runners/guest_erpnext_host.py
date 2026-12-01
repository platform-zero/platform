"""Fixed ERP client of the v2 private-browser transport, not a VM controller.
Only the namespace child reads the one-shot binary stdin frame. Outer callbacks
read original file commitments, never a client-supplied pass flag or oracle.
"""
import json
import os
from pathlib import Path
import re
import runpy
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent

def sibling(name):
    return SimpleNamespace(**runpy.run_path(str(HERE / name)))

w = sibling('guest_erpnext_worker.py')
identity = sibling('guest_keycloak_browser.py')
relay = sibling('guest_https_relay.py')
mail = sibling('guest_owner_mail.py')
need = w.need
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'


def policy_bytes(b):
    need(isinstance(b, bytes) and 0 < len(b) <= 2048)
    h = b.split(b'\n', 6)
    need(len(h) == 7 and h[:3] == [b'P0-COMMISSION-ERP1', b'owner-login=labowner', b'owner-email=labowner@p0.invalid'] and
         h[3] in (b'qbittorrent=accept-notice', b'qbittorrent=not-accepted') and h[4] == b'owner-mail=private-delivery' and
         re.fullmatch(rb'erp-restricted=[a-z][a-z0-9]{2,23}', h[5]) and h[6].strip() and
         all(c == '\n' or c.isprintable() and c not in '<>' for c in h[6].decode('utf8')) and
         not re.search(rb'(?m)^(?:P0-COMMISSION-|(?:erp-|wiki-|seafile-|owner-|qbittorrent=))', h[6]))
    visitor = h[5].decode().split('=')[1]
    need(visitor not in {'labowner','admin','administrator','root','guest','system','default','support','rssobserver',
                         'true','false','null','yes','off','p0verify'})
    return visitor


def packet(data, phase, policy, policy_pin, image_pin):
    first = phase == 'install'
    need(phase in w.PHASES and w.digest(policy) == policy_pin and w.match(w.HEX,image_pin) and 0 < len(data) <= 16384)
    visitor = policy_bytes(policy)
    # Both phases carry receipt candidates, not proof of independent operator custody.
    # No password/mail field exists in the return format.
    fields = data.split(b'\n', 9); need(len(fields) == 10)
    site, ph, owner_sub, visitor_sub, *leaves = [v.decode('ascii') for v in fields[:7]]
    need(ph == policy_pin and all(w.match(w.HEX,v) for v in leaves))
    p = {'siteId':site,'policySha256':ph,'imageSha256':image_pin,'company':w.COMPANY,'actors':{
        'operator':{'login':'labowner','email':'labowner@p0.invalid','subject':owner_sub},
        'restricted':{'login':visitor,'email':visitor+'@p0.home.arpa','subject':visitor_sub}}}
    bind = w.check_policy(policy,p)
    start, setup = (identity.read_json(v) for v in fields[7:9])
    need(w.raw(start) == fields[7] and set(start) == {'binding','defaults','setupActorSha256'} and
         start['binding'] == bind and start['defaults'] == w.DEFAULTS and w.match(w.HEX,start['setupActorSha256']) and
         start['setupActorSha256'] not in {w.digest(a['email'].encode()) for a in p['actors'].values()})
    need(w.raw(setup) == fields[8] and set(setup) == {'binding','sourceIntent','companyCreated'} and
         setup['binding'] == bind and setup['sourceIntent'] == w.digest(fields[7]) and w.match(w.STAMP,setup['companyCreated']))
    suffix = rb'((?:[a-f0-9]{64}\n){7})('+CERT+rb')' if first else b''
    m = re.fullmatch(b'('+CERT+b')('+CERT+b')'+suffix, fields[9]); need(m)
    roots = {'identity':m[1],'caddy':m[2]}; endpoints = {}
    for (host, authority), leaf in zip(w.HOSTS.items(), leaves):
        endpoints[host] = {'authority':authority,'leafDerSha256':leaf,'caSha256':w.digest(roots[authority])}
    creds = None; mail_leaf = None
    if first:
        values = m[3].decode('ascii').splitlines(); need(len(set(values[:6])) == 6)
        creds = {r:dict(zip(('temporary','mail','native'),values[i:i+3])) for i,r in zip((0,3),w.GROUPS)}
        roots['mail'] = m[4]; mail_leaf = values[-1]
    return p, start, setup, endpoints, roots, creds, mail_leaf


def check_setup_custody(case, p, policy, start, setup):
    """Compare the handoff with an independent owner-side commitment, never self-pin it.

    The separate setup ceremony must supply this record from the operator's
    original observations, not from packet()/consume() or a guest-side copy.
    This module has no writer and no fallback for absent custody.
    """
    with identity.fixture(case) as fd:
        intent = identity.private(fd,'case-intent.json')
        info = identity.read_json(intent)
        need(info.get('case') == 'erpnext--workflow--web--browser' and info.get('mode') == 'scoped-appliance-browser' and
             info.get('imageSha256') == p['imageSha256'] and info.get('policySha256') == p['policySha256'])
        bind = w.check_policy(policy,p)
        start_pin, setup_pin = w.digest(start), w.digest(setup)
        a = identity.read_json(start); b = identity.read_json(setup)
        need(a['binding'] == b['binding'] == bind and b['sourceIntent'] == start_pin)
        expected = {'caseIntentSha256':w.digest(intent),'binding':bind,
                    'setupIntentSha256':start_pin,'companyReceiptSha256':setup_pin}
        held = identity.private(fd,'erp-setup-custody.json')
        need(held == w.raw(expected))
        return w.digest(held)


def record(identity_dir, name, payload):
    with identity.fixture(identity_dir) as fd:
        return identity.save(identity.browser_helper(),identity_dir,fd,name,payload)


def consume(phase, records, policy_pin, image_pin, previous, module, binary, binary_pin, data):
    need(records.is_absolute() and records.resolve() == records and records.name == 'erpnext' and records.parent.name == 'vm' and
         (previous == '-' if phase == 'install' else w.match(w.HEX,previous)))
    root = records.parent
    with identity.fixture(root) as fd:
        policy = identity.private(fd,'erp-policy')
        p,start,setup,ep,roots,creds,mail_leaf = packet(data,phase,policy,policy_pin,image_pin)
        setup_custody = check_setup_custody(root.parent,p,policy,w.raw(start),w.raw(setup))
        identity.bind_namespace()
        if phase == 'install':
            records.mkdir(mode=0o700); records.chmod(0o700); os.fsync(fd)
            record(records,'setup.intent.json',start); record(records,'setup.company.json',setup)
            native = {r:c['native'] for r,c in creds.items()}
            identity.save(identity.browser_helper(),root,fd,'erp-native.json',native)
        else:
            native = identity.read_json(identity.private(fd,'erp-native.json'))
            need(set(native) == set(w.GROUPS) and len(set(native.values())) == 2 and all(w.match(w.HEX,v) for v in native.values()))
            creds = {r:{'native':v} for r,v in native.items()}
        site = {'projection':p,'endpoints':ep,'setupPin':w.digest(w.raw(setup)),
                'nativePins':{r:w.digest(v.encode()) for r,v in native.items()},'setupCustodySha256':setup_custody}
        if phase == 'install': identity.save(identity.browser_helper(),root,fd,'site-custody.json',site)
        else: need(identity.private(fd,'site-custody.json') == w.raw(site))
    return w.phase_worker(identity,relay,mail,records=records,phase=phase,p=p,policy=policy,endpoints=ep,roots=roots,
            mail_pin=mail_leaf,actor_inputs=creds,previous=None if previous=='-' else previous,setup_pin=site['setupPin'],
            chromium=binary,chromium_pin=binary_pin,module=module)


def checked(root, phase, image_pin, policy_pin, previous, source_oracle):
    """Outer after clean shutdown: independently bind raw predecessor and setup
    bytes to the attempt, not just a process exit or phase-named success file."""
    with identity.fixture(root) as parent:
        rawsite = identity.private(parent,'site-custody.json'); site = identity.read_json(rawsite)
        p = site['projection']; need(p['imageSha256'] == image_pin and p['policySha256'] == policy_pin)
        policy = identity.private(parent,'erp-policy')
        bind = w.check_policy(policy,p)
        native = identity.read_json(identity.private(parent,'erp-native.json'))
        need(set(native) == set(w.GROUPS) and site['nativePins'] == {r:w.digest(v.encode()) for r,v in native.items()})
        with identity.fixture(root/'erpnext') as fd:
            read = lambda n: identity.private(fd,n)
            setup = read('setup.company.json'); s = identity.read_json(setup); start = read('setup.intent.json')
            need(w.digest(setup) == site['setupPin'] and s['binding'] == bind and w.digest(start) == s['sourceIntent'] and
                 check_setup_custody(root.parent,p,policy,start,setup) == site['setupCustodySha256'])
            custody = {'binding':bind,'originalCompany':site['setupPin'],'endpoints':w.digest(w.raw(site['endpoints'])),'nativePins':site['nativePins']}
            pin = w.digest(read(phase+'.json')); row = w.check_chain(read,phase,pin,custody,s['companyCreated'],p['actors']['operator']['email'])
            oracle = w.digest(w.raw(row['oracle'])); need(row['previous'] == previous and (source_oracle is None if phase=='install' else source_oracle == oracle))
            return w.digest(rawsite), pin, oracle


def worker(argv, stream):
    need(len(argv) == 8)
    phase, root, policy, image, prev, module, binary, sha = argv
    data = stream.read(16385); need(0 < len(data) <= 16384)
    return consume(phase,Path(root),policy,image,prev,Path(module),Path(binary),sha,data)
