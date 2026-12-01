"""Private witness for the existing v2 appliance lifecycle; no provisioning, public result or standalone admission."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
HOST = 'groupware.p0.home.arpa'
PHASES = ('install', 'reboot', 'restore')
ACTIONS = ('event', 'contact', 'compose', 'attach', 'save')
HEX = rb'[a-f0-9]{64}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
SITE = rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'


def need(ok):
    if not ok:
        raise ValueError('SOGo private witness refused')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def unpack(frame, phase, policy):
    # Install-only handoff from the selected original guest. Later frames contain no secrets.
    need(len(frame) <= 16384 and phase in PHASES)
    prefix = rb'(' + SITE + rb')\n(' + HEX + rb')\n(' + HEX + rb')\n(' + CERT + rb')'
    m = re.fullmatch(prefix + ((rb'(' + HEX + rb')\n') * 2 if phase == 'install' else b''), frame)
    need(m and m[2].decode() == policy)
    ca = m[4]
    people = dict(zip(('owner','outsider'), (x.decode() for x in m.groups()[4:])))
    need(not people or people['owner'] != people['outsider'])
    return {'siteId':m[1].decode(), 'policySha256':policy, 'authority':'groupware',
            'host':HOST, 'caSha256':sha(ca), 'leafDerSha256':m[3].decode()}, ca, people


def check_oracle(o, site, nonce, day):
    need(set(o) == {'site','nonce','day','event','contact','draft','draftText','attachment','part'} and o['site'] == site and
         o['nonce'] == nonce and re.fullmatch('[a-f0-9]{16}', nonce) and o['day'] == day and
         datetime.datetime.strptime(day,'%Y%m%d').strftime('%Y%m%d') == day and
         re.fullmatch('[1-9][0-9]{0,9}', o['draft']) and int(o['draft']) < 2**32 and
         o['draftText'] == sha(f'Notes {nonce}\nInventory notes {nonce}'.encode()) and len(o['part']) <= 256 and
         re.fullmatch(r'/SOGo/so/groupwriter/Mail/0/folderDrafts/'+o['draft']+r'/\d+(?:\.\d+)*/worksheet\.txt',o['part']) and
         o['attachment'] == sha(f'Private inventory worksheet\n{nonce}\n'.encode()))
    for kind, folder, ext in (('event','Calendar','ics'), ('contact','Contacts','vcf')):
        item = o[kind]
        need(set(item) == {'path','uid','etag','sha256'} and isinstance(item['uid'], str) and
             (re.fullmatch(r'[0-9A-F]{1,8}(?:-[0-9A-F]{1,8}){3}',item['uid']) if kind == 'event' else item['uid'] == 'contact-'+nonce+'.vcf') and
             item['path'] == '/SOGo/dav/groupwriter/'+folder+'/personal/'+item['uid']+('.ics' if kind == 'event' else '') and
             re.fullmatch('"[^"\r\n]{1,120}"',item['etag']) and re.fullmatch('[a-f0-9]{64}',item['sha256']))


def turn(pipe, phase, site, nonce, day, original, people, journal):
    """Fixed dialogue, not a callback-success port. Acknowledgement follows durable intent."""
    need(phase in PHASES and (phase == 'install') == (original is None) and
         set(people) == {'owner','outsider'} and people['owner'] != people['outsider'] and
         all(re.fullmatch('[a-f0-9]{64}', v) for v in people.values()))
    if original is not None:
        check_oracle(original,site,nonce,day)
    pipe.send(dict(phase=phase,site=site,nonce=nonce,day=day,original=original))
    if phase == 'install':
        need(pipe.receive(90) == {'actor':'owner'});pipe.send({'value':people['owner']})
        for action in ACTIONS:
            need(pipe.receive(90) == {'intent':action});journal(action);pipe.send({'armed':action})
    for role in ('owner','outsider'):
        need(pipe.receive(120) == {'actor':role});pipe.send({'value':people[role]})
    packet = pipe.receive(120);need(set(packet) == {'observed'})
    o = packet['observed'];check_oracle(o,site,nonce,day)
    need(original is None or o == original)
    return o


def fingerprints(root):
    identity = SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    with identity.fixture(root) as fd:
        return {name:sha(identity.private(fd,name)) for name in os.listdir(fd)}


def checks(root, phase, sitepin):
    """Called independently by the outer owner, after verified clean shutdown, never by the browser."""
    identity = SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    need(phase in PHASES)
    seen = PHASES[:PHASES.index(phase)+1]
    with identity.fixture(root) as fd:
        expected = {'custody.json', 'original.json', 'actors.json', *(a+'.intent' for a in ACTIONS),
                    *(p+s for p in seen for s in ('.intent', '.witness'))}
        need(set(os.listdir(fd)) == expected)
        get = lambda name: identity.read_json(identity.private(fd,name))
        c = get('custody.json');o = get('original.json');nonce,day = c['nonce'],c['day']
        need(sha(wire(c['binding'])) == sitepin and sha(identity.private(fd,'actors.json')) == c['credentialPin'])
        check_oracle(o,sitepin,nonce,day);original = sha(wire(o))
        for a in ACTIONS:
            need(get(a+'.intent') == dict(action=a,site=sitepin,nonce=nonce,phase='install'))
        for p in seen:
            intent = dict(phase=p,site=sitepin,nonce=nonce,day=day,original=None if p=='install' else original)
            need(get(p+'.intent') == intent and get(p+'.witness') == dict(phase=p,site=sitepin,
                 originalSha256=original,intentSha256=sha(wire(intent))))
        return original


def worker(phase, root, policy, module, elf, browser_pin, frame):
    identity = SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    relay = SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    identity.bind_namespace();relay.admit_browser(elf,browser_pin,module)
    binding, ca, people = unpack(frame, phase, policy);site = sha(wire(binding))
    need(root.name == 'sogo' and root.is_absolute() and root.parent.resolve(strict=True) == root.parent)
    first = phase == 'install'
    with identity.fixture(root.parent) as parent:
        if first:
            identity.save(identity.browser_helper(),root.parent,parent,'site-custody.json',binding)
            root.mkdir(mode=0o700,exist_ok=False);os.fsync(parent)
        else:
            need(identity.private(parent,'site-custody.json') == wire(binding))
            checks(root,PHASES[PHASES.index(phase)-1],site)
    with identity.fixture(root) as fd:
        get = lambda name: identity.read_json(identity.private(fd,name))
        save = lambda name,data: identity.save(identity.browser_helper(),root,fd,name,data)
        if first:
            nonce = secrets.token_hex(8);day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
            save('custody.json',dict(binding=binding,nonce=nonce,day=day,credentialPin=sha(wire(people))))
            save('actors.json',people);original=None
        else:
            custody=get('custody.json');people=get('actors.json');original=get('original.json')
            need(binding == custody['binding'] and sha(wire(people)) == custody['credentialPin'])
            nonce,day=custody['nonce'],custody['day']
        intent=save(phase+'.intent',dict(phase=phase,site=site,nonce=nonce,day=day,original=None if first else sha(wire(original))))
        with tempfile.TemporaryDirectory(prefix='sogo-') as d, identity.isolated_environment(Path(d)) as databases:
            # Public pin is independent of the relay handshake, with hostname verification.
            endpoints={HOST:{'authority':'groupware','caSha256':sha(ca),'leafDerSha256':binding['leafDerSha256']}}
            trusts=relay.relay_trust(identity,Path(d),endpoints,{'groupware':ca},sogo_only=True)
            identity.empty_nss(databases);script=HERE/'guest_sogo_driver.cjs'
            with relay.driver(identity,script,module,elf,'untrusted') as pipe:
                need(pipe.receive(80) == {'untrusted':True})
            identity.install_ca(databases,trusts['groupware'][0])
            def journal(a):
                need(first and a in ACTIONS);save(a+'.intent',dict(action=a,site=site,nonce=nonce,phase='install'))
            with relay.driver(identity,script,module,elf,'journey') as pipe:
                observed=turn(pipe,phase,site,nonce,day,original,people,journal)
        if first:
            save('original.json',observed)
        save(phase+'.witness',dict(phase=phase,site=site,originalSha256=sha(wire(observed)),intentSha256=intent))


def main(argv, stream):
    need(__debug__ and sys.flags.isolated and len(argv)==6)
    phase, root, policy, module, elf, browser_pin = argv
    need(phase in PHASES and re.fullmatch('[a-f0-9]{64}',policy))
    worker(phase,Path(root),policy,Path(module),Path(elf),browser_pin,stream.read(16385))


if __name__ == '__main__':
    try:
        os.umask(0o077)
        main(sys.argv[1:],sys.stdin.buffer)
    except BaseException:
        sys.exit(1)  # no private diagnostics
