"""Dependent v2 Hub phase. Internal to Case.begin/completed; no site/credential/path CLI."""
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

HUB = 'jupyterhub--workflow--web--browser'
ORIGIN = 'https://notebooks.p0.home.arpa'
PHASES = ('first-use', 'reboot', 'restore')
HEX = re.compile('[0-9a-f]{64}')


def need(value):
    if not value:
        raise ValueError('Unbound Hub-managed Notebook evidence')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def unique(pairs):
    value = dict(pairs)
    need(len(value) == len(pairs))
    return value


def read_at(root, name, pin):
    """A fixed child of a host-owned record directory, never a target mount or receipt URL."""
    need(root.is_absolute() and root.resolve() == root and re.fullmatch('[a-z-]+\\.json', name))
    d = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(d)
        need(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and
                 st.st_uid == os.getuid() and st.st_nlink == 1 and 0 < st.st_size <= 16384)
            with os.fdopen(fd,'rb',closefd=False) as stream:
                raw = stream.read(16385)
            digest = sha(raw)
            need(len(raw) == st.st_size and (pin is None or digest == pin))
            return json.loads(raw.decode('utf-8'), object_pairs_hook=unique), digest
        finally:
            os.close(fd)
    finally:
        os.close(d)


def bound(case, name):
    return read_at(case.root, name, case.records[name])[0]


def oracle_pin(o):
    need(type(o) is dict and set(o) == {'people','name','id','count','hash'} and
         all(type(o[k]) is str and HEX.fullmatch(o[k]) for k in ('people','hash')) and
         re.fullmatch('p0v3-[0-9a-f]{24}\\.ipynb',o['name']) and
         re.fullmatch('[a-zA-Z0-9_-]{8,128}',o['id']) and type(o['count']) is int and 0 < o['count'] < 2**53)
    # Exact guest_jupyterhub_phase.cjs:recordPin wire order, ASCII by validation.
    return sha(json.dumps([o[k] for k in ('people','name','id','count','hash')], separators=(',',':')).encode('ascii'))


def start(case, phase):
    need(case.binding['case'] == HUB and PHASES[case.index] == phase and
         'stopped.json' not in case.records and case.pending == case.records[phase+'-intent.json'])
    intent = bound(case, phase+'-intent.json')
    need(intent['caseIntentSha256'] == case.records['case-intent.json'] and intent['invocationId'] == case.id and
         intent['phase'] == phase)
    p = 'install' if phase == 'first-use' else phase
    source = pin = install = None
    if p != 'install':
        install = case.records['install-result.json']
        original = bound(case,'install-result.json')
        receipt = bound(case,'notebook-install-readback.json')
        need(intent['installResultSha256'] == install and original['phase'] == 'INSTALL' and
             original['case'] == HUB and original['invocationId'] == case.id and
             original['phaseIntentSha256'] == case.records['first-use-intent.json'] and
             original['siteOracleSha256'] == case.original == receipt['site'] and
             original['notebookReadbackSha256'] == case.records['notebook-install-readback.json'] and
             receipt['requestSha256'] == case.records['notebook-install-input.json'] and
             set(original['assertions']) == set(case.required[0]) and all(v is True for v in original['assertions'].values()))
        source = receipt['source']; pin = oracle_pin(source)
        need(pin == original['originalHubRecordPin'] == receipt['sourcePin'])
        if p == 'restore':
            reboot = bound(case,'reboot-check.json')
            need(reboot['originalHubRecordPin'] == pin and reboot['notebookReadbackSha256'] ==
                 case.records['notebook-reboot-readback.json'] and reboot['siteOracleSha256'] == case.original)
    case.publish('notebook-'+p+'-input.json', dict(phase=p, case=HUB, invocationId=case.id,
        phaseIntentSha256=case.pending, caseIntentSha256=case.records['case-intent.json'],
        site=case.original, source=source, sourcePin=pin, installResultSha256=install))


def check_tls(site_record, endpoints, authorities, relay, identity, original_pin):
    # The Hub front is the GROUP host using Caddy's local issuer, NOT the
    # backend hub:8443 leaf. Never trust a target's replacement PEM or leaf.
    hosts = {'auth.p0.home.arpa':'identity', 'keycloak-auth.p0.home.arpa':'caddy', 'notebooks.p0.home.arpa':'caddy'}
    need(type(endpoints) is dict and set(endpoints) == set(hosts) and set(authorities) == {'identity','caddy'})
    for h, a in hosts.items():
        e = endpoints[h]
        need(set(e) == {'authority','caSha256','leafDerSha256'} and e['authority'] == a and
             HEX.fullmatch(e['leafDerSha256']) and type(authorities[a]) is bytes and
             len(authorities[a]) <= 8192 and sha(authorities[a]) == e['caSha256'])
    issuer = endpoints['auth.p0.home.arpa']
    need(issuer['caSha256'] == site_record['site']['caSha256'] and issuer['leafDerSha256'] == site_record['leafDerSha256'])
    pin = sha(json.dumps(endpoints,sort_keys=True,separators=(',',':')).encode('ascii'))
    need(original_pin is None or pin == original_pin)
    identity.bind_namespace()
    with tempfile.TemporaryDirectory(prefix='hub-readback-') as temp:
        relay.relay_trust(identity, Path(temp), endpoints, authorities)
    return pin


def observe(case, phase, policy, subjects, endpoints, authorities, driver, relay, identity):
    """Inside the Hub owner's admitted transport: one original driver, no second login/VM.

    `driver` is the existing private relay.driver context for the pinned Hub
    process (validates child exit, empty pending buffer and EOF on exit). Its
    TLS, identity, mailbox and target volume capabilities belong to Hub, not
    to the result reader. policy/subjects are the independently admitted ORIGINAL
    policy bytes and roster, not extracted from an observed page/packet.
    """
    roles = ('alice','bob','outsider')
    site_record, site = read_at(case.root/'vm', 'site-custody.json', case.original)
    need(type(policy) is bytes and 0 < len(policy) <= 49152 and
         sha(policy) == site_record['policySha256'] == case.binding['policySha256'] and
         site_record['site']['disposable'] is True and site_record['site']['subject'] not in subjects.values())
    # Select the exact profile written by the Hub lane's canonical encoder.
    # The rest is the operator's notice, not a form to submit or a suite grant.
    header = policy.split(b'\n',6)
    need(len(header)==7 and header[0]==b'P0-COMMISSION-HUB-V1' and
         header[1] == ('owner-login='+site_record['site']['ownerLogin']).encode() and
         header[2] == ('owner-email='+site_record['site']['ownerEmail']).encode() and
         header[3] in (b'qbittorrent=not-accepted', b'qbittorrent=accept-notice') and
         header[4:6] == [b'owner-mail=private-delivery', b'hub-roster=disposable-fixed-two-plus-unallocated'])
    need(case.binding['case'] == HUB and PHASES[case.index] == phase and
         case.pending == case.records[phase+'-intent.json'] and HEX.fullmatch(site) and
         type(subjects) is dict and set(subjects) == set(roles) and len(set(subjects.values())) == 3 and
         all(re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
                          subjects[r]) for r in roles))
    p = 'install' if phase == 'first-use' else phase
    inp = 'notebook-'+p+'-input.json'
    req = bound(case, inp)
    people = sha(json.dumps([site, *(subjects[r] for r in roles)], separators=(',',':')).encode('ascii'))
    need(req['phaseIntentSha256'] == case.pending and (p == 'install' or
         req['site'] == case.original == site and req['source']['people'] == people))
    # Recheck independently held public endpoint custody on every phase in the
    # Hub transport's private namespace, before releasing its private channel.
    held_tls = None if p == 'install' else bound(case,'notebook-install-launch.json')['tlsSha256']
    tls_pin = check_tls(site_record, endpoints, authorities, relay, identity, held_tls)
    # Born only, before even opening the driver. Failure including lost EOF
    # fences the attempt. No result import or reattachment on another process.
    launch = dict(phase=p, site=site, people=people, tlsSha256=tls_pin, inputSha256=case.records[inp],
                  phaseIntentSha256=case.pending, caseIntentSha256=case.records['case-intent.json'])
    key = 'notebook-'+p+'-launch.json'
    case.publish(key,launch)
    with driver as pipe:
        pipe.send({'launchSha256':case.records[key], 'phase':p})
        ack = pipe.receive(timeout=900)
        need(type(ack) is dict and set(ack) == {'launchSha256','readbackSha256'} and
             ack['launchSha256'] == case.records[key] and HEX.fullmatch(ack['readbackSha256']))
    # Only an exact response from this completed trusted process can admit its
    # new local bytes. A target/caller packet or an orphaned file cannot settle.
    name = 'notebook-'+p+'-readback.json'
    receipt, digest = read_at(case.root,name,ack['readbackSha256'])
    need(receipt['site'] == site and receipt['source']['people'] == people and
         receipt['requestSha256'] == case.records[inp])
    case.records[name] = digest


def settle(case, phase, site):
    """Only reached by the original lifecycle gate, after shutdown and its restore fence."""
    need(case.binding['case'] == HUB and PHASES[case.index] == phase and
         case.pending == case.records[phase+'-intent.json'] and HEX.fullmatch(site) and
         (not case.index or site == case.original) and (phase != 'restore' or case.fenced))
    p = 'install' if phase == 'first-use' else phase
    inp = 'notebook-'+p+'-input.json'; name = 'notebook-'+p+'-readback.json'
    req = bound(case, inp)
    need(req['invocationId'] == case.id and req['phaseIntentSha256'] == case.pending and name in case.records)
    r, digest = read_at(case.root,name,case.records[name])
    need(set(r) == {'phase','site','requestSha256','source','sourcePin','document','denials'} and
         r['phase'] == p and r['site'] == site and r['requestSha256'] == case.records[inp])
    o = r['source']; pin = oracle_pin(o)
    need(pin == r['sourcePin'] and (p == 'install' or (o == req['source'] and pin == req['sourcePin'])))
    target = ORIGIN+'/user/alice/lab/tree/'+o['name']
    need(r['document'] == dict(url=target, name=o['name'], id=o['id'], count=o['count'],
                               source='print(sum(range(11)))', output='55', nativeSha256=o['hash']) and
         type(r['document']['count']) is int and r['denials'] == [dict(role=u, target=target, status=403) for u in ('bob','outsider')])
    return dict(originalHubRecordPin=pin, notebookReadbackSha256=digest)
