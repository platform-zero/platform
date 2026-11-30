"""Dependent v2 Hub phase. Internal to Case.begin/completed; no site/credential/path CLI."""
import hashlib
import json
import os
import re
import stat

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


def read(case, name, pin):
    """A fixed child of the trusted local Case, never a target mount or receipt URL."""
    root = case.root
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
    return read(case, name, case.records[name])[0]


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


def settle(case, phase, site):
    """Only reached by the original lifecycle gate, after shutdown and its restore fence."""
    need(case.binding['case'] == HUB and PHASES[case.index] == phase and
         case.pending == case.records[phase+'-intent.json'] and HEX.fullmatch(site) and
         (not case.index or site == case.original) and (phase != 'restore' or case.fenced))
    p = 'install' if phase == 'first-use' else phase
    inp = 'notebook-'+p+'-input.json'; name = 'notebook-'+p+'-readback.json'
    req = bound(case, inp)
    need(req['invocationId'] == case.id and req['phaseIntentSha256'] == case.pending and name not in case.records)
    r, digest = read(case,name,None)  # New record only from trusted host driver; never import target evidence.
    need(set(r) == {'phase','site','requestSha256','source','sourcePin','document','denials'} and
         r['phase'] == p and r['site'] == site and r['requestSha256'] == case.records[inp])
    o = r['source']; pin = oracle_pin(o)
    need(pin == r['sourcePin'] and (p == 'install' or (o == req['source'] and pin == req['sourcePin'])))
    target = ORIGIN+'/user/alice/lab/tree/'+o['name']
    need(r['document'] == dict(url=target, name=o['name'], id=o['id'], count=o['count'],
                               source='print(sum(range(11)))', output='55', nativeSha256=o['hash']) and
         type(r['document']['count']) is int and r['denials'] == [dict(role=u, target=target, status=403) for u in ('bob','outsider')])
    case.records[name] = digest
    return dict(originalHubRecordPin=pin, notebookReadbackSha256=digest)
