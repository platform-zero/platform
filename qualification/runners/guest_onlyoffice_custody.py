"""Office's host end of the private file-phase pipe. No RPC, arbitrary action or login CLI.

Reuse the *identity-only* actor witness/required-action code from Files on this
Office site's projection. Its role strings are policy seats, not people or ACLs.
Never call its text-file journey or consume another case's directory/result.
"""
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import base64
import os
import runpy
import time

HERE = Path(__file__).resolve().parent


def sibling(name):
    return SimpleNamespace(**runpy.run_path(str(HERE / name)))


IDENTITY = sibling('guest_keycloak_browser.py')
FILES = sibling('guest_seafile_identity.py')
RELAY = sibling('guest_https_relay.py')
MAIL = sibling('guest_owner_mail.py')
SEATS = {'author': 'owner', 'editor': 'reader', 'outsider': 'outsider'}
FIRST = (('editor','profile'), ('outsider','profile'), ('author','create'), ('author','upload'),
         ('author','saved'), ('author','author-edit'), ('author','saved'), ('author','grant-editor'),
         ('editor','editor-edit'), ('author','saved'), ('author','revoke-editor'))
READ = (('author','saved'), ('author','observe'), ('editor','denied'), ('outsider','denied'), ('author','saved'))
GRANTS = ('enrolled-password','original-otp','seafile-password')


def need(ok):
    if not ok:
        raise ValueError('Office custody refused')


def digest(b):
    return hashlib.sha256(b).hexdigest()


def seats(values):
    need(set(values) == set(SEATS))
    return {seat: values[role] for role, seat in SEATS.items()}


def identity_projection(p):
    need(set(p) == {'site','policySha256','bundleSha256','actors','groups','endpoints','mail','nativeCredentialSha256'})
    for role in ('editor', 'outsider'):
        need(p['actors'][role]['login'] == 'office'+role and p['actors'][role]['email'] == 'office'+role+'@p0.home.arpa')
    office = 'office.p0.home.arpa'
    need(set(p['endpoints']) == set(FILES.HOSTS) | {office})
    ep = p['endpoints'][office]
    need(set(ep) == {'authority','caSha256','leafDerSha256'} and ep['authority'] == 'office' and
         all(FILES.match(FILES.HEX, ep[k]) for k in ('caSha256','leafDerSha256')))
    out = {**p, 'endpoints': {k:p['endpoints'][k] for k in FILES.HOSTS},
           **{k:seats(p[k]) for k in ('actors','groups','nativeCredentialSha256')}}
    FILES.projection(out)
    return out


def policy(phase,p,raw):
    if phase != 'install':
        need(phase in ('reboot','restore') and raw is None)
        return
    need(isinstance(raw,bytes) and 0 < len(raw) <= 49152 and digest(raw)==p['policySha256'])
    author=p['actors']['author']; fields=raw.split(b'\n',6)
    need(len(fields)==7 and fields[0:3]==[b'P0-COMMISSION-OFFICE-V1', b'owner-login='+author['login'].encode('ascii'),
         b'owner-email='+author['email'].encode('ascii')] and fields[3] in (b'qbittorrent=not-accepted', b'qbittorrent=accept-notice') and
         fields[4:6]==[b'owner-mail=private-delivery', b'office=dedicated-document'] and fields[-1].strip())
    # Notice text is not a second policy or an acceptance. Reject extra opt-ins.
    need(not any(line.startswith((b'P0-COMMISSION-',b'office=',b'owner-mail=',b'seafile-reader=',b'seafile-outsider=',
        b'wiki-member-a=',b'wiki-member-b=',b'wiki-nonmember=')) for line in fields[-1].splitlines()))


def first_use(records, p, roots, phase, module, browser, browser_pin, *, policy_bytes=None, initial=None, install_pin=None, reboot_pin=None):
    """Only inside the already-isolated v2 owner. Recovery takes NO initial or mail handoff."""
    ip = identity_projection(p)
    first = phase == 'install'
    policy(phase,p,policy_bytes)
    need(all(RELAY.PUBLIC_CA.fullmatch(roots[v['authority']]) and digest(roots[v['authority']])==v['caSha256'] for v in p['endpoints'].values()))
    need(first == (initial is not None) and set(roots) == {'identity','seafile','caddy','office'} | ({'mail'} if first else set()))
    return FILES.run(IDENTITY, RELAY, records=records, p=ip, roots={k:v for k,v in roots.items() if k != 'office'},
                     phase=phase, module=module, browser=browser, browser_sha=browser_pin,
                     credentials=seats(initial) if first else None, mail=MAIL if first else None,
                     install_pin=install_pin, reboot_pin=reboot_pin)


def binding(p):
    identity_projection(p)
    rows = [[r, *(p['actors'][r][k] for k in ('login','email','subject'))] for r in SEATS]
    roster = digest(FILES.raw(['onlyoffice-fresh-doc-v1',p['site'],'Office revision exercise','Review.docx',rows]))
    return digest(FILES.raw([roster,p['policySha256'],p['bundleSha256']]))


def oracle(raw, p):
    need(isinstance(raw, bytes) and 0 < len(raw) <= 2048)
    obj = IDENTITY.read_json(raw)
    need(set(obj) == {'binding','repo','fileUuid','sha256','authorText','editorText'} and obj['binding'] == binding(p) and
         all(FILES.match(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',obj[k]) for k in ('repo','fileUuid')) and
         FILES.match(FILES.HEX,obj['sha256']) and FILES.match(r'Author review [0-9a-f]{32}',obj['authorText']) and
         FILES.match(r'Editor review [0-9a-f]{32}',obj['editorText']) and
         json.dumps(obj, separators=(',', ':')).encode('ascii')+b'\n' == raw)
    return digest(raw)


def exchange(pipe, *, p, native, phase, records, fd, identity_dir, phase_pin, source, source_pin,
             install_pin, reboot_pin, policy_bytes, edit_dir):
    """Each release follows the real signed-in page sequence. A lost grant/exit
    fences the whole phase; no retries, and no durable TOTP or passwords in Node.
    Returns a private oracle for the owner to seal only AFTER successful driver exit.
    """
    ip = identity_projection(p)
    first = phase == 'install'
    policy(phase,p,policy_bytes)
    need(phase in FILES.PHASES and (first == (policy_bytes is not None)) and first == (edit_dir is not None))
    if first:
        need(source is None and source_pin is None and isinstance(policy_bytes, bytes) and
             len(policy_bytes)<=49152 and digest(policy_bytes)==p['policySha256'])
    else:
        need(oracle(source,p)==source_pin)
    with IDENTITY.fixture(identity_dir) as ids:
        enrolled = FILES.check(IDENTITY,ids,ip,phase,phase_pin,install_pin,reboot_pin)
    need(set(native) == set(SEATS) and all(FILES.match(FILES.HEX,v) for v in native.values()) and
         {r:digest(v.encode('ascii')) for r,v in native.items()}==p['nativeCredentialSha256'] and
         len(set(native.values()) | {c['password'] for c in enrolled.values()})==6)
    helper=IDENTITY.browser_helper()
    # One fsynced login fence before ANY reusable grant leaves this owner.
    anchor=IDENTITY.save(helper,records,fd,phase+'.login.intent.json',
                         {'phase':phase,'projection':digest(FILES.raw(p)),'identity':phase_pin,'source':source_pin})
    pipe.send({'phase':phase,'site':p['site'],'actors':p['actors'],'policyPin':p['policySha256'],
               'bundlePin':p['bundleSha256'],'policy':base64.b64encode(policy_bytes).decode() if first else None,
               'source':None if first else source.decode('ascii'),'sourcePin':source_pin,
               'installRecords':str(edit_dir) if first else None})
    for index,(role,action) in enumerate((FIRST if first else ()) + READ):
        c=enrolled[SEATS[role]]
        for grant in GRANTS:
            need(pipe.receive(timeout=150) == {'role':role,'action':action,'grant':grant})
            IDENTITY.save(helper,records,fd,f'{phase}-{index}-{grant}.intent.json',
                          {'anchor':anchor,'role':role,'action':action,'grant':grant})
            if grant=='original-otp':
                time.sleep(31-time.time()%30)
                value=helper.totp(c['seed'],'sha256')
            else:
                value=native[role] if grant=='seafile-password' else c['password']
            pipe.send({'value':value})
    result=pipe.receive(timeout=150)
    if first:
        need(set(result)=={'source'} and isinstance(result['source'],str))
        source=result['source'].encode('ascii');oracle(source,p)
    else:
        need(result=={'sourcePin':source_pin})
    return source


def check_journal(edit_dir, p):
    labels=('install','create','upload','author-edit','grant-editor','editor-edit','revoke-editor')
    with IDENTITY.fixture(edit_dir) as fd:
        need(set(os.listdir(fd))=={'office-'+a+'.intent' for a in labels})
        for a in labels:
            need(IDENTITY.private(fd,'office-'+a+'.intent')==(binding(p)+'\n'+a+'\n').encode('ascii'))


def check_records(records,fd,phase,p,source,source_pin,identity_pin):
    """Independent host readback (no driver labels). Compare ORIGINAL private
    bytes and every preceding release fence; never rewrite a recovered oracle."""
    need(oracle(source,p)==source_pin)
    need(phase in FILES.PHASES and FILES.match(FILES.HEX,identity_pin))
    first=phase=='install'
    start={'phase':phase,'projection':digest(FILES.raw(p)),'identity':identity_pin,'source':None if first else source_pin}
    anchor=digest(FILES.raw(start));need(IDENTITY.private(fd,phase+'.login.intent.json')==FILES.raw(start))
    names=set()
    for i,(role,action) in enumerate((FIRST if first else ())+READ):
        for grant in GRANTS:
            name=f'{phase}-{i}-{grant}.intent.json';names.add(name)
            need(IDENTITY.private(fd,name)==FILES.raw({'anchor':anchor,'role':role,'action':action,'grant':grant}))
    need(names=={s for s in os.listdir(fd) if s.startswith(phase+'-') and s.endswith('.intent.json')})
    check_journal(records/'edits',p)
    return {'source':source_pin,'identity':identity_pin,'anchor':anchor,'phase':phase}
