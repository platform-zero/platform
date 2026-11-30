"""Additive host phase for an admitted, fresh SearXNG roster. Not a CLI.
Caller owns the pinned no-NIC relay, admitted Chromium, original site projection
and protected inputs. Never use the owner as this subject or observe a cookie.
"""
from contextlib import nullcontext
import hashlib
import json
import os
import re
import secrets
import time

LOGIN = 'searchvisitor'
EMAIL = LOGIN + '@p0.home.arpa'
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
PHASES = ('install', 'reboot', 'restore')
ACTIONS = ('temporary-password', 'change-password', 'enroll-totp', 'redeem-mail')


def need(ok):
    if not ok:
        raise ValueError('search nonmember contract refused')


def raw(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':')).encode('ascii')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def matches(rx, s):
    return isinstance(s, str) and re.fullmatch(rx, s) is not None


def binding(p, original):
    """The projection must come from independent commissioned input custody, not Chromium."""
    need(set(p) == {'variant', 'siteId', 'login', 'email', 'subject', 'owner', 'groups', 'policySha256', 'imageSha256',
                    'originsSha256', 'ownerFirstUseIntentSha256', 'mailCaSha256', 'mailLeafSha256',
                    'initialSha256', 'mailPasswordSha256'} and p['variant'] == 'searxng-nonmember-v1' and
         all(matches(HEX, v) for k, v in p.items() if k.endswith('Sha256')) and p['initialSha256'] != p['mailPasswordSha256'] and
         all(matches(UUID, p[k]) for k in ('owner','siteId','subject')) and p['subject'] != p['owner'] and
         p['login'] == LOGIN and p['email'] == EMAIL and p['groups'] == [] and
         original == {'siteId': p['siteId'], 'subject': p['owner'], 'originsSha256': p['originsSha256'],
                      'ownerFirstUseIntentSha256': p['ownerFirstUseIntentSha256']})
    return sha(raw(p))


def opted_in(policy, pin):
    # The admission parser remains site-commission. Bind its exact original
    # bytes/version here; do not interpret the operator's notice as an opt-in.
    lines = policy.split(b'\n', 6)
    need(len(policy) <= 49152 and sha(policy) == pin and len(lines) == 7 and lines[:3] == [
         b'P0-COMMISSION-SEARXNG-V1', b'owner-login=labowner', b'owner-email=labowner@p0.invalid'] and
         lines[3] in (b'qbittorrent=accept-notice', b'qbittorrent=not-accepted') and lines[4:6] == [
         b'owner-mail=private-delivery', b'searxng-nonmember=searchvisitor'] and lines[6].strip())


def first_frame(frame, *, original, policy, image_sha, mail_ca, mail_leaf, owner_secret_pins):
    """Outer v2 host, only after checked original owner delivery. N/0 carries
    exactly one original subject and two independent initial slots on INSTALL.
    Other arguments must come from the controller/previous checked handoffs, never N.
    """
    op, sid, data = frame
    need((op,sid) == (b'N',0) and type(data) is bytes and len(data) == 167)
    match = re.fullmatch(f'({UUID})\n({HEX})\n({HEX})\n'.encode('ascii'), data); need(match)
    sub, temp, reader = [v.decode('ascii') for v in match.groups()]
    need(type(owner_secret_pins) is tuple and len(owner_secret_pins) == 2 and all(matches(HEX,v) for v in owner_secret_pins))
    temp_pin, reader_pin = sha(temp.encode()), sha(reader.encode())
    need(len(set((*owner_secret_pins,temp_pin,reader_pin))) == 4)
    policy_pin = sha(policy); opted_in(policy,policy_pin)
    p = dict(variant='searxng-nonmember-v1',subject=sub,owner=original['subject'],login=LOGIN,email=EMAIL,groups=[],
             siteId=original['siteId'],policySha256=policy_pin,imageSha256=image_sha,mailCaSha256=sha(mail_ca),
             mailLeafSha256=mail_leaf,originsSha256=original['originsSha256'],initialSha256=temp_pin,
             mailPasswordSha256=reader_pin,ownerFirstUseIntentSha256=original['ownerFirstUseIntentSha256'])
    binding(p,original)
    return p, {'temporary':temp,'mailPassword':reader}


def original_frame(frame,p,original):
    binding(p,original)
    need(frame == (b'N',0,(p['subject']+'\n').encode('ascii')))  # no slots on reboot or restore


def relay_inputs(read, save, root, phase, authority, frame, mail=None):
    """Inside the opt-in v2 isolated relay, after the named owner and delivery check.
    authority: image pin, then (on recovery) original projection + prior result pins
    carried by the outer case. Return only fixed flag names and hashes.
    """
    need(phase in PHASES and all(matches(HEX,v) for v in authority))
    i=PHASES.index(phase); need(len(authority) == (1 if not i else i+2) and (mail is None) == bool(i))
    records=root/'searxng'; policy=read(root/'search-nonmember.policy'); origins=read(records/'relay-origins.json')
    relay=json.loads(origins); opted_in(policy, relay['policySha256'])
    original = {'siteId':relay['siteId'], 'subject':relay['subject'], 'originsSha256':sha(origins),
                'ownerFirstUseIntentSha256':sha(read(root/'keycloak/first-use.intent.json'))}
    if not i:
        ca,leaf,owner_pins=mail
        p, initial=first_frame(frame,original=original,policy=policy,image_sha=authority[0],mail_ca=ca,
                              mail_leaf=leaf,owner_secret_pins=owner_pins)
        save(records/'search-nonmember.policy',policy); save(records/'search-nonmember.mail-ca.pem',ca)
        save(records/name('projection'),raw(p)); save(records/name('initial'),raw(initial)); pin=sha(raw(p))
    else:
        data=read(records/name('projection')); p=json.loads(data); pin=authority[1]
        need(sha(data) == pin and raw(p) == data and p['imageSha256'] == authority[0] and p['policySha256'] == sha(policy))
        original_frame(frame,p,original)
    return flags(pin,dict(zip(PHASES[:i],authority[2:])))


def flags(pin, priors):
    need(matches(HEX,pin) and list(priors) == list(PHASES[:len(priors)]) and all(matches(HEX,v) for v in priors.values()))
    result=['--nonmember-projection-sha256',pin]
    for k,v in priors.items(): result.extend(('--nonmember-'+k+'-sha256',v))
    return result


def observed(pin, phase):
    return {'pin':pin, 'phase':phase, 'gateway':'original-ungrouped-subject', 'search':'direct-empty-403',
            'anonymous':'fresh-issuer-login'}


def name(stem):
    return 'search-nonmember.' + stem + '.json'


def intent(search, identity, fd, p, original, phase, priors):
    need(phase in PHASES and set(priors) == set(PHASES[:PHASES.index(phase)]) and all(matches(HEX,v) for v in priors.values()))
    pin = binding(p, original)
    # Never replace the original search or its separate untouched anonymous witness.
    search.checked(identity, fd, phase, original)
    relay = identity.private(fd, 'relay-origins.json')
    need(sha(relay) == p['originsSha256'] and identity.read_json(relay)['policySha256'] == p['policySha256'])
    oracle = identity.private(fd, 'source-oracle.json')
    reply = identity.private(fd, phase + '.result.json')
    r = identity.read_json(reply)
    need(sha(oracle) == r['observedOracleSha256'] and r['anonymousSearch'] == 'gateway-login-required' and
         r['csvGetStatus'] == r['csvPostStatus'] == 403)
    return {'pin':pin, 'phase':phase, 'ownerUiSha256':sha(reply), 'sourceOracleSha256':sha(oracle), 'priorResultPins':dict(priors)}


def check(search, identity, fd, p, original, phase, pins):
    """Check against controller-held result pins. No reconstruction from a new identity."""
    need(phase in PHASES and set(pins) == set(PHASES[:PHASES.index(phase)+1]))
    c = None; priors = {}
    for part in PHASES[:PHASES.index(phase)+1]:
        start = intent(search, identity, fd, p, original, part, priors)
        anchor = sha(raw(start)); need(identity.private(fd,name(part+'.intent')) == raw(start))
        if part == 'install':
            for action in ACTIONS:
                need(identity.private(fd,name(action+'.intent')) == raw({'intentSha256':anchor, 'action':action}))
            saved = identity.private(fd,name('enrolled')); c = identity.read_json(saved)
            need(set(c) == {'intentSha256','password','seed'} and saved == raw(c) and c['intentSha256'] == anchor and
                 matches(HEX,c['password']) and matches(r'[A-Z2-7]{16,128}',c['seed']))
        expected = dict(observed(start['pin'],part), intentSha256=anchor, enrolledSha256=sha(raw(c)))
        data = identity.private(fd,name(part+'.result'))
        need(data == raw(expected) and pins[part] == sha(data)); priors[part] = pins[part]
    return c


def exchange(pipe, phase, p, pin, anchor, creds, helper, save, link=None):
    first = phase == 'install'
    need(first == (link is not None))
    pipe.send(dict(phase=phase, pin=pin, owner=p['owner'], subject=p['subject'], login=LOGIN, email=EMAIL))
    seen = set(); enrolled = creds
    for _ in range(4 if first else 2):
        msg = pipe.receive(timeout=100); action = msg.get('grant')
        need(set(msg) == ({'grant','seed'} if action == 'enroll-totp' else {'grant'}) and action not in seen and
             action in (ACTIONS if first else ('enrolled-password','original-otp')))
        if first:
            need((action == 'temporary-password') == (not seen) and (action == 'redeem-mail') == (len(seen) == 3))
            save(action+'.intent', {'intentSha256':anchor,'action':action})  # exclusive + fsync BEFORE release
        seen.add(action)
        if action == 'temporary-password': value = creds['temporary']
        elif action in ('enrolled-password','change-password'):
            need(first or len(seen)==1); value = creds['password']
        elif action == 'enroll-totp':
            need(matches(r'[A-Z2-7]{16,128}',msg['seed']))
            enrolled = dict(intentSha256=anchor, password=creds['password'], seed=msg['seed'])
            save('enrolled', enrolled); value = helper.totp(msg['seed'],'sha256')
        elif action == 'redeem-mail': value = link()
        else:
            need(seen == {'enrolled-password','original-otp'}); time.sleep(31-time.time()%30)
            value = helper.totp(creds['seed'],'sha256')
        pipe.send({'value':value})
    need(pipe.receive(timeout=120) == observed(pin,phase))
    return sha(raw(enrolled))


def run(search, identity, mail, *, root, fd, p, original, phase, priors, driver, initial=None):
    """Inside original TLS-isolated search worker after its checked phase. driver()
    is the fixed relay.driver in search-nonmember mode, including exit/EOF check.
    initial (INSTALL only) is the independently handed off issuer/mail material.
    """
    try:
        start = intent(search,identity,fd,p,original,phase,priors)
        first = phase == 'install'; need(first == (initial is not None))
        identity.absent(fd,name(phase+'.intent'),name(phase+'.result'))
        if first:
            identity.absent(fd,name('enrolled'),*(name(a+'.intent') for a in ACTIONS))
            need(set(initial) == {'temporary','mailPassword','mailCA'} and matches(HEX,initial['temporary']) and
                 matches(HEX,initial['mailPassword']) and sha(initial['temporary'].encode()) == p['initialSha256'] and
                 sha(initial['mailPassword'].encode()) == p['mailPasswordSha256'] and sha(initial['mailCA']) == p['mailCaSha256'])
            creds = dict(temporary=initial['temporary'], password=secrets.token_hex(32)); need(creds['password'] not in initial.values())
        else:
            creds = check(search,identity,fd,p,original,PHASES[PHASES.index(phase)-1],priors)
        helper = identity.browser_helper()
        def save(stem,data): return identity.save(helper,root,fd,name(stem),data)
        anchor = save(phase+'.intent',start)
        inbox = mail._inbox(initial['mailCA'],p['mailLeafSha256'].encode(),initial['mailPassword'].encode(),EMAIL) if first else nullcontext()
        with inbox as imap, driver() as pipe:
            link = (lambda: mail._await_link(imap,90,lambda msg: mail._verification_link(msg,p['subject'],EMAIL,'p0v3-edge'))) if first else None
            cpin = exchange(pipe,phase,p,start['pin'],anchor,creds,helper,save,link)
        pin = save(phase+'.result',dict(observed(start['pin'],phase),intentSha256=anchor,enrolledSha256=cpin))
        check(search,identity,fd,p,original,phase,{**priors,phase:pin})
        return pin
    except (Exception, KeyboardInterrupt):
        raise ValueError('search nonmember incomplete; retain intent; no replay') from None


def admitted(args, search, identity, mail, fd, original, driver=None):
    """No new caller-selected site/path/URL. The v2 controller must supply independent
    pins; this worker never synthesizes the opted-in projection or a predecessor pin.
    """
    phase = args.phase; read_only = args.operation == 'check'
    need(phase in PHASES and (driver is None) == read_only)
    projection = identity.private(fd,name('projection'))
    need(matches(HEX,args.nonmember_projection_sha256) and sha(projection) == args.nonmember_projection_sha256)
    p = identity.read_json(projection); need(raw(p) == projection); binding(p,original)
    opted_in(identity.private(fd,'search-nonmember.policy'), p['policySha256'])
    pins = {phase:getattr(args,'nonmember_'+phase+'_sha256') for phase in PHASES}
    end = PHASES.index(phase) + int(read_only)
    need(all(matches(HEX,pins[k]) if i < end else pins[k] is None for i,k in enumerate(PHASES)))
    pins = {k:v for k,v in pins.items() if v is not None}
    handoff = name('initial'); first = phase == 'install' and not read_only
    if not first: identity.absent(fd,handoff)
    if read_only:
        check(search,identity,fd,p,original,phase,pins); return
    initial = None
    if first:
        initial = identity.read_json(identity.private(fd,handoff))
        need(set(initial) == {'temporary','mailPassword'})
        initial['mailCA'] = identity.private(fd,'search-nonmember.mail-ca.pem')
    run(search,identity,mail,root=args.records,fd=fd,p=p,original=original,phase=phase,priors=pins,driver=driver,initial=initial)
    if first:
        os.unlink(handoff, dir_fd=fd); os.fsync(fd)
