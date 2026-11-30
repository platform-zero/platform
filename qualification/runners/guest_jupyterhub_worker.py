#!/usr/bin/python3 -IB
"""Private stdin worker for the v2 no-NIC relay. Not a public CLI or an admission.
No initial issuer/mailbox/native credentials in recovery handoff, no re-enrollment.
"""
import os
from contextlib import ExitStack
from pathlib import Path
import re
import runpy
import secrets
import sys
import tempfile
import time
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent

def helper(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))

P=helper('guest_jupyterhub_projection.py'); need=P.need
HOSTS=('auth.p0.home.arpa','keycloak-auth.p0.home.arpa','notebooks.p0.home.arpa')
CERT=rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'

def unpack(raw,phase,policy):
    need(phase in P.PHASES and P.pin(policy) and len(raw)<=16384)
    site,pol,*rest=raw.split(b'\n',8); leaves=rest[:3];subjects=[s.decode() for s in rest[3:6]];tail=rest[6]
    need(re.fullmatch(P.cold['UID'],site.decode()) and pol.decode()==policy and all(P.pin(x.decode()) for x in leaves) and
         len(subjects)==len(set(subjects))==3 and all(re.fullmatch(P.cold['UID'],s) for s in subjects))
    first=phase=='install';m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+(rb'((?:[a-f0-9]{64}\n){9})([a-f0-9]{64})\n('+CERT+b')' if first else b''),tail);need(m)
    cas=dict(zip(('identity','edge'),m.groups()[:2]));eps={host:{'authority':k,'caSha256':P.sha(cas[k]),'leafDerSha256':leaf.decode()} for host,k,leaf in zip(HOSTS,('identity','edge','edge'),leaves)}
    binding={'siteId':site.decode(),'policySha256':policy,'subjects':dict(zip(P.ROLES,subjects)),'origins':eps}
    if not first:return binding,cas,None
    keys=m[3].splitlines();need(len(set(keys))==9);return binding,cas,(keys,m[4],m[5])


def exchange(pipe,phase,root,binding,initial,source,stack,identity,mail):
    first=phase=='install'; site=P.sha(P.pack(binding)); who=P.people(site,binding); readers={}; ops=set();entered=[]
    prior=None if first else P.sha(P.pack([source[k] for k in ('people','name','id','count','hash')]))
    pipe.send({'phase':phase,'site':site,'root':str(root),'subjects':binding['subjects'],'source':source,'sourcePin':prior})
    required={'issuer-initial','issuer-replacement','enroll-totp','verification-link','native'} if first else {'issuer-enrolled','original-otp','native'}
    for _ in range(32):
        msg=pipe.receive(150)
        if set(msg)=={'ui'}:
            ui=msg['ui'];need(set(ui)=={'name','id','count','people'} and ui['people']==who and re.fullmatch(P.cold['NAME'],ui['name']) and
                 re.fullmatch(r'[\w-]{8,128}',ui['id'],re.ASCII) and type(ui['count']) is int and ui['count']>0 and
                 entered==list(P.ROLES) and ops=={(r,o) for r in P.ROLES for o in required} and (first or all(ui[k]==source[k] for k in ui)))
            P.check_intents(root,phase,who);return ui
        role,op=msg['role'],msg['op'];need(role in P.ROLES and op in required and (role,op) not in ops and set(msg)==({'role','op','seed'} if op=='enroll-totp' else {'role','op'}));ops.add((role,op))
        if role not in entered:need(role==P.ROLES[len(entered)] and op.startswith('issuer-'));entered.append(role)
        need(role==entered[-1]); i=P.ROLES.index(role);f=lambda suffix:root/(role+'.'+suffix)
        a={'issuer-replacement':'change','enroll-totp':'enroll','verification-link':'redeem'}.get(op,'login')+'-'+role
        need(P.private(root/f'hub-{phase}-{a}.intent')==(who+'\n').encode())
        if op=='issuer-initial':
            keys,leaf,ca=initial;readers[role]=stack.enter_context(helper('guest_jupyterhub_mail.py').first_delivery(mail,phase,role,binding['subjects'][role],ca,leaf,keys[3*i+1]));value=keys[3*i].decode()
        elif op=='issuer-replacement':value=secrets.token_hex(32);P.save(f('replacement'),value.encode())
        elif op=='issuer-enrolled':value=P.private(f('replacement')).decode();need(P.pin(value))
        elif op=='verification-link':value=readers.pop(role)()
        elif op=='native':
            if first:P.save(f('native'),initial[0][3*i+2])
            value=P.private(f('native')).decode();need(P.pin(value))
        else:
            if op=='enroll-totp':
                need(re.fullmatch('[A-Z2-7]{16,128}',msg['seed']));P.save(f('totp'),msg['seed'].encode())
            seed=P.private(f('totp')).decode();need(re.fullmatch('[A-Z2-7]{16,128}',seed))
            if time.time()%30>=24:time.sleep(31-time.time()%30)
            value=identity.browser_helper().totp(seed,'sha256')
        pipe.send({'value':value})
    need(False)


def worker(phase,root,policy,module,elf,browserpin,prev):
    identity=helper('guest_keycloak_browser.py');relay=helper('guest_https_relay.py');mail=helper('guest_owner_mail.py')
    identity.bind_namespace();relay.admit_browser(elf,browserpin,module)
    binding,cas,initial=unpack(sys.stdin.buffer.read(16385),phase,policy);first=phase=='install';source=None
    need(root.name=='jupyterhub' and root.parent.resolve(strict=True)==root.parent and root.is_absolute());site=root.parent/'site-custody.json'
    if first:
        need(prev=='-');root.mkdir(mode=0o700);root.chmod(0o700);P.save(site,P.pack(binding))
    else:
        need(P.private(site)==P.pack(binding) and P.pin(prev));raw=P.private(root/(P.PHASES[P.PHASES.index(phase)-1]+'.sealed'))
        need(P.sha(raw)==prev);s=P.decode(raw);need(s['site']==P.sha(P.pack(binding)));source=s['original']
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp, ExitStack() as stack:
        d=Path(tmp);dbs=stack.enter_context(identity.isolated_environment(d));identity.empty_nss(dbs)
        trusts=relay.relay_trust(identity,d,binding['origins'],cas);identity.issuer_discovery(trusts['identity'][1]);script=HERE/'guest_jupyterhub_driver.cjs'
        with relay.driver(identity,script,module,elf,'untrusted') as pipe:need(pipe.receive(75)=={'untrusted':True})
        for ca,_ in trusts.values():
            for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
        with relay.driver(identity,script,module,elf,'run') as pipe:ui=exchange(pipe,phase,root,binding,initial,source,stack,identity,mail)
    P.save(root/(phase+'.ui'),P.pack(ui))


def execute_appliance_browser(*args):
    need(args[0]['case']==P.CASE);return helper('appliance_keycloak_case.py').execute(*args)

if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==8);worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6],sys.argv[7])
    except BaseException:sys.exit(1)
