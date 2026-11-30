"""Private DoneTick phase on the existing v2 isolated virtio relay. No standalone site mode."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import sys
import tempfile
import time
from contextlib import ExitStack
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROLES = {'owner':'labowner','assignee':'taskmember','nonmember':'taskneighbor','visitor':'edgevisitor'}
HOSTS = ('auth.p0.home.arpa','keycloak-auth.p0.home.arpa','donetick.p0.home.arpa')
PHASES = ('install','reboot','restore')
ACTIONS = ('request-membership','approve-assignee','create-list','create-task','assign-task','complete-task')
INSTALL = ('owner','assignee','owner','assignee','owner','nonmember','visitor')
READ = ('assignee','owner','nonmember','visitor')
HEX = rb'[a-f0-9]{64}'
UUID = rb'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
STOCK = '2affe46e11129417c5ec88225e4295c5c313fe419b99de53e0ddf569745e13f7'
# One immutable reviewed (QCOW2, DoneTick config ID) pair. Never inferred from a tag,
# recipe, caller's arguments or a fixture. No pair is admitted on this branch.
REVIEWED = None


def need(ok):
    if not ok: raise ValueError('DoneTick phase binding refused')


def admit(pin, index):
    if REVIEWED is None or REVIEWED[1] == STOCK or not all(isinstance(p,str) and re.fullmatch('[a-f0-9]{64}',p) for p in REVIEWED) or REVIEWED[index] != pin:
        raise ValueError('DoneTick held: reviewed typed-denial release and config required')


def local(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))
def digest(b): return hashlib.sha256(b).hexdigest()
def packed(data): return json.dumps(data, sort_keys=True, separators=(',',':')).encode()

def unpack(raw,phase,policy,expected_config):
    need(phase in PHASES and len(raw)<=16384)
    fields = raw.split(b'\n',10); need(len(fields)==11)
    site,pol,config,*rest=fields; leaves,subs,tail=rest[:3],rest[3:7],rest[7]
    need(re.fullmatch(UUID,site) and pol.decode()==policy and all(re.fullmatch(HEX,v) for v in (pol,config,*leaves)) and
         len(set(subs))==4 and all(re.fullmatch(UUID,v) for v in subs))
    need(config.decode()==expected_config and expected_config!=STOCK)
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+(b'((?:'+HEX+b'\n){11})('+HEX+b')\n('+CERT+b')' if phase=='install' else b''),tail);need(m)
    cas={'identity':m[1],'caddy':m[2]}; need(m[1]!=m[2])
    origins={h:{'authority':ca,'caSha256':digest(cas[ca]),'leafDerSha256':v.decode()} for h,ca,v in zip(HOSTS,('identity','caddy','caddy'),leaves)}
    people={r:{'login':v,'subject':sub.decode(),'email':v+('@p0.invalid' if r=='owner' else '@p0.home.arpa')} for (r,v),sub in zip(ROLES.items(),subs)}
    initial={}; mail=None
    if phase=='install':
        vals=m[3].splitlines();need(len(set(vals))==11); it=iter(vals)
        for r in ROLES: initial[r]={k:next(it) for k in (('issuer','mail') if r=='visitor' else ('issuer','mail','native'))}
        mail=m[5],m[4]
    return {'siteId':site.decode(),'policySha256':policy,'configId':config.decode(),'origins':origins,'people':people},cas,initial,mail


def state_io():
    a=local('donetick-browser.py');return a.private,a.save

def validate_oracle(o,sitepin,people):
    bind=digest(json.dumps([sitepin,[[r,people[r]['login'],people[r]['subject']] for r in ROLES]],separators=(',',':')).encode())
    need(set(o)=={'nonce','binding','list','task','event'} and o['binding']==bind and re.fullmatch('[a-f0-9]{24}',o['nonce']) and
         re.fullmatch(r'https://donetick\.p0\.home\.arpa/lists/[1-9][0-9]*',o['list']) and
         re.fullmatch(r'https://donetick\.p0\.home\.arpa/chores?/[1-9][0-9]*',o['task']) and type(o['event'])==int and o['event']>0)

def checks(root,phase,sitepin):
    private,_=state_io();site=private(root.parent/'site-custody.json');need(digest(site)==sitepin)
    obs=json.loads(private(root/'original.json'));validate_oracle(obs,sitepin,json.loads(site)['people']); pin=digest(packed(obs))
    for a in ACTIONS: need(json.loads(private(root/f'donetick-{a}.intent'))=={'action':a})
    for r in ROLES:
        for effect in ('first-use','redeem'):
            need(json.loads(private(root/f'{r}-{effect}.intent'))=={'role':r,'site':sitepin,'action':effect})
        for name,pat in [('replacement',HEX),('totp',rb'[A-Z2-7]{16,128}')]+([] if r=='visitor' else [('native',HEX)]):
            need(re.fullmatch(pat,json.loads(private(root/f'{r}.{name}')).encode()))
    for p in PHASES[:PHASES.index(phase)+1]:
        intent=private(root/(p+'.intent.json'));need(json.loads(intent)=={'phase':p,'site':sitepin,'original':None if p=='install' else pin})
        need(json.loads(private(root/(p+'.result.json')))=={'phase':p,'intent':digest(intent),'original':pin,'visits':list(INSTALL if p=='install' else READ)})
    return pin

def fingerprints(root):
    private,_=state_io();return {p.name:digest(private(p)) for p in root.iterdir()}

def phase_body(phase,root,policy,handoff,expected_config,io):
    # io supplies only admitted TLS/browser pipe, private inbox and TOTP/time. All
    # grant ordering, state transitions, source comparisons and journalling are here.
    bind,cas,initial,mailpin=unpack(handoff,phase,policy,expected_config)
    need(root.name=='donetick' and root==root.resolve() and root.parent.stat().st_uid==os.getuid())
    first=phase=='install'; a=local('donetick-browser.py'); private,save=a.private,a.save; site=root.parent/'site-custody.json'
    if first:
        root.mkdir(mode=0o700);save(site,bind)
    need(root.stat().st_mode & 0o7777 == 0o700 and json.loads(private(site))==bind)
    sitepin=digest(private(site)); orig=None; pin=None
    if not first:
        pin=checks(root,PHASES[PHASES.index(phase)-1],sitepin);orig=json.loads(private(root/'original.json'))
    intent=save(root/(phase+'.intent.json'),{'phase':phase,'site':sitepin,'original':pin})
    roles=INSTALL if first else READ; entered=[]; seen=set(); who=None; receipt=[]
    if first:
        claim=a.task_intents(root,'install')
        for role in ROLES:
            if role!='visitor':save(root/(role+'.native'),initial[role]['native'].decode())
    with ExitStack() as stack:
        pipe=stack.enter_context(io.browser(bind,cas));pipe.send({'site':sitepin,'phase':phase,'people':bind['people'],'original':orig})
        for _ in range(100):
            msg=pipe.receive(180);keys=set(msg)
            if keys=={'original'}:
                need(who is None and tuple(entered)==roles and tuple(receipt)==(ACTIONS if first else ()))
                obs=msg['original'];validate_oracle(obs,sitepin,bind['people']);need(first or obs==orig);break
            if keys=={'enter'}:
                role=msg['enter'];need(who is None and len(entered)<len(roles) and roles[len(entered)]==role)
                who=role; entered.append(role); new=first and role not in seen;seen.add(role); ops=[]; reader=None
                if new:
                    save(root/(role+'-first-use.intent'),{'role':role,'site':sitepin,'action':'first-use'})
                    reader=stack.enter_context(io.inbox(*mailpin,initial[role]['mail'],ROLES[role]+'@p0.home.arpa'))
                value=True
            elif keys=={'leave'}:
                need(who and msg['leave']==who)
                if new:
                    need(set(ops[1:3])=={'replacement','enroll'})
                expected=['initial',*ops[1:3],'redeem'] if new else ['original','otp']
                if who!='visitor': expected.append('native')
                need(ops==expected);who=None;value=True
            elif keys=={'intent'}:
                action=msg['intent']; need(first and who==('assignee' if action in ('request-membership','complete-task') else 'owner') and 'native' in ops)
                claim(action);receipt.append(action);value=True
            else:
                op=msg.get('op');need(who and msg.get('role')==who and op not in ops and keys==({'op','role','seed'} if op=='enroll' else {'op','role'}))
                def read(kind): return json.loads(private(root/(who+'.'+kind)))
                if new and not ops and op=='initial': value=initial[who]['issuer'].decode()
                elif new and ops[:1]==['initial'] and len(ops)<=2 and op=='replacement':
                    value=secrets.token_hex(32);save(root/(who+'.replacement'),value)
                elif new and ops[:1]==['initial'] and len(ops)<=2 and op=='enroll':
                    seed=msg['seed'];need(re.fullmatch('[A-Z2-7]{16,128}',seed));save(root/(who+'.totp'),seed);value=io.otp(seed)
                elif new and len(ops)==3 and set(ops)=={'initial','replacement','enroll'} and op=='redeem':
                    save(root/(who+'-redeem.intent'),{'role':who,'site':sitepin,'action':'redeem'})
                    value=io.link(reader,bind['people'][who])
                elif not new and not ops and op=='original': value=read('replacement')
                elif not new and ops==['original'] and op=='otp':value=io.otp(read('totp'))
                elif who!='visitor' and op=='native' and ops[-1:] == (['redeem'] if new else ['otp']): value=read('native')
                else: need(False)
                ops.append(op)
            pipe.send({'value':value})
        else: need(False)
    if first: save(root/'original.json',obs);pin=digest(packed(obs))
    save(root/(phase+'.result.json'),{'phase':phase,'intent':intent,'original':pin,'visits':entered});return checks(root,phase,sitepin)


def worker(phase,root,policy,module,elf,browserpin):
    from contextlib import contextmanager
    admit(REVIEWED[1] if REVIEWED else None,1)  # before namespace, trust, stdin or journal effects
    idp=local('guest_keycloak_browser.py');relay=local('guest_https_relay.py');mail=local('guest_owner_mail.py')
    idp.bind_namespace();relay.admit_browser(elf,browserpin,module)
    @contextmanager
    def browser(bind,cas):
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='p0dt-') as tmp:
            d=Path(tmp);script=HERE/'guest_donetick_driver.cjs'
            with idp.isolated_environment(d) as dbs:
                idp.empty_nss(dbs);trusts=relay.relay_trust(idp,d,bind['origins'],cas);idp.issuer_discovery(trusts['identity'][1])
                with relay.driver(idp,script,module,elf,'untrusted') as pipe:need(pipe.receive(75)=={'untrusted':3})
                for ca,_ in trusts.values():
                    for db in dbs:idp.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
                with relay.driver(idp,script,module,elf,'run') as pipe:yield pipe
    last_step={}
    def otp(seed):
        # Multiple fresh contexts for one person on INSTALL. Never ask the issuer
        # to consume the same seed/time step twice. No retry on failed submit.
        now=time.time();step=int(now//30)
        if now%30>=24 or last_step.get(seed)==step: time.sleep(31-now%30)
        step=int(time.time()//30);need(step>last_step.get(seed,-1));last_step[seed]=step
        return idp.browser_helper().totp(seed,'sha256')
    def link(client,person):return mail._await_link(client,90,lambda raw:mail._verification_link(raw,person['subject'],person['email'],'p0v3-edge'))
    io=SimpleNamespace(browser=browser,inbox=mail._inbox,link=link,otp=otp)
    phase_body(phase,root,policy,sys.stdin.buffer.read(16385),REVIEWED[1],io)

if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==7);worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6])
    except BaseException: sys.exit(1)
