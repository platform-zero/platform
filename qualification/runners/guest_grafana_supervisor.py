"""Fixed target of the v2 private transport. Only reads its bounded personal frame on stdin."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PHASES = ('install','reboot','restore')
CASE = 'grafana--workflow--web--browser'
POLICY_FILE = 'grafana-policy.original'
ROLES = ('maintainer','viewer')
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[a-zA-Z0-9+/=]{1,76}\n){1,100}-----END CERTIFICATE-----\n'
HEX = rb'[0-9a-f]{64}'
UUID = rb'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'

def need(ok):
    if not ok: raise ValueError('Grafana supervisor refused')

def sha(b): return hashlib.sha256(b).hexdigest()
def raw(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def pinned(s): return isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s)
def module(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))

def private(p):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600 and
            st.st_uid==os.getuid() and st.st_nlink==1 and 0<st.st_size<=65536); b=f.read(65537);need(len(b)==st.st_size);return b

def save(p,obj):
    b=raw(obj)
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(b);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    return sha(b)

def unpack(frame,phase,policy,release,original_policy):
    first=phase=='install';need(phase in PHASES and pinned(policy) and pinned(release) and len(frame)<=16384)
    need(type(original_policy) is bytes and sha(original_policy)==policy)
    login_by_role=module('guest_grafana_policy.py').actors(original_policy)
    lines=frame.splitlines(keepends=True)
    def take(rx):
        need(lines);b=lines.pop(0);need(re.fullmatch(rx+b'\n',b));return b[:-1].decode('ascii')
    site=take(UUID);need(take(HEX)==policy);leaves=[take(HEX) for _ in range(3)]
    subjects=[take(UUID) for _ in ROLES];at=int(take(rb'[1-9][0-9]{9}'));need(at%60==0)
    stamp=rb'[1-9][0-9]{9}(?:\.[0-9]{1,9})?';sample={'at':at,'value':take(stamp),'scrape':take(stamp)}
    from decimal import Decimal
    need(Decimal(sample['value']) <= Decimal(sample['scrape']) <= at and at-Decimal(sample['scrape']) <= 60)
    actors={}; native={}
    for r,sub in zip(ROLES,subjects):
        login=take(rb'[a-z][a-z0-9]{2,23}');need(login==login_by_role[r]);uid,org=(int(take(rb'[1-9][0-9]{0,12}')) for _ in range(2));pwd=take(HEX)
        actors[r]=dict(login=login,email=login+'@p0.home.arpa',subject=sub,nativeId=uid,orgId=org,nativePasswordSha256=pwd)
        if first:
            native[r]=take(HEX);need(sha(native[r].encode())==pwd)
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')('+HEX+b')\n('+CERT+b')'+(b'((?:'+HEX+b'\n){4})' if first else b''), b''.join(lines));need(m)
    cas={'identity':m[1],'caddy':m[2]}; eps={h:{'authority':name,'caSha256':sha(cas[name]),'leafDerSha256':leaf} for h,name,leaf in zip(
        ('auth.p0.home.arpa','keycloak-auth.p0.home.arpa','grafana.p0.home.arpa'),('identity','caddy','caddy'),leaves)}
    mail=dict(mailLeafSha256=m[3].decode(),mailCASha256=sha(m[4]));initial=None
    if first:
        vals=m[5].decode().splitlines();need(len(set(vals+list(native.values())))==6)
        initial=dict(mail,mailCA=m[4],people={r:dict(temporary=vals[i*2],mailPassword=vals[i*2+1]) for i,r in enumerate(ROLES)})
    projection=dict(choice='fresh-private-grafana-roster-v1',site=site,actors=actors,policySha256=policy,bundleSha256=release,endpoints=eps,mail=mail)
    return projection,sample,cas,native,initial

def install_actions(root,binding):
    anchor=sha(private(root/'grafana-install-host.intent'))
    native=json.loads(private(root/'native.private'));need(set(native)==set(ROLES))
    pins=[]
    for r in ROLES:
        need(pinned(native[r]));pins.append(sha(native[r].encode()))
        need(private(root/f'grafana-enroll-{r}.intent')==f'p0-grafana-install-v1\nenroll-{r}\n{binding}\n'.encode())
        for action in ('temporary-password','change-password','enroll-totp','redeem-mail'):
            need(private(root/f'grafana-{r}-{action}.intent')==raw(dict(role=r,action=action,anchor=anchor)))
    create=private(root/'grafana-api-seed-dashboard.intent');need(re.fullmatch(rb'p0-grafana-install-v1\napi-seed-dashboard\n[0-9a-f]{64}\n',create))
    return sha(raw([anchor,*pins,sha(create)]))

def checks(root,phase,sitepin):
    need(phase in PHASES);projection=private(root.parent/'site-custody.json');need(sha(projection)==sitepin)
    a=json.loads(projection);host=module('guest_grafana_host.py');b=host.actor_binding(a['site'],a['actors']);blob=private(root/'grafana-source.private');source=sha(blob);held=json.loads(blob)
    original=private(root.parent/POLICY_FILE)
    need(sha(original)==a['policySha256'] and module('guest_grafana_policy.py').actors(original)==
         {r:a['actors'][r]['login'] for r in ROLES})
    native=json.loads(private(root/'native.private'))
    need(set(native)==set(ROLES) and all(pinned(native[r]) and sha(native[r].encode())==a['actors'][r]['nativePasswordSha256'] for r in ROLES))
    need(held['projectionSha256']==sitepin and held['binding']==held['oracle']['binding']==b);host.check_oracle(held['oracle'],b)
    for r in ROLES:
        data={k:json.loads(private(root/f'grafana-{r}-{k}.private')) for k in ('password','seed')}
        need(host.pin(data)==held['credentialPins'][r] and sha(data['password'].encode())==held['oracle']['issuerPins'][r])
    previous=None
    for p in PHASES[:PHASES.index(phase)+1]:
        intent={'binding':b,'projectionSha256':sitepin,'original':None if p=='install' else source,'phase':p}
        need(private(root/f'grafana-{p}-host.intent')==raw(intent)); proof=private(root/f'{p}.checked.json');need(proof==raw(dict(phase=p,previous=previous,site=sitepin,source=source,intent=sha(raw(intent)),actions=install_actions(root,b))));previous=sha(proof)
    return source,previous

def checked_handoff(root, phase, policy, release, source, previous, frame):
    """Verify the personal frame and settled original before any worker I/O."""
    projection,sample,cas,native,initial=unpack(frame,phase,policy,release,private(root.parent/POLICY_FILE))
    sitefile=root.parent/'site-custody.json'
    module('guest_grafana_host.py').actor_binding(projection['site'],projection['actors'])
    if phase=='install':
        need((source,previous)==('-','-') and not os.path.lexists(root) and not os.path.lexists(sitefile))
    else:
        need(not any(os.path.lexists(root/name) for name in (f'grafana-{phase}-host.intent',f'{phase}.checked.json')))
        need(pinned(source) and pinned(previous) and private(sitefile)==raw(projection) and
             checks(root,PHASES[PHASES.index(phase)-1],sha(raw(projection)))==(source,previous))
        held=json.loads(private(root/'grafana-source.private'))
        need(sample==held['oracle']['history'] and not native and initial is None)
    return projection,sample,cas,native,initial


def recovery_inputs(case, work):
    """Recheck host custody against this case's earlier receipts, not guest self-attestation."""
    need(case.binding['case']==CASE and case.index in (1,2) and work==case.root/'vm')
    case.unchanged()
    root=work/'grafana'; projection=private(work/'site-custody.json'); sitepin=sha(projection)
    profile=json.loads(projection)
    need(sitepin==case.original and profile['policySha256']==case.binding['policySha256'] and
         profile['bundleSha256']==case.image_sha)
    previous=None
    for label, phase, intent, name in (
        ('INSTALL','install','first-use-intent.json','install-result.json'),
        ('reboot','reboot','reboot-intent.json','reboot-check.json'),
    )[:case.index]:
        original,witness=checks(root,phase,sitepin)
        receipt=private(case.root/name); need(sha(receipt)==case.records.get(name))
        data=json.loads(receipt)
        need(data['case']==CASE and data['invocationId']==case.id and data['phase']==label and
             data['phaseIntentSha256']==case.records[intent] and data['siteOracleSha256']==sitepin and
             data['originalGrafanaLocalHistorySha256']==original and data['strictUiWitnessSha256']==witness and
             (previous is None or previous[0]==original))
        previous=original,witness
    return previous


def worker(phase,root,policy,release,pw,elf,elfpin,source,previous,frame):
    need(root.is_absolute() and root.resolve()==root and root.name=='grafana' and root.parent.stat().st_uid==os.getuid() and stat.S_IMODE(root.parent.stat().st_mode)==0o700 and pinned(elfpin))
    projection,sample,cas,native,initial=checked_handoff(root,phase,policy,release,source,previous,frame)
    sitepin=sha(raw(projection));sitefile=root.parent/'site-custody.json'
    host=module('guest_grafana_host.py')
    if phase=='install':
        root.mkdir(mode=0o700);save(sitefile,projection);save(root/'native.private',native);source=previous=None
    else:
        native=json.loads(private(root/'native.private'))
    result=host.guest_phase(identity=module('guest_keycloak_browser.py'),relay=module('guest_https_relay.py'),mail=module('guest_owner_mail.py'),projection=projection,projection_pin=sitepin,authorities=cas,module=pw,elf=elf,elf_sha=elfpin,phase=phase,root=root,native=native,predecessor=sample,initial=initial,source_pin=source)
    need(pinned(result) and (source is None or result==source));intent=sha(private(root/f'grafana-{phase}-host.intent'));save(root/f'{phase}.checked.json',dict(phase=phase,previous=previous,site=sitepin,source=result,intent=intent,actions=install_actions(root,host.actor_binding(projection['site'],projection['actors']))));checks(root,phase,sitepin)

def main(args):
    need(sys.flags.isolated and len(args)==9);phase,root,policy,release,pw,elf,elfpin,source,previous=args
    worker(phase,Path(root),policy,release,Path(pw),Path(elf),elfpin,source,previous,sys.stdin.buffer.read(16385))

if __name__=='__main__':
    try:main(sys.argv[1:])
    except Exception:sys.exit('Grafana phase uncertain; do not replay')
