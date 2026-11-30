"""v2 isolated child, after the original Keycloak predecessor. No standalone fixture."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time

s=runpy.run_path(str(Path(__file__).with_name('guest_searxng.py'))); relay=s['relay']; need=relay.need
HOSTS={'auth.p0.home.arpa':'identity','keycloak-auth.p0.home.arpa':'caddy','qbittorrent.p0.home.arpa':'caddy'}


def exercise(root,phase,browser,module,sha,identity):
    need(phase in ('first-use','reboot','restore') and root.name=='vm' and Path.cwd()==root/phase)
    identity.bind_namespace(); relay.admit_browser(browser,sha,module)
    helper=identity.browser_helper()
    with identity.fixture(root.parent) as case, identity.fixture(root/'keycloak') as owner, identity.fixture(root/'qbittorrent') as fd:
        site,ica=identity.site_inputs(owner); _,password,seed=s['original_owner'](identity,owner,site,enrolled=True)
        raw=identity.private(case,'qbt-'+phase+'-ui-input.json'); ui=identity.read_json(raw)
        p=identity.read_json(identity.private(fd,'relay-origins.json'))
        need(ui['phase']==phase and ui['owner']=={'subject':site['subject'],'login':site['ownerLogin']} and p['subject']==site['subject'] and
             ui['siteId']==p['siteId'] and set(p['endpoints'])==set(HOSTS) and all(p['endpoints'][k]['authority']==v for k,v in HOSTS.items()))
        intent=identity.read_json(identity.private(case,'qbt-'+phase+'-app-login-intent.json'))
        need(intent['phaseIntentSha256']==ui['phaseIntentSha256'] and intent['infoHash']==ui['original']['infoHash'] and intent['previousSha256']==ui['sourceFence'])
        authorities={'identity':ica,'caddy':identity.private(fd,'caddy-ca.pem')}; identity.absent(case,'vm/'+phase+'/qbt-ui.json')
        with tempfile.TemporaryDirectory(prefix='p0-qbt-',dir='/tmp') as tmp, identity.isolated_environment(Path(tmp)) as dbs:
            trusts=relay.relay_trust(identity,Path(tmp),p['endpoints'],authorities); identity.issuer_discovery(trusts['identity'][1]); identity.empty_nss(dbs)
            for path,_ in trusts.values():
                for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',path.stem,'-t','C,,','-i',path)
            s['wait_new_totp_step']()
            with relay.driver(identity,Path(__file__).with_name('qbittorrent_driver.cjs'),module,browser,'journey') as pipe:
                pipe.send(dict(original=ui['original'],owner=ui['owner'],password=password)); need(pipe.receive(timeout=75)=={'need':'otp'})
                if time.time()%30>=24: s['wait_new_totp_step']()
                pipe.send({'otp':helper.totp(seed,'sha256')}); need(pipe.receive(timeout=75)=={'need':'intent'})
                # Spend just once, after the gateway identity and local 403. A crashed
                # child cannot re-use the host's durable permission to submit again.
                with identity.fixture(root/phase) as out:
                    identity.save(helper,root/phase,out,'qbt-local-attempt.json',
                        dict(inputSha256=identity.sha(raw),phaseIntentSha256=ui['phaseIntentSha256']))
                pipe.send({'armed':True})
                need(pipe.receive(timeout=15)=={'need':'local'}); local=identity.read_json(identity.private(case,'vm/qbt-local.json')); pipe.send({'local':local})
                result=pipe.receive(timeout=100); need(set(result)=={'row','progress','denial','gatewayOwner','anonymous'})
        with identity.fixture(root/phase) as out:
            identity.save(helper,root/phase,out,'qbt-ui.json',dict(result,inputSha256=hashlib.sha256(raw).hexdigest()))


if __name__=='__main__':
    try:
        need(__debug__ and len(sys.argv)==7); root,phase,browser,module,sha,identity_sha=sys.argv[1:]
        exercise(Path(root),phase,Path(browser),Path(module),sha,relay.load_identity(Path(__file__).with_name('guest_keycloak_browser.py'),identity_sha))
    except Exception: raise SystemExit('private WebUI witness refused; no replay') from None
