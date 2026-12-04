#!/usr/bin/env python3
"""Index completed Keycloak, SearXNG or ntfy case receipts; no disk, archive, key or PASS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

HEX = re.compile(r'[a-f0-9]{64}')
NTFY_ROLES = ('subscriber', 'nonsubscriber')
PHASES = (('first-use', 'install', 'install-result.json'),
          ('reboot', 'reboot', 'reboot-check.json'),
          ('restore', 'restore', 'restore-result.json'))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def receipt(root, name):
    path = root / name
    require(path.resolve() == path, 'noncanonical receipt path')
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), 'rb') as stream:
        s = os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1 and
                stat.S_IMODE(s.st_mode) in (0o400, 0o600) and 0 < s.st_size <= 65536,
                'unsafe receipt')
        data = stream.read(65537)
        require(len(data) == s.st_size, 'receipt changed during read')
    def unique(items):
        value = dict(items)
        require(len(value) == len(items), 'duplicate receipt field')
        return value
    return json.loads(data, object_pairs_hook=unique), sha(data)


def ntfy_source(root, site):
    oracle, source_pin = receipt(root, 'vm/ntfy/reader/source-oracle.json')
    publish, publish_pin = receipt(root, 'vm/ntfy/reader/ntfy-publish.intent')
    e = oracle['original']
    require(oracle['case']=='ntfy--workflow--web--browser' and oracle['siteId']==site['site'] and
            oracle['readerRouteSha256']==site['route'] and e['event']=='message' and e['topic']=='webservices-alerts' and
            re.fullmatch(r'[A-Za-z0-9]{12}', e['id']) and re.fullmatch(r'Private handover notice \[ntfy-[a-f0-9]{32}\]', e['message']) and
            type(e['time']) is type(e['expires']) is int and e['time']>0 and e['expires']-e['time']==604800,
            'foreign ntfy source event')
    require(type(publish['schemaVersion']) is int and publish==dict(schemaVersion=1, case=oracle['case'], phase='install',
            operation='POST_ONCE', installIntentSha256=oracle['installIntentSha256'], siteId=site['site'],
            rosterSha256=oracle['rosterSha256'], host='ntfy-native.p0.home.arpa', topic=e['topic'],
            bodySha256=sha(e['message'].encode('ascii'))), 'ntfy publication differs')
    return oracle, source_pin, publish_pin


def packed_sha(value):
    return sha(json.dumps(value, separators=(',', ':')).encode('ascii'))


def ntfy_issuer_links(root, short, lane, intent_pin, site, site_pin):
    # Read issuer receipts only; the protected credential files are never opened.
    actors = site['actors']
    actor_pin = packed_sha([site['site'], *[[role, actors[role]['subject'], actors[role]['login'],
                                           actors[role]['email']] for role in NTFY_ROLES]])
    require(set(lane['issuer']) == set(NTFY_ROLES), 'ntfy issuer roles differ')
    receipt_pins, credential_pins = [], []
    for role in NTFY_ROLES:
        evidence, pin = receipt(root, f'vm/ntfy/{short}-{role}.issuer')
        require(isinstance(evidence, list) and len(evidence) == 5 and
                evidence[:4] == [intent_pin, site_pin, role, actor_pin] and
                HEX.fullmatch(evidence[4]) and lane['issuer'][role] == pin, 'ntfy issuer receipt differs')
        receipt_pins.append(pin)
        credential_pins.append(evidence[4])
    require(len(set(credential_pins)) == len(NTFY_ROLES), 'ntfy issuer credentials not distinct')
    return packed_sha([site_pin, *receipt_pins]), credential_pins


def ntfy_observation(root, short, intent_pin, site, site_pin, oracle, source_pin, install):
    lane, lane_pin = receipt(root,f'vm/ntfy/{short}.result')
    host, _ = receipt(root,f'vm/ntfy/{short}.intent')
    reader, reader_pin = receipt(root,f'vm/ntfy/reader/{short}.intent.json')
    observed, observed_pin = receipt(root,f'vm/ntfy/reader/{short}.witness.json')
    prior = None if install else source_pin
    require(lane['outer']==intent_pin and lane['phase']==short and lane['site']==site_pin and lane['source']==source_pin and
            lane['ui']==observed_pin and host==[short,site_pin,intent_pin,prior] and
            reader['phase']==observed['phase']==short and reader['installOracleSha256']==prior and
            reader['installIntentSha256']==oracle['installIntentSha256'] and reader['siteId']==oracle['siteId'] and
            reader['readerRouteSha256']==oracle['readerRouteSha256'] and observed['intentSha256']==reader_pin and
            observed['observedOracleSha256']==source_pin and observed['subscriber']=='shipped-reader-original-event' and
            observed['nonsubscriber']=='verified-native-person-topic-403' and observed['anonymous']=='empty-edge-401',
            'ntfy witness differs')
    t=observed['observedAt'];e=oracle['original']
    require(type(t) is int and e['time']-60<=t<e['expires'], 'ntfy observation outside original retention')
    roster, credential_pins = ntfy_issuer_links(root, short, lane, intent_pin, site, site_pin)
    if install:
        require(roster == oracle['rosterSha256'], 'ntfy install issuer roster differs')
    return lane_pin, t, credential_pins


def index(root, image_pin, manifest_path):
    require(root.is_absolute() and root.resolve(strict=True) == root and HEX.fullmatch(image_pin),
            'noncanonical case or invalid expected image digest')
    st = root.stat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700 and
            not os.path.lexists(root / 'stopped.json'), 'not a completed owner-only case')
    case, case_pin = receipt(root, 'case-intent.json')
    key = case['case']; service = key.split('--', 1)[0]
    require(service in ('keycloak', 'searxng', 'ntfy') and key == service + '--workflow--web--browser' and
            case['mode'] == 'scoped-appliance-browser' and case['imageSha256'] == image_pin and
            case['recoveryKeyProvisioning'] == 'first-start-v1', 'foreign case or recovery version')
    manifest = manifest_path.read_bytes()
    require(case['manifestSha256']==sha(manifest), 'manifest differs from the case')
    doc = json.loads(manifest)
    row, = (r for r in doc['cases'] if (r['serviceId'],r['journey'],r['surface'],r['variant']) ==
            (service,'workflow','WEB','BROWSER'))
    # The receipt includes the exact source closure pin. A later checkout is not
    # a substitute for the reviewer's matching historical source.
    require(HEX.fullmatch(case['sourceClosureSha256']), 'missing source closure pin')
    public, public_pin = receipt(root, 'recovery-binding.json')
    original, _ = receipt(root, 'vm/recovery-binding.json')
    recipient = original['recipient']
    require(public == {**original,'caseIntentSha256':case_pin} and
            original['schemaVersion']==1 and re.fullmatch(r'age1[0-9a-z]{58}',recipient) and
            original['recipientSha256']==sha(recipient.encode('ascii')), 'recovery binding differs')
    site, site_pin = receipt(root,'vm/site-custody.json')
    ntfy = service=='ntfy'
    require(site['policy' if ntfy else 'policySha256']==case['policySha256'], 'original site policy differs')
    if ntfy:
        # The guest issues its own site-id. The recovery recipient is bound to the
        # filesystem UUID instead. The source oracle and phase intents pin the two
        # chains independently; comparing the UUID strings would reject real sites.
        require(re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', site['site']) and
                re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', original['siteUuid']) and
                HEX.fullmatch(site['route']), 'invalid ntfy site, filesystem UUID or route')
        oracle, source_pin, publish_pin = ntfy_source(root,site)
    search = service=='searxng'
    if search:
        _, source_oracle = receipt(root,'vm/searxng/source-oracle.json')
        _, private_mail = receipt(root,'vm/keycloak/owner-mail.result.json')
    install = None
    seen_witnesses = set()
    report = {}
    last_observed = 0
    original_credentials = None
    for n,(phase, short, name) in enumerate(PHASES):
        intent,intent_pin = receipt(root,phase+'-intent.json')
        result,result_pin = receipt(root,name)
        if ntfy:
            witness, observed, credentials = ntfy_observation(root,short,intent_pin,site,site_pin,oracle,source_pin,n==0)
            require(observed>=last_observed and (n>0 or oracle['installIntentSha256']==intent_pin), 'ntfy original observation order differs')
            last_observed=observed
            if n==0:
                original_credentials = credentials
            else:
                require(credentials == original_credentials, 'ntfy original issuer custody differs')
        else:
            _, witness = receipt(root,f'vm/keycloak/{phase}.result.json')
        facts, facts_pin = receipt(root,f'vm/{phase}/verified.json')
        require(intent['phase']==phase and intent['caseIntentSha256']==case_pin and intent['recoveryBindingSha256']==public_pin and
                intent['invocationId']==case['invocationId']==result['invocationId'] and result['case']==key and
                result['phaseIntentSha256']==intent_pin and result['siteOracleSha256']==site_pin and
                result['strictUiWitnessSha256']==witness and witness not in seen_witnesses, 'unlinked phase')
        seen_witnesses.add(witness)
        checks = ('nativeInitializersSettled','cleanShutdown','offlineFsck')
        if not ntfy:
            checks += ('namedBrowserWitness','identityMatched','keycloakAccountUiWitness')
        require(facts['phase']==phase and facts['policyInjected'] is (n == 0) and
                all(facts[k] is True for k in checks), 'missing phase checks')
        if ntfy:
            require(facts['originalNtfyOracle']==result['originalNtfyOracleSha256']==source_pin, 'ntfy oracle link differs')
        if search:
            _, search_witness = receipt(root,f'vm/searxng/{short}.result.json')
            require(result['searchUiWitnessSha256']==search_witness and result['originalSearchOracleSha256']==source_oracle and
                    result['originalPrivateDeliverySha256']==private_mail and facts['searxngGroupRouteWitness'] is True,
                    'search or delivery witness differs')
        if n:
            require(intent['installResultSha256']==install, 'recovery lost its original INSTALL link')
        if phase=='restore':
            # ntfy's verified.json does not carry the ancillary booleans used
            # by KC/Search. The outer result and private links are indexable;
            # never infer those booleans or dispense with disk/image review.
            require(result['phase']=='RESTORE' and result['sourceInstallSha256']==install and HEX.fullmatch(result['stoppedSourceSha256']) and
                    (ntfy or facts['independentAuthenticatedByteExactRestore'] is True and facts['sourceAndRootUnchanged'] is True) and
                    result['assertions']==dict.fromkeys(row['restoreAssertions'],True), 'missing linked restore checks')
        elif phase=='first-use':
            require(result['phase']=='INSTALL' and result['assertions']==dict.fromkeys(row['assertions'],True), 'missing install assertions')
            install=result_pin
        else:
            require(result['phase']=='reboot', 'missing reboot check')
        report[short]={'intentSha256':intent_pin,'receiptSha256':result_pin,'verificationSha256':facts_pin}
    require(not os.path.lexists(root/'stopped.json'), 'case is stopped')
    return {'kind':'receipt-index-only','case':key,'imageSha256':image_pin,'caseIntentSha256':case_pin,
            'manifestSha256':case['manifestSha256'],'sourceClosureSha256':case['sourceClosureSha256'],
            'recoveryBindingSha256':public_pin,'stoppedSourceSha256':result['stoppedSourceSha256'],'phases':report,
            **({'originalNtfyOracleSha256':source_pin,'originalNtfyPublishIntentSha256':publish_pin} if ntfy else {}),
            'independentDiskAndImageReviewRequired':True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',type=Path); parser.add_argument('expected_image_sha256')
    parser.add_argument('--manifest', required=True, type=Path, help='exact historical manifest named by the case receipt')
    args = parser.parse_args()
    try:
        out = index(args.case,args.expected_image_sha256,args.manifest)
    except (OSError,TypeError,KeyError,ValueError):
        sys.exit('Receipt index refused; missing, changed or unlinked evidence.')
    print(json.dumps(out,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
