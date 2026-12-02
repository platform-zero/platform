#!/usr/bin/env python3
"""Index a stopped Keycloak or SearXNG browser case; never reads disk, archive or key files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

SUITE = Path(__file__).resolve().parents[1]
HEX = re.compile(r'[a-f0-9]{64}')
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
    return json.loads(data), sha(data)


def index(root, image_pin):
    require(root.is_absolute() and root.resolve(strict=True) == root and HEX.fullmatch(image_pin),
            'noncanonical case or invalid expected image digest')
    st = root.stat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700 and
            not os.path.lexists(root / 'stopped.json'), 'not a completed owner-only case')
    case, case_pin = receipt(root, 'case-intent.json')
    key = case['case']; service = key.split('--', 1)[0]
    require(service in ('keycloak', 'searxng') and key == service + '--workflow--web--browser' and
            case['mode'] == 'scoped-appliance-browser' and case['imageSha256'] == image_pin and
            case['recoveryKeyProvisioning'] == 'first-start-v1', 'foreign case or recovery version')
    manifest = (SUITE / 'cases/manifest.json').read_bytes()
    doc = json.loads(manifest)
    row, = (r for r in doc['cases'] if (r['serviceId'],r['journey'],r['surface'],r['variant']) ==
            (service,'workflow','WEB','BROWSER'))
    require(case['manifestSha256']==sha(manifest), 'manifest differs from the case')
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
    require(site['policySha256']==case['policySha256'], 'original site policy differs')
    search = service=='searxng'
    if search:
        _, source_oracle = receipt(root,'vm/searxng/source-oracle.json')
        _, private_mail = receipt(root,'vm/keycloak/owner-mail.result.json')
    install = None
    seen_witnesses = set()
    report = {}
    for n,(phase, short, name) in enumerate(PHASES):
        intent,intent_pin = receipt(root,phase+'-intent.json')
        result,result_pin = receipt(root,name)
        _, witness = receipt(root,f'vm/keycloak/{phase}.result.json')
        facts, facts_pin = receipt(root,f'vm/{phase}/verified.json')
        require(intent['phase']==phase and intent['caseIntentSha256']==case_pin and intent['recoveryBindingSha256']==public_pin and
                intent['invocationId']==case['invocationId']==result['invocationId'] and result['case']==key and
                result['phaseIntentSha256']==intent_pin and result['siteOracleSha256']==site_pin and
                result['strictUiWitnessSha256']==witness and witness not in seen_witnesses, 'unlinked phase')
        seen_witnesses.add(witness)
        require(facts['phase']==phase and facts['policyInjected'] is (n == 0) and
                all(facts[k] is True for k in ('namedBrowserWitness','identityMatched','keycloakAccountUiWitness',
                                              'nativeInitializersSettled','cleanShutdown','offlineFsck')),
                'missing phase checks')
        if search:
            _, search_witness = receipt(root,f'vm/searxng/{short}.result.json')
            require(result['searchUiWitnessSha256']==search_witness and result['originalSearchOracleSha256']==source_oracle and
                    result['originalPrivateDeliverySha256']==private_mail and facts['searxngGroupRouteWitness'] is True,
                    'search or delivery witness differs')
        if n:
            require(intent['installResultSha256']==install, 'recovery lost its original INSTALL link')
        if phase=='restore':
            require(result['phase']=='RESTORE' and result['sourceInstallSha256']==install and HEX.fullmatch(result['stoppedSourceSha256']) and
                    facts['independentAuthenticatedByteExactRestore'] is True and facts['sourceAndRootUnchanged'] is True and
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
            'independentDiskAndImageReviewRequired':True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',type=Path); parser.add_argument('expected_image_sha256')
    args = parser.parse_args()
    try:
        out = index(args.case,args.expected_image_sha256)
    except (OSError,TypeError,KeyError,ValueError):
        sys.exit('Receipt index refused; missing, changed or unlinked evidence.')
    print(json.dumps(out,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
