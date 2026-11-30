#!/usr/bin/env python3
"""Selected r9 Element Web adapter (not an appliance execution path)."""
import argparse
import hashlib
import json
import runpy
import sys
from pathlib import Path
if not __debug__:
    raise SystemExit('Optimized Python is not admitted')
helper = Path(__file__).with_name('matrix_qualified.py')
if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != '4f30d48e674d89c5323c283d63e389970d0feca03a1c3a661299bda06bbfead0':
    raise SystemExit('Matrix adapter dependency changed')
_matrix = runpy.run_path(str(helper))  # -I intentionally omits the script directory from sys.path
HASH, canonical_execute, check, private_file = (_matrix[k] for k in ('HASH','canonical_execute','check','private_file'))


def check_restore_oracle(source):
    """Reject inconsistent INSTALL references without opening any credential store."""
    feature = source['feature']
    check(feature['sender'] == '@owner:matrix.datamancy.net' and
          feature['algorithm'] == 'm.megolm.v1.aes-sha2')
    for positive, denied in [('room', 'forbiddenRoomId'), ('event', 'forbiddenEventId')]:
        check(all(isinstance(feature[k], str) and feature[k] for k in (positive, denied)) and
              feature[positive] != feature[denied])
    check(all(HASH.fullmatch(source[k]) for k in ('credentialCustodySha256',
              'ownerRecoveryKeySha256', 'readerRecoveryKeySha256')) and
          source['ownerRecoveryKeySha256'] != source['readerRecoveryKeySha256'])


def execute(request, result):
    invocation, context = request['invocation'], request['context']
    check(tuple(invocation[k] for k in ('serviceId', 'journey', 'surface', 'variant')) ==
          ('element', 'workflow', 'WEB', 'BROWSER') and
          context.get('canonicalRecipe') == 'canonical-shared-core-v3' and
          context.get('executionMode') == 'QCLIENT_RUNNER' and
          request['url'] == 'https://chat.datamancy.net/')
    if invocation['binding']['phase'] == 'RESTORE':
        check_restore_oracle(request['sourceOracle'])
    canonical_execute(request, result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        execute(json.loads(private_file(args.request).read_bytes()), Path(args.result))
    except Exception as error:
        raise SystemExit('Element browser adapter failed: ' + type(error).__name__) from None


def execute_appliance_browser(*args):
    check(args[0]['case']=='element--workflow--web--browser')
    return runpy.run_path(str(helper.with_name('appliance_keycloak_case.py')))['execute'](*args)


if __name__ == '__main__':
    if sys.argv[1:2] in (['install'],['reboot'],['restore']):
        try:
            check(sys.flags.isolated and len(sys.argv)==7)
            runpy.run_path(str(helper.with_name('guest_element_host.py')))['entry'](sys.argv[1:])
        except BaseException:
            raise SystemExit('Element appliance worker stopped; no replay') from None
    else:
        main()
