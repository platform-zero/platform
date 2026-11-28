#!/usr/bin/python3
"""SOGo original user browser recovery: DAV, keyboard, draft, attachment and denial."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HELPER_SHA256 = '1cd9ab4c56c178dbed68f7d50540f860e774c59651f28cc1e376d414f0354561'
SOGO_SHA256 = 'fe6fe301e0d129485077d4dd42d0c51fb3d19851963be22cfcae8ff0a23f055e'
NATIVE_SHA256 = '61fb99fd0bf40d2a8382c7a6de9f6beab96bf40639a5e29d3be0b24708c5468f'
SELF = Path(__file__).resolve()
for name, pinned in (('mail_social_qualified.py', HELPER_SHA256),
                     ('sogo_qualified.py', SOGO_SHA256), ('sogo-native.py', NATIVE_SHA256)):
    file = SELF.with_name(name)
    if file.is_symlink() or hashlib.sha256(file.read_bytes()).hexdigest() != pinned:
        raise SystemExit('SOGo browser original helper changed')
import mail_social_qualified as common
import sogo_qualified
spec = importlib.util.spec_from_file_location('sogo_native_qualified', SELF.with_name('sogo-native.py'))
feature = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feature)

ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def execute(request):
    invocation, context, phase, root = common.case(request, 'sogo')
    common.need(request['url'] == 'https://groupware.datamancy.net/' and
                set(invocation['requiredAssertions']) == ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))
    original = json.loads(common.private(context['originalSogoOracleFile']))
    source_browser = json.loads(common.private(context['originalSogoBrowserProofFile']))
    common.need(source_browser['phase'] == 'INSTALL' and source_browser['nonce'] == original['nonce'] and
                source_browser['draftIdSha256'] == original['browserDraftIdSha256'] and
                source_browser['originalAttachmentSha256'] == original['originalAttachmentSha256'] and
                (request['sourceOracle'] is not None) == (phase == 'RESTORE') and
                (phase != 'RESTORE' or request['sourceOracle'] == original))
    if phase == 'RESTORE':
        feature.stopped_source(context, original)
        common.need(json.loads(common.private(context['sourceIsolationReceiptFile']))['groupwareContainerId'] ==
                    original['groupwareContainerId'])
    identity = feature.observed_client(dict(context, phase=phase, artifactDirectory=str(root),
        invocationId=invocation['invocationId']), invocation['binding']['generationId'])
    common.need(original['sourceGenerationId'] == (identity['sourceGenerationId'] if phase == 'INSTALL' else
                json.loads(common.private(context['sourceIsolationReceiptFile']))['sourceGenerationId']) and
                (phase == 'RESTORE' or original['sourceRecipeSha256'] == identity['sourceRecipeSha256']) and
                (phase != 'RESTORE' or original['sourceDeployment'] != identity['sourceDeployment']))
    # WEB is ALWAYS a second, genuine READ-ONLY browser session. Native INSTALL owns
    # the once-only draft creation and protected source proof.
    browser, artifacts = sogo_qualified.observe(context, identity, 'RESTORE', root,
        original['nonce'], original['day'], original_draft=source_browser['draftId'])
    common.need(browser['draftIdSha256'] == original['browserDraftIdSha256'] and
                browser['originalAttachmentSha256'] == original['originalAttachmentSha256'])
    result_file = root / 'sogo-browser-original.json'
    artifacts[result_file.name] = common.save(result_file, {'casePhase': phase,
        'originalDraftIdSha256': browser['draftIdSha256'], 'originalAttachmentSha256':
            browser['originalAttachmentSha256'], 'foreignDavDenied': browser['foreignDavDenied']})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': artifacts, 'oracle': original}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    common.save(args.result, execute(json.loads(common.private(args.request))))


if __name__ == '__main__':
    main()
