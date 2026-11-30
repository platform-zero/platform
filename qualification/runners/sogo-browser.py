#!/usr/bin/python3
"""SOGo original user browser recovery: DAV, keyboard, draft, attachment and denial."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import argparse
import hashlib
import importlib.util
import json
from functools import lru_cache
from pathlib import Path
import runpy

HELPER_SHA256 = '1cd9ab4c56c178dbed68f7d50540f860e774c59651f28cc1e376d414f0354561'
SOGO_SHA256 = 'be53be8bcc634f3b79b5df4c9e837598167c93a0a363e4460c69e707f08ff9f0'
NATIVE_SHA256 = 'fcd570c9495832a26eeb5629c5e13f5f6aac67dccdf69929b24f924fd29b8ab2'
SELF = Path(__file__).resolve()


@lru_cache(maxsize=1)
def legacy_modules():
    # The isolated appliance adapter does not import or borrow the C1 client.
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
    return common, sogo_qualified, feature


def execute_appliance_browser(binding, *args):
    if binding['case'] != 'sogo--workflow--web--browser':
        raise ValueError('Foreign SOGo appliance case')
    return runpy.run_path(str(SELF.with_name('appliance_keycloak_case.py')))['execute'](binding,*args)

ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def execute(request):
    common, sogo_qualified, feature = legacy_modules()
    invocation, context, phase, root = common.case(request, 'sogo')
    common.need(request['url'] == 'https://groupware.datamancy.net/' and
                set(invocation['requiredAssertions']) == ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))
    original = json.loads(common.private(context['originalSogoOracleFile']))
    source_browser = json.loads(common.private(context['originalSogoBrowserProofFile']))
    sogo_qualified.check_saved_draft(source_browser)
    common.need(source_browser['phase'] == 'INSTALL' and source_browser['keyboardCompose'] is True and
                source_browser['nonce'] == original['nonce'] and
                source_browser['draftIdSha256'] == original['browserDraftIdSha256'] and
                source_browser['originalAttachmentSha256'] == original['originalAttachmentSha256'] and
                (request['sourceOracle'] is not None) == (phase == 'RESTORE') and
                (phase != 'RESTORE' or request['sourceOracle'] == original))
    if phase == 'RESTORE':
        feature.stopped_source(context, original)
        isolation = json.loads(common.private(context['sourceIsolationReceiptFile']))
        common.need(all(isolation[key] == original[key] for key in
                        ('sourceGenerationId', 'sourceDeployment', 'sourceRecipeSha256', 'groupwareContainerId')) and
                    isolation['targetGenerationId'] == invocation['binding']['generationId'] != original['sourceGenerationId'] and
                    isolation['sourceStoppedProofSha256'] == context['sourceStoppedProofSha256'])
    identity = feature.observed_client(dict(context, phase=phase, artifactDirectory=str(root),
        invocationId=invocation['invocationId']), invocation['binding']['generationId'])
    if phase == 'INSTALL':
        common.need(all(identity[key] == original[key] for key in
                        ('sourceGenerationId', 'sourceDeployment', 'sourceRecipeSha256', 'groupwareContainerId')))
    else:
        common.need(identity['sourceDeployment'] != original['sourceDeployment'] and
                    identity['groupwareContainerId'] != original['groupwareContainerId'])
    # WEB is ALWAYS a second, genuine READ-ONLY browser session. Native INSTALL owns
    # the once-only draft creation and protected source proof.
    browser, artifacts = sogo_qualified.observe(context, identity, 'RESTORE', root,
        original['nonce'], original['day'], original_draft=source_browser['draftId'])
    common.need(browser['draftIdSha256'] == original['browserDraftIdSha256'] and
                browser['originalAttachmentSha256'] == original['originalAttachmentSha256'])
    result_file = root / 'sogo-browser-original.json'
    artifacts[result_file.name] = common.save(result_file, {'casePhase': phase,
        'originalDraftIdSha256': browser['draftIdSha256'], 'originalAttachmentSha256':
            browser['originalAttachmentSha256'], 'foreignDavDenied': browser['foreignDavDenied'],
            'foreignMailboxDenied': browser['foreignMailboxDenied']})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': artifacts, 'oracle': original}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    common, _, _ = legacy_modules()
    common.save(args.result, execute(json.loads(common.private(args.request))))


if __name__ == '__main__':
    main()
