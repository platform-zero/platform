#!/usr/bin/python3
"""Native Huly web client: once-only workspace/issue, original permalink and outsider denial.

Source writes persist durable exclusive intent immediately before UI submission. Unknown
acknowledgements abort without a retry; RESTORE is read-only against original IDs.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit

_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_a08)


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'workspaceName', 'workspaceId',
        'workspaceUrl', 'issueTitle', 'issueDescription', 'readerMarker', 'issuePermalink', 'owner', 'reader', 'outsider'},
        'Foreign original Huly workspace/issue oracle')
    _a08.require(re.fullmatch(r'p0v3-[a-f0-9]{24}', oracle['workspaceName']) and
        re.fullmatch(r'Private issue [a-f0-9]{24}', oracle['issueTitle']) and
        re.fullmatch(r'Synthetic native Huly description [a-f0-9]{24}', oracle['issueDescription']) and
        re.fullmatch(r'Reader collaboration [a-f0-9]{24}', oracle['readerMarker']) and
        re.fullmatch(r'[a-zA-Z0-9_-]{2,100}', oracle['workspaceUrl']) and
        re.fullmatch(r'[a-zA-Z0-9_-]{8,128}', oracle['workspaceId']) and
        len({oracle['owner'], oracle['reader'], oracle['outsider']}) == 3 and
        all(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', oracle[role])
            for role in ('owner', 'reader', 'outsider')), 'Huly native source identity mismatch')
    link = urlsplit(oracle['issuePermalink'])
    _a08.require(link.scheme == 'https' and link.hostname == 'work.datamancy.net' and
        link.port is None and not link.username and not link.password and not link.query and
        not link.fragment and link.path.startswith('/workbench/' + oracle['workspaceUrl'] + '/tracker/'),
        'Original issue URL escaped approved Huly workspace')


def login(page, origin, identity):
    page.goto(origin, wait_until='domcontentloaded', timeout=30000)
    page.locator('input[type=text]').fill(identity['email'], timeout=15000)
    page.locator('input[type=password]').fill(identity['password'], timeout=15000)
    page.get_by_role('button', name='Log In', exact=True).click(timeout=15000)
    page.get_by_text('Select workspace', exact=True).wait_for(timeout=40000)


def workspace(page, origin, oracle):
    page.goto(origin + 'workbench/' + quote(oracle['workspaceUrl'], safe=''),
              wait_until='domcontentloaded', timeout=40000)
    page.wait_for_url(re.compile('^https://work\\.datamancy\\.net/workbench/' +
                                 re.escape(oracle['workspaceUrl']) + r'(?:/|$)'), timeout=240000)
    page.get_by_text(re.compile(r'My work|Planner|Tracker|Documents')).first.wait_for(timeout=240000)


def native_denial(page, origin, oracle, outsider):
    # The actual logged-in outsider account RPC must reject selection of this source workspace.
    args = {'workspaceUrl': oracle['workspaceUrl'], 'email': outsider['email'], 'password': outsider['password']}
    result = page.evaluate('''async ({workspaceUrl,email,password}) => {
        const login = await fetch('/_accounts',{method:'POST',headers:{'Content-Type':'application/json'},
            body:JSON.stringify({id:1,method:'login',params:{email,password}})});
        if (login.status!==200) return {status:login.status,body:{}};
        const identity=await login.json(); if (!identity.result?.token) return {status:login.status,body:identity};
        const response=await fetch('/_accounts',{method:'POST',headers:{'Content-Type':'application/json',
            Authorization:'Bearer '+identity.result.token},body:JSON.stringify({id:1,method:'selectWorkspace',
            params:{workspaceUrl,kind:'external'}})});
        return {status:response.status,body:await response.json()};
    }''', args)
    _a08.require(result['status'] == 200 and result['body'].get('error', {}).get('code', '').endswith(':Forbidden') and
        oracle['workspaceName'] not in page.locator('body').inner_text(),
        'Outsider gained original Huly workspace membership')


def execute(request, browser_factory=None):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Huly browser request')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'huly' and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE'), 'Foreign Huly browser journey')
    expected = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected and
        request['url'] == request['context']['origin'] == 'https://work.datamancy.net/',
        'Huly browser site/assertion contract changed')
    context = request['context']; origin = request['url']
    credentials = _a08.read_json(context['hulyAccountFile'])
    _a08.require(set(credentials) == {'owner', 'reader', 'outsider'} and
        all(set(entry) == {'email', 'password'} and re.fullmatch(r'[a-f0-9]{64}', entry['password'])
            for entry in credentials.values()), 'Source Huly accounts not sealed')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; validate(oracle)
        receipt = _a08.startup(request, oracle,
            {'huly-database-init', 'huly-elastic-config-init', 'huly-elastic-users',
             'huly-account-bootstrap', 'huly-redpanda-acl'})
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Huly browser was not bound to isolated native import')
    else:
        _a08.require(request['sourceOracle'] is None, 'Huly install inherited foreign source oracle')
        nonce = secrets.token_hex(12)
        oracle = {'workspaceName': 'p0v3-' + nonce, 'workspaceId': '', 'workspaceUrl': '',
                  'issueTitle': 'Private issue ' + nonce,
                  'issueDescription': 'Synthetic native Huly description ' + nonce,
                  'readerMarker': 'Reader collaboration ' + nonce,
                  'issuePermalink': '', 'owner': credentials['owner']['email'],
                  'reader': credentials['reader']['email'], 'outsider': credentials['outsider']['email']}
    executable, arguments = _a08.browser_args(context, origin, phase)
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable,
                            headless=True, args=arguments)
    attempts = {'createWorkspace': 0, 'createIssue': 0}
    try:
        browser = browser_factory()
        owner = browser.new_context(ignore_https_errors=False, service_workers='block')
        page = owner.new_page(); _a08.restrict_browser(page, {'work.datamancy.net'})
        def guard(route):
            if phase == 'RESTORE' and route.request.method != 'GET' and route.request.method != 'HEAD':
                data = route.request.post_data or ''
                if any(item in data for item in ('createWorkspace', 'createIssue', 'createInvitation')):
                    route.abort(); raise _a08.A08Refused('Restored Huly cannot recreate source workspace, issue or members')
            if (route.request.url.endswith('/_accounts') and route.request.method == 'POST' and
                    'createWorkspace' in (route.request.post_data or '')):
                attempts['createWorkspace'] += 1
                if attempts['createWorkspace'] != 1: route.abort(); return
            # Let the earlier exact-origin policy run: continue_ here bypassed
            # that route handler and could admit a foreign browser request.
            route.fallback()
        page.route('**/*', guard)
        login(page, origin, credentials['owner'])
        if phase == 'INSTALL':
            page.get_by_role('button', name='Create workspace', exact=True).click(timeout=15000)
            page.locator('input[type=text]').fill(oracle['workspaceName'])
            example = page.locator('input[type=checkbox]')
            if example.is_checked():
                page.get_by_text('Create sample projects and demo content', exact=True).click()
            _a08.require(not example.is_checked(), 'Native Huly demo bootstrap must not masquerade as original state')
            _a08.artifact(request['artifactDirectory'], 'huly-workspace-intent.json',
                _a08.encoded({'workspaceName': oracle['workspaceName'], 'sourceInvocation': invocation['invocationId']}))
            with page.expect_response(lambda response: '/_accounts' in response.url and
                    'createWorkspace' in (response.request.post_data or ''), timeout=30000) as operation:
                page.get_by_role('button', name='Create workspace', exact=True).click(timeout=15000)
            response = operation.value
            _a08.require(response.status == 200 and attempts['createWorkspace'] == 1,
                'Native Huly create outcome uncertain; never replay')
            payload = response.json()
            _a08.require('error' not in payload and isinstance(payload.get('result'), dict),
                'Huly original workspace not acknowledged')
            oracle['workspaceId'] = payload['result']['workspace']
            oracle['workspaceUrl'] = payload['result']['workspaceUrl']
        workspace(page, origin, oracle)
        if phase == 'INSTALL':
            page.get_by_role('button', name='New issue', exact=True).click(timeout=15000)
            page.get_by_placeholder('Issue title').fill(oracle['issueTitle'])
            page.locator('[contenteditable=true]').click()
            page.keyboard.type(oracle['issueDescription'])
            _a08.artifact(request['artifactDirectory'], 'huly-issue-intent.json',
                _a08.encoded({'originalWorkspaceId': oracle['workspaceId'], 'title': oracle['issueTitle'],
                              'description': oracle['issueDescription']}))
            page.get_by_role('button', name='Create issue', exact=True).click(timeout=15000)
            page.get_by_role('button', name='Create issue', exact=True).wait_for(state='hidden', timeout=30000)
            url = page.get_by_role('link', name=oracle['issueTitle'], exact=True).first.get_attribute('href')
            _a08.require(isinstance(url, str), 'Original Huly issue permalink not acknowledged')
            oracle['issuePermalink'] = origin.rstrip('/') + url if url.startswith('/') else url
            validate(oracle)
        page.goto(oracle['issuePermalink'], wait_until='domcontentloaded', timeout=45000)
        page.get_by_text(oracle['issueDescription'], exact=True).first.wait_for(timeout=30000)
        if phase == 'INSTALL':
            # A second real Huly account must JOIN the original workspace before
            # editing the original issue; search alone is not collaboration proof.
            page.get_by_role('button', name=re.compile(r'invite', re.I)).first.click(timeout=15000)
            page.get_by_role('textbox', name=re.compile(r'email', re.I)).fill(credentials['reader']['email'])
            _a08.artifact(request['artifactDirectory'], 'huly-reader-invitation-intent.json',
                _a08.encoded({'originalWorkspaceId': oracle['workspaceId'],
                              'invitee': oracle['reader']}))
            page.get_by_role('button', name=re.compile(r'^(?:invite|send invitation)$', re.I)).last.click(timeout=15000)
            collaborator = browser.new_context(ignore_https_errors=False, service_workers='block')
            reader = collaborator.new_page(); _a08.restrict_browser(reader, {'work.datamancy.net'})
            login(reader, origin, credentials['reader'])
            workspace(reader, origin, oracle)
            reader.goto(oracle['issuePermalink'], wait_until='domcontentloaded', timeout=45000)
            reader.get_by_text(oracle['issueDescription'], exact=True).first.click(timeout=15000)
            richtext = reader.locator('[contenteditable=true]').first
            richtext.fill(oracle['issueDescription'] + '\n' + oracle['readerMarker'])
            _a08.artifact(request['artifactDirectory'], 'huly-reader-edit-intent.json',
                _a08.encoded({'originalWorkspaceId': oracle['workspaceId'],
                              'originalIssueUrl': oracle['issuePermalink'],
                              'readerMarker': oracle['readerMarker']}))
            reader.get_by_role('button', name=re.compile(r'^save$', re.I)).click(timeout=15000)
        page.goto(oracle['issuePermalink'], wait_until='domcontentloaded', timeout=45000)
        page.get_by_text(oracle['issueDescription'], exact=True).first.wait_for(timeout=30000)
        page.get_by_text(oracle['readerMarker'], exact=True).first.wait_for(timeout=30000)
        _a08.require(oracle['issueTitle'] in page.locator('body').inner_text(),
            'Native issue title and second-member collaborative description not restored')
        screenshot = _a08.artifact(request['artifactDirectory'], 'huly-browser.png', page.screenshot())
        foreign = browser.new_context(ignore_https_errors=False, service_workers='block')
        denied = foreign.new_page(); _a08.restrict_browser(denied, {'work.datamancy.net'})
        login(denied, origin, credentials['outsider'])
        # Native account RPC is executed from the official, separately authenticated
        # outsider browser. The password is an ephemeral function argument, never a global.
        native_denial(denied, origin, oracle, credentials['outsider'])
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    validate(oracle)
    proof = {'workspaceId': oracle['workspaceId'], 'permalink': oracle['issuePermalink'],
             'originalIssueDescriptionSha256': _a08.sha(oracle['issueDescription'].encode()),
             'secondMemberMarkerSha256': _a08.sha(oracle['readerMarker'].encode()), 'phase': phase,
             'noWorkspaceReplay': phase == 'RESTORE' or attempts['createWorkspace'] == 1}
    artifact = _a08.artifact(request['artifactDirectory'], 'huly-browser-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'huly-browser.png': screenshot, 'huly-browser-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        result = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(result))
    except Exception:
        raise SystemExit('Original Huly issue/workspace uncertain; preserve intents, no retry') from None


if __name__ == '__main__':
    main()
