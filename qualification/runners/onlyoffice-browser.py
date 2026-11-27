#!/usr/bin/python3
"""Official ONLYOFFICE web editor: two real Seafile users and original DOCX callback readback.

No synthetic editor endpoint/health success. Source creates a bounded DOCX once with a
fsynced intent, edits with owner and separately authorized reader, then revokes reader.
RESTORE opens exactly the original document read-only without replaying any edit.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import io
import json
from pathlib import Path
import re
import secrets
import time
from urllib.parse import quote, urlsplit
import zipfile
import xml.etree.ElementTree as ET


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_seafile = sibling('seafile-native.py')
ORIGIN = 'https://office.datamancy.net/'
FILES = 'https://files.datamancy.net/'


def source_docx():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('[Content_Types].xml',
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>')
        archive.writestr('_rels/.rels',
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>')
        archive.writestr('word/document.xml',
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>Original synthetic private Office document.</w:t></w:r></w:p>'
            '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:body></w:document>')
    return stream.getvalue()


def docx_text(data):
    _a08.require(isinstance(data, bytes) and len(data) <= 10 * 1024 * 1024, 'Native document exceeds budget')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.infolist()
        _a08.require(len(info) in range(1, 500) and sum(item.file_size for item in info) <= 10 * 1024 * 1024 and
                     sum(item.compress_size for item in info) >= 128, 'Office ZIP metadata unsafe')
        content = archive.read('word/document.xml')
        _a08.require(len(content) <= 1024 * 1024, 'Unbounded editor document XML')
        return ''.join(ET.fromstring(content).itertext())


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'documentId', 'documentName', 'documentSha256',
        'seafileRepositoryId', 'owner', 'editor', 'deniedUser', 'ownerMarker', 'editorMarker'},
        'Foreign ONLYOFFICE original source oracle')
    _a08.require(re.fullmatch(r'[a-f0-9-]{36}', oracle['seafileRepositoryId']) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', oracle['documentName']) and
        oracle['documentId'] == oracle['seafileRepositoryId'] + ':/' + oracle['documentName'] and
        re.fullmatch(r'[a-f0-9]{64}', oracle['documentSha256']) and
        re.fullmatch(r'Native owner edit [a-f0-9]{24}', oracle['ownerMarker']) and
        re.fullmatch(r'Native second editor [a-f0-9]{24}', oracle['editorMarker']) and
        len({oracle['owner'], oracle['editor'], oracle['deniedUser']}) == 3 and
        all(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', oracle[key])
            for key in ('owner', 'editor', 'deniedUser')),
        'Original Office native document ID or collaborator identity changed')


def editor(page, repo, name):
    _a08.require(re.fullmatch(r'[a-f0-9-]{36}', repo) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', name), 'Office editor may open only synthetic original DOCX')
    page.goto(FILES + 'lib/' + repo + '/file/' + quote(name, safe=''),
              wait_until='domcontentloaded', timeout=45000)
    page.wait_for_function('''() => Array.from(document.querySelectorAll('iframe')).some(e=>
        e.src.startsWith('https://office.datamancy.net/') && e.src.includes('documenteditor'))''', timeout=60000)
    frames = [frame for frame in page.frames if frame.url.startswith(ORIGIN) and 'documenteditor' in frame.url]
    _a08.require(len(frames) == 1, 'Expected one official ONLYOFFICE editor iframe')
    frame = frames[0]
    frame.locator('#id_viewer').wait_for(timeout=60000)
    frame.locator('.asc-loadmask').wait_for(state='hidden', timeout=90000)
    return frame


def login(page, account):
    _a08.require(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', account['username']) and
        re.fullmatch(r'[a-f0-9]{64}', account['password']), 'Unsealed Office participant')
    page.goto(FILES + 'accounts/login/', wait_until='domcontentloaded', timeout=30000)
    page.locator('input[name="login"]').fill(account['username'])
    page.locator('input[name="password"]').fill(account['password'])
    page.locator('button[type="submit"],input[type="submit"]').first.click(timeout=15000)
    page.wait_for_url(re.compile(r'^https://files\.datamancy\.net/(?!accounts/login/)'), timeout=30000)


def edit_once(page, frame, marker):
    _a08.require(re.fullmatch(r'Native (?:owner edit|second editor) [a-f0-9]{24}', marker),
                 'Unapproved native editor marker')
    _a08.require(frame.get_by_text('Home', exact=True).is_visible(), 'Office participant lacks edit permission')
    frame.locator('#id_viewer_overlay').click(position={'x': 500, 'y': 200})
    page.keyboard.press('Control+End'); page.keyboard.press('Enter')
    page.keyboard.type(marker, delay=40)
    page.keyboard.press('Control+s')
    page.goto(FILES, wait_until='domcontentloaded', timeout=30000)  # Native editor close triggers its callback.


def poll_saved(client, repo, name, markers, before=None):
    # READ-ONLY polling after one write; never repeat a possibly committed editor keystroke.
    until = time.monotonic() + 75
    while time.monotonic() < until:
        content = client.download(repo, name)
        if (before is None or _a08.sha(content) != before) and all(marker in docx_text(content)
                                                                 for marker in markers):
            return content
        time.sleep(2)
    raise _a08.A08Refused('Native Office callback unacknowledged; retain original intent, no replay')


def execute(request, browser_factory=None, client_factory=_seafile.Client):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Office browser request')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'onlyoffice' and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE') and
        request['url'] == request['context']['origin'] == ORIGIN,
        'Office original-site web journey changed')
    expected = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE': expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Office web assertions changed')
    context = request['context']
    accounts = _a08.read_json(context['seafileAccountsFile'])
    _a08.require(set(accounts) == {'owner', 'reader', 'outsider'}, 'Two editors and a denied user required')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; validate(oracle)
        receipt = _a08.startup(request, oracle,
            {'seafile-schema-init', 'seafile-users-init', 'onlyoffice-state-init'})
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Original Office editor not attached to private restored generation')
    else:
        _a08.require(request['sourceOracle'] is None, 'Office install cannot inherit original oracle')
    if phase == 'RESTORE':
        _a08.require(oracle['owner'] == accounts['owner']['username'] and
            oracle['editor'] == accounts['reader']['username'] and
            oracle['deniedUser'] == accounts['outsider']['username'] and
            len({account['username'] for account in accounts.values()}) == 3,
            'Restored Office principals differ from original two editors and outsider')
    # The backend uses the SAME restricted generation-local files host as the editor UI.
    native_context = dict(context, origin=FILES)
    if phase == 'RESTORE':
        native_context['bridge'] = context['bridges']['files.datamancy.net']
    native = client_factory(FILES, context['caFile'], phase=phase, scope=native_context)
    native.login(accounts)
    if phase == 'INSTALL':
        nonce = secrets.token_hex(16); filename = 'p0v3-' + nonce + '.docx'
        owner_marker = 'Native owner edit ' + secrets.token_hex(12)
        editor_marker = 'Native second editor ' + secrets.token_hex(12)
        _a08.artifact(request['artifactDirectory'], 'office-document-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'filename': filename,
                          'ownerMarker': owner_marker, 'editorMarker': editor_marker}))
        result = native.api('/api2/repos/', 'owner', 'POST',
            {'name': filename[:-5], 'desc': 'Native Office two-user editing, no demo content'})
        repo = result.get('repo_id')
        _a08.require(isinstance(repo, str) and re.fullmatch(r'[a-f0-9-]{36}', repo),
            'Uncertain original Seafile repository create; never retry')
        baseline = source_docx()
        _a08.artifact(request['artifactDirectory'], 'office-original-upload-intent.json',
            _a08.encoded({'nativeDocumentId':repo + ':/' + filename, 'sourceSha256':_a08.sha(baseline)}))
        _a08.require(native.upload(repo, filename, baseline) == filename and
            native.download(repo, filename) == baseline,
            'Original Office fixture did not return its native Seafile bytes')
        oracle = {'documentId': repo + ':/' + filename, 'documentName': filename,
            'documentSha256': '', 'seafileRepositoryId': repo,
            'owner': accounts['owner']['username'], 'editor': accounts['reader']['username'],
            'deniedUser': accounts['outsider']['username'],
            'ownerMarker': owner_marker, 'editorMarker': editor_marker}
    executable, args = _a08.browser_args(context, ORIGIN, phase)
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable,
            headless=True, args=args)
    try:
        browser = browser_factory()
        owner = browser.new_context(ignore_https_errors=False, service_workers='block')
        owner_page = owner.new_page(); _a08.restrict_browser(owner_page,
            {'files.datamancy.net', 'office.datamancy.net'}, allow_local=True)
        login(owner_page, accounts['owner'])
        frame = editor(owner_page, oracle['seafileRepositoryId'], oracle['documentName'])
        if phase == 'INSTALL':
            _a08.artifact(request['artifactDirectory'], 'office-owner-edit-intent.json',
                _a08.encoded({'nativeDocumentId': oracle['documentId'], 'marker': oracle['ownerMarker']}))
            edit_once(owner_page, frame, oracle['ownerMarker'])
            owner_bytes = poll_saved(native, oracle['seafileRepositoryId'], oracle['documentName'],
                                     [oracle['ownerMarker']], before=_a08.sha(baseline))
            _a08.artifact(request['artifactDirectory'], 'office-original-share-intent.json',
                _a08.encoded({'nativeDocumentId':oracle['documentId'],
                    'editor':accounts['reader']['username'], 'permission':'rw'}))
            native.share(oracle['seafileRepositoryId'], accounts['reader']['username'], True, permission='rw')
            collaborator = browser.new_context(ignore_https_errors=False, service_workers='block')
            reader_page = collaborator.new_page(); _a08.restrict_browser(reader_page,
                {'files.datamancy.net', 'office.datamancy.net'}, allow_local=True)
            login(reader_page, accounts['reader'])
            second = editor(reader_page, oracle['seafileRepositoryId'], oracle['documentName'])
            _a08.artifact(request['artifactDirectory'], 'office-reader-edit-intent.json',
                _a08.encoded({'nativeDocumentId': oracle['documentId'], 'marker': oracle['editorMarker']}))
            edit_once(reader_page, second, oracle['editorMarker'])
            final = poll_saved(native, oracle['seafileRepositoryId'], oracle['documentName'],
                               [oracle['ownerMarker'], oracle['editorMarker']], before=_a08.sha(owner_bytes))
            oracle['documentSha256'] = _a08.sha(final)
            _a08.artifact(request['artifactDirectory'], 'office-original-revoke-intent.json',
                _a08.encoded({'nativeDocumentId':oracle['documentId'],
                    'editor':accounts['reader']['username'], 'permission':'rw'}))
            native.share(oracle['seafileRepositoryId'], accounts['reader']['username'], False, permission='rw')
            _a08.require(native.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'reader'),
                'Native second editor retained revoked document authority')
        else:
            final = native.download(oracle['seafileRepositoryId'], oracle['documentName'])
            _a08.require(_a08.sha(final) == oracle['documentSha256'] and
                all(marker in docx_text(final) for marker in (oracle['ownerMarker'], oracle['editorMarker'])),
                'Original two-user DOCX content/ID/callback save not restored')
            _a08.require(native.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'reader'),
                'Restored original Seafile editor revocation lost')
        _a08.require(native.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'outsider'),
            'Uninvited Office principal can fetch original native document')
        screenshot = _a08.artifact(request['artifactDirectory'], 'onlyoffice-browser.png',
                                   owner_page.screenshot(full_page=False))
        foreign = browser.new_context(ignore_https_errors=False, service_workers='block')
        denied = foreign.new_page(); _a08.restrict_browser(denied,
            {'files.datamancy.net', 'office.datamancy.net'}, allow_local=True)
        login(denied, accounts['outsider'])
        denied.goto(FILES + 'lib/' + oracle['seafileRepositoryId'] + '/file/' +
                    quote(oracle['documentName'], safe=''), wait_until='domcontentloaded', timeout=45000)
        _a08.require(not any(frame.url.startswith(ORIGIN) and 'documenteditor' in frame.url
            for frame in denied.frames) and oracle['documentName'] not in denied.locator('body').inner_text(),
            'Official unauthorized browser opened original Office document')
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    validate(oracle)
    native_readback = native.download(oracle['seafileRepositoryId'], oracle['documentName'])
    _a08.require(_a08.sha(native_readback) == oracle['documentSha256'] and
        all(marker in docx_text(native_readback) for marker in (oracle['ownerMarker'], oracle['editorMarker'])),
        'Two original collaborators were not saved through native Office callback')
    proof = {'originalDocumentId': oracle['documentId'], 'nativeDocSha256': oracle['documentSha256'],
             'phase': phase, 'twoDistinctEditors': [oracle['owner'], oracle['editor']],
             'deniedUninvited': oracle['deniedUser']}
    descriptor = _a08.artifact(request['artifactDirectory'], 'onlyoffice-browser-proof.json',
                               _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'onlyoffice-browser.png': screenshot, 'onlyoffice-browser-proof.json': descriptor}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        result = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(result))
    except Exception:
        raise SystemExit('Original Office editor/callback uncertain; preserve protected intent and no replay') from None


if __name__ == '__main__':
    main()
