#!/usr/bin/python3
"""Official ONLYOFFICE web editor: two real Seafile users and original DOCX callback readback.

No synthetic editor endpoint/health success. Source creates a bounded DOCX once with a
fsynced intent, edits with owner and separately authorized reader, then revokes reader.
RESTORE observes the original as owner without typing; this is not a read-only ACL.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import io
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
REPO_ID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')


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
        parts = [part for part in info if part.filename == 'word/document.xml']
        _a08.require(len(parts) == 1 and parts[0].file_size <= 1024 * 1024, 'Ambiguous or unbounded document XML')
        root = ET.fromstring(archive.read(parts[0]))
        w = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        body = root.find(w + 'body')
        _a08.require(root.tag == w + 'document' and body is not None, 'Missing Word document body')
        # Our fixture is plain keyboard-entered paragraphs. Do not credit metadata,
        # field instructions, deleted text, or a marker spliced across paragraphs.
        return '\n'.join(''.join(t.text or '' for t in p.findall(w + 'r/' + w + 't'))
                         for p in body.findall(w + 'p'))


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'documentId', 'documentName', 'documentSha256',
        'seafileRepositoryId', 'owner', 'editor', 'deniedUser', 'ownerMarker', 'editorMarker'},
        'Foreign ONLYOFFICE original source oracle')
    _a08.require(REPO_ID.fullmatch(oracle['seafileRepositoryId']) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', oracle['documentName']) and
        oracle['documentId'] == oracle['seafileRepositoryId'] + ':/' + oracle['documentName'] and
        re.fullmatch(r'[a-f0-9]{64}', oracle['documentSha256']) and
        re.fullmatch(r'Native owner edit [a-f0-9]{24}', oracle['ownerMarker']) and
        re.fullmatch(r'Native second editor [a-f0-9]{24}', oracle['editorMarker']) and
        len({oracle['owner'], oracle['editor'], oracle['deniedUser']}) == 3 and
        all(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', oracle[key])
            for key in ('owner', 'editor', 'deniedUser')),
        'Original Office native document ID or collaborator identity changed')


def document_url(repo, name):
    _a08.require(REPO_ID.fullmatch(repo) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', name), 'Office editor may open only synthetic original DOCX')
    return FILES + 'lib/' + repo + '/file/' + quote(name, safe='')


def open_files_page(page, url):
    response = page.goto(url, wait_until='domcontentloaded', timeout=45000)
    _a08.require(response and response.status == 200 and response.url == page.url == url and
                 response.request.redirected_from is None and response.frame == page.main_frame,
                 'Expected original Files document, not a redirect, gateway or error')


def editor(page, repo, name):
    open_files_page(page, document_url(repo, name))
    selector = 'iframe[src^="' + ORIGIN + '"][src*="/web-apps/apps/documenteditor/"]'
    page.frame_locator(selector).locator('#id_viewer').wait_for(timeout=60000)
    frames = [frame for frame in page.frames if frame.parent_frame == page.main_frame and
              frame.url.startswith(ORIGIN) and '/web-apps/apps/documenteditor/' in urlsplit(frame.url).path]
    _a08.require(len(frames) == 1, 'Expected one official ONLYOFFICE editor iframe')
    frame = frames[0]
    frame.locator('.asc-loadmask').wait_for(state='hidden', timeout=90000)
    return frame


def login(page, account):
    _a08.require(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', account['username']) and
        re.fullmatch(r'[a-f0-9]{64}', account['password']), 'Unsealed Office participant')
    open_files_page(page, FILES + 'accounts/login/')
    form = page.locator('#login-form')
    _a08.require(form.evaluate('(f) => f.method === "post" && f.action === document.URL'),
                 'Expected native Files login form')
    form.locator('input[name="login"]').fill(account['username'])
    form.locator('input[name="password"]').fill(account['password'])
    form.locator('button[type="submit"],input[type="submit"]').click(timeout=15000)
    page.wait_for_url(re.compile(r'^https://files\.datamancy\.net/(?!accounts/login/)'), timeout=30000)

    verify_profile(page, account['username'])


def verify_profile(page, username):
    open_files_page(page, FILES + 'my-libs/')
    welcome = page.get_by_role('dialog').filter(has=page.get_by_role('heading', name='Welcome to Seafile', exact=True))
    if welcome.is_visible():
        welcome.get_by_role('button', name='Close', exact=True).click()
    with page.expect_response(lambda r: r.url == FILES + 'api2/account/info/' and
                              r.request.method == 'GET' and r.request.redirected_from is None and
                              r.frame == page.main_frame) as observed:
        page.locator('#account #my-info').click()
    response = observed.value
    _a08.require(response.status == 200, 'Missing native Files account readback')
    account = response.json()
    _a08.require(account.get('email') == username and isinstance(account.get('name'), str) and account['name'],
                 'Native Files session belongs to a different participant')
    popup = page.locator('#user-info-popup:visible')
    popup.get_by_text(account['name'], exact=True).wait_for()
    popup.get_by_role('link', name='Log out', exact=True).wait_for()


def refused_document(page, oracle, username):
    open_files_page(page, document_url(oracle['seafileRepositoryId'], oracle['documentName']))
    # Seahub's permission refusal is rendered HTML with status 200. An empty
    # shell, missing filename, login redirect or generic HTTP error is not it.
    page.locator('img[src$="/img/error-tip.png"] + p').filter(has_text=re.compile('^Unable to view file$')).wait_for()
    html = page.content()
    _a08.require(not page.locator('iframe, .file-view-content, #login-form, #kc-form-login').count() and
                 oracle['documentName'] not in page.locator('body').inner_text() and
                 not any(oracle[k] in html for k in ('ownerMarker', 'editorMarker')),
                 'Private document disclosed on the Files refusal page')
    verify_profile(page, username)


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


def signed_in_page(browser, account):
    context = browser.new_context(ignore_https_errors=False, accept_downloads=False, service_workers='block')
    page = context.new_page()
    _a08.restrict_browser(page, {'files.datamancy.net', 'office.datamancy.net'}, allow_local=True)
    login(page, account)
    return page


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
    _a08.require(all(accounts[role].get('username') == role + '@localhost.invalid' and
                     re.fullmatch(r'[a-f0-9]{64}', accounts[role].get('password', '')) for role in accounts),
                 'Original generation-local Office participants required')
    executable, args = _a08.browser_args(context, ORIGIN, phase)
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
    # The native client uses a distinct pinned API authority and original Files transfer host.
    native_context = dict(context, origin=FILES)
    if phase == 'RESTORE':
        native_context['bridge'] = context['bridges']['files.datamancy.net']
    native = client_factory(FILES, context['caFile'], phase=phase, scope=native_context)

    def create_document():
        nonce = secrets.token_hex(16); filename = 'p0v3-' + nonce + '.docx'
        owner_marker = 'Native owner edit ' + secrets.token_hex(12)
        editor_marker = 'Native second editor ' + secrets.token_hex(12)
        _a08.artifact(request['artifactDirectory'], 'office-document-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'filename': filename,
                          'ownerMarker': owner_marker, 'editorMarker': editor_marker}))
        result = native.api('/api2/repos/', 'owner', 'POST',
            {'name': filename[:-5], 'desc': 'Native Office two-user editing, no demo content'})
        repo = result.get('repo_id')
        _a08.require(isinstance(repo, str) and REPO_ID.fullmatch(repo),
            'Uncertain original Seafile repository create; never retry')
        baseline = source_docx()
        _a08.artifact(request['artifactDirectory'], 'office-original-upload-intent.json',
            _a08.encoded({'nativeDocumentId':repo + ':/' + filename, 'sourceSha256':_a08.sha(baseline)}))
        _a08.require(native.upload(repo, filename, baseline) == filename and
            native.download(repo, filename) == baseline,
            'Original Office fixture did not return its native Seafile bytes')
        return baseline, {'documentId': repo + ':/' + filename, 'documentName': filename,
            'documentSha256': '', 'seafileRepositoryId': repo,
            'owner': accounts['owner']['username'], 'editor': accounts['reader']['username'],
            'deniedUser': accounts['outsider']['username'],
            'ownerMarker': owner_marker, 'editorMarker': editor_marker}

    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable,
            headless=True, args=args)
    try:
        browser = browser_factory()
        # A working API token is not a working human session. Refuse a blocked
        # GROUP entry or missing native actor before creating any Office fixture.
        pages = {role: signed_in_page(browser, accounts[role]) for role in ('owner', 'reader', 'outsider')}
        native.login(accounts)
        if phase == 'INSTALL':
            baseline, oracle = create_document()
        owner_page = pages['owner']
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
            reader_page = pages['reader']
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
            reader_page.context.close()
            native.share(oracle['seafileRepositoryId'], accounts['reader']['username'], False, permission='rw')
            pages['reader'] = signed_in_page(browser, accounts['reader'])  # Fresh open after revocation.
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
        if phase == 'INSTALL':
            editor(owner_page, oracle['seafileRepositoryId'], oracle['documentName'])  # Not the post-close Files home.
        screenshot = _a08.artifact(request['artifactDirectory'], 'onlyoffice-browser.png',
                                   owner_page.screenshot(full_page=False))
        for role in ('reader', 'outsider'):
            refused_document(pages[role], oracle, accounts[role]['username'])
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


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    """v2 check only. Never substitute the C1 execute path for an Office guest.

    The selected host cannot establish Office child/socket authority. Diagnose
    that *before* inspecting an image or an existing site, let alone launching.
    """
    _a08.require(check_only and binding['case'] == 'onlyoffice--workflow--web--browser' and
                 row['adapter'] == 'runners/onlyoffice-browser.py' and row['url'] == ORIGIN,
                 'Office appliance live dispatch is not admitted')
    verify()
    host = sibling('guest_onlyoffice_host.py')
    try:
        host.preflight()
    except host.TransportHeld:
        print('HELD: selected Office child document and socket cannot be forwarded with proven authority.')
        raise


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
