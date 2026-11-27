#!/usr/bin/python3
"""Official JupyterHub login and JupyterLab notebook cell, original raw file and outsider denial.

One Hub owns notebooks.datamancy.net and its two genuine single-user servers; the
Notebook capability observes the SAME native Alice server, not a duplicate provider.
Source creates/executes/saves a notebook ONCE through JupyterLab UI. RESTORE reads
original file bytes/cell ID/execution/output without executing old code again.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
from urllib.parse import quote

_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_a08)
ORIGIN = 'https://notebooks.datamancy.net/'


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'notebookName', 'rawSha256',
        'cellId', 'sourceCode', 'output', 'executionCount', 'owner', 'otherUser', 'deniedUser'},
        'Foreign original Hub/Notebook browser oracle')
    _a08.require(re.fullmatch(r'p0v3-[a-f0-9]{24}\.ipynb', oracle['notebookName']) and
        re.fullmatch(r'[a-f0-9]{64}', oracle['rawSha256']) and
        re.fullmatch(r'[a-zA-Z0-9_-]{8,128}', oracle['cellId']) and
        oracle['sourceCode'] == "print(sum(range(11)))" and oracle['output'] == '55' and
        type(oracle['executionCount']) is int and oracle['executionCount'] >= 1 and
        [oracle['owner'], oracle['otherUser'], oracle['deniedUser']] == ['alice', 'bob', 'outsider'],
        'Original notebook kernel ID, users or stored output changed')


def hub_inputs(request):
    """Pin core owner custody/credential bytes before observing Hub users or homes."""
    context = request['context']; generation = request['invocation']['binding']['generationId']
    names = ('hubAccountFile','hubAccountSha256','hubOwnerVolumeCustodyFile',
        'hubOwnerVolumeCustodySha256','hubAliceEpisodeFile','hubAliceEpisodeSha256',
        'hubBobEpisodeFile','hubBobEpisodeSha256','hubDatabaseReadOnlyFile',
        'hubDatabaseSha256','aliceHomeReadOnlyPath','bobHomeReadOnlyPath')
    _a08.require(all(name in context for name in names), 'Selected core Hub custody input absent')
    for file_key,sha_key in (("hubAccountFile","hubAccountSha256"),
        ("hubOwnerVolumeCustodyFile","hubOwnerVolumeCustodySha256"),
        ("hubAliceEpisodeFile","hubAliceEpisodeSha256"),
        ("hubBobEpisodeFile","hubBobEpisodeSha256"),
        ("hubDatabaseReadOnlyFile","hubDatabaseSha256")):
        _a08.require(re.fullmatch(r'[a-f0-9]{64}',context[sha_key]) and
            _a08.sha(_a08.private(context[file_key])) == context[sha_key],
            'Selected core Hub account, DB or episode proof bytes changed')
    custody = _a08.read_json(context['hubOwnerVolumeCustodyFile'],65536)
    _a08.require(set(custody) == {'schemaVersion','generation','member','runtimeFingerprint',
        'volumes','aliceHome','bobHome','hubDatabaseSha256','aliceEpisodeSha256',
        'bobEpisodeSha256'} and custody['schemaVersion'] == 1 and
        custody['generation'] == generation and custody['member'] == generation + '-v2' and
        re.fullmatch(r'[a-f0-9]{64}',custody['runtimeFingerprint']) and
        set(custody['volumes']) == {'hub','alice','bob'} and len(custody['volumes']) == 3 and
        custody['aliceHome'] == context['aliceHomeReadOnlyPath'] and
        custody['bobHome'] == context['bobHomeReadOnlyPath'] and
        custody['aliceHome'] != custody['bobHome'] and
        custody['hubDatabaseSha256'] == context['hubDatabaseSha256'] and
        custody['aliceEpisodeSha256'] == context['hubAliceEpisodeSha256'] and
        custody['bobEpisodeSha256'] == context['hubBobEpisodeSha256'],
        'Selected native Hub source home/DB/episode binding changed')
    return _a08.read_json(context['hubAccountFile'])


def original_browser_source(request, phase, receipt=None):
    """Executor/C1-selected completed Hub WEB original, never a caller-supplied notebook."""
    context = request['context']; invocation = request['invocation']
    source = Path(context['hubBrowserSourceOracleFile'])
    observation = Path(context['hubBrowserSourceObservationFile'])
    _a08.require(source.name == 'oracle.json' and
        observation == source.parent / 'native-result.json' and
        all(re.fullmatch(r'[a-f0-9]{64}',context[key]) for key in
            ('hubBrowserSourceOracleSha256','hubBrowserSourceObservationSha256')),
        'No co-located protected original Hub browser predecessor')
    raw = _a08.private(source); seen = _a08.private(observation)
    _a08.require(_a08.sha(raw) == context['hubBrowserSourceOracleSha256'] and
        _a08.sha(seen) == context['hubBrowserSourceObservationSha256'],
        'Hub original browser predecessor bytes changed')
    oracle = json.loads(raw, object_pairs_hook=_a08.unique)
    result = json.loads(seen, object_pairs_hook=_a08.unique)
    generation = (invocation['binding']['generationId'] if phase == 'INSTALL'
        else receipt['sourceGeneration'])
    _a08.require(result['schemaVersion'] == 2 and result['serviceId'] == 'jupyterhub' and
        result['surface'] == 'WEB' and result['variant'] == 'BROWSER' and
        result['phase'] == 'INSTALL' and result['generationId'] == generation and
        result['artifacts']['oracle.json'] == context['hubBrowserSourceOracleSha256'] and
        result['assertions'] == {'browser-workflow':True,'browser-authorization-denial':True} and
        (phase == 'INSTALL' or receipt['targetGeneration'] == invocation['binding']['generationId']),
        'Hub original browser predecessor was not a completed INSTALL observation')
    validate(oracle)
    return oracle


def native_file(context, oracle):
    root = Path(context['aliceHomeReadOnlyPath'])
    _a08.require(root.is_absolute() and root.resolve() == root and root.is_dir() and
        not root.is_symlink() and root.stat().st_uid == os.getuid() and
        stat.S_IMODE(root.stat().st_mode) & 0o022 == 0,
        'Alice original notebook home not generation-bound or protected')
    work = root / 'work'
    _a08.require(work.is_dir() and not work.is_symlink() and work.resolve() == work and
        work.stat().st_uid == os.getuid() and stat.S_IMODE(work.stat().st_mode) & 0o022 == 0,
        'Original native Notebook work child escaped protected Alice home')
    path = work / oracle['notebookName']
    _a08.require(path.parent.resolve() == work and path.is_file() and
        not path.is_symlink() and path.stat().st_uid == os.getuid() and
        path.stat().st_size in range(64, 10485761),
        'Original native Notebook file missing or not uniquely owned')
    raw = path.read_bytes()
    data = json.loads(raw, object_pairs_hook=_a08.unique)
    _a08.require(isinstance(data, dict) and data.get('nbformat') == 4 and
        isinstance(data.get('cells'), list) and len(data['cells']) == 1,
        'Notebook original structure was rebuilt or replaced')
    cell = data['cells'][0]
    source = cell.get('source')
    if isinstance(source, list): source = ''.join(source)
    outputs = cell.get('outputs')
    _a08.require(source == oracle['sourceCode'] and cell.get('cell_type') == 'code' and
        cell.get('execution_count') == oracle['executionCount'] and
        cell.get('id') == oracle['cellId'] and isinstance(outputs, list) and
        any('55' in ''.join(item.get('text', [])) if isinstance(item.get('text'), list)
            else '55' in item.get('text', '') for item in outputs if isinstance(item, dict)),
        'Original saved native cell ID, execution or result differs')
    return raw


def login(page, username, password):
    _a08.require(username in {'alice', 'bob', 'outsider'} and
        re.fullmatch(r'[a-f0-9]{64}', password), 'Original Hub fixture identity not sealed')
    page.goto(ORIGIN + 'hub/login', wait_until='domcontentloaded', timeout=30000)
    page.locator('input[name="username"]').fill(username)
    page.locator('input[name="password"]').fill(password)
    page.locator('button[type="submit"],input[type="submit"]').first.click(timeout=15000)
    page.wait_for_url(re.compile(r'^https://notebooks\.datamancy\.net/(?!hub/login)'), timeout=30000)


def open_original(page, name):
    page.goto(ORIGIN + 'user/alice/lab/tree/' + quote(name, safe=''),
              wait_until='domcontentloaded', timeout=90000)
    page.locator('.jp-Notebook').wait_for(timeout=90000)
    page.locator('.jp-OutputArea-output').get_by_text('55', exact=True).first.wait_for(timeout=30000)
    _a08.require(name in page.locator('body').inner_text() and
        not any(part in page.url for part in ('hub/login', 'hub/spawn-pending')),
        'Browser did not reopen original executed native JupyterLab file')


def create_once(page, name):
    # JupyterLab's actual launcher and cell controls; no Contents API write in disguise.
    page.goto(ORIGIN + 'user/alice/lab', wait_until='domcontentloaded', timeout=90000)
    page.get_by_text(re.compile(r'^Python 3(?: \(ipykernel\))?$')).first.click(timeout=45000)
    page.locator('.jp-Notebook').wait_for(timeout=45000)
    page.get_by_text('File', exact=True).first.click()
    page.get_by_text(re.compile(r'^Rename Notebook')).first.click(timeout=15000)
    field = page.get_by_role('dialog').get_by_role('textbox')
    field.fill(name)
    page.get_by_role('dialog').get_by_role('button', name=re.compile(r'^Rename$', re.I)).click()
    cell = page.locator('.jp-Notebook .cm-content[contenteditable="true"]').first
    cell.fill('print(sum(range(11)))')
    page.keyboard.press('Shift+Enter')
    page.locator('.jp-OutputArea-output').get_by_text('55', exact=True).first.wait_for(timeout=30000)
    page.keyboard.press('Control+s')
    page.get_by_text(name, exact=True).first.wait_for(timeout=30000)


def execute(request, browser_factory=None):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Hub browser request')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    product = invocation['serviceId']
    _a08.require(product in {'jupyterhub', 'jupyter-notebook'} and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE') and
        request['url'] == request['context']['origin'] == ORIGIN,
        'Hub/Notebook browser is not on the single approved native path origin')
    expected = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE': expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Hub browser assertion contract changed')
    context = request['context']
    accounts = hub_inputs(request)
    _a08.require(set(accounts) == {'alice', 'bob', 'outsider'} and all(
        re.fullmatch(r'[a-f0-9]{64}', password) for password in accounts.values()),
        'Native Hub original principal inputs absent')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; validate(oracle)
        receipt = _a08.startup(request, oracle, set())
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Restored Hub browser not bound to private original notebook home')
        if product == 'jupyter-notebook':
            _a08.require(original_browser_source(request, phase, receipt) == oracle,
                'Cold Notebook browser substituted another Hub original')
    elif product == 'jupyter-notebook':
        _a08.require(request['sourceOracle'] is None, 'Notebook INSTALL inherited restored data')
        oracle = original_browser_source(request, phase)  # Hub created it once; never duplicate.
    else:
        _a08.require(request['sourceOracle'] is None, 'Hub INSTALL inherited a restore oracle')
        name = 'p0v3-' + secrets.token_hex(12) + '.ipynb'
        oracle = {'notebookName': name, 'rawSha256': '', 'cellId': '',
            'sourceCode': 'print(sum(range(11)))', 'output': '55', 'executionCount': 0,
            'owner': 'alice', 'otherUser': 'bob', 'deniedUser': 'outsider'}
    executable, arguments = _a08.browser_args(context, ORIGIN, phase)
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable,
                            headless=True, args=arguments)
    try:
        browser = browser_factory()
        owner = browser.new_context(ignore_https_errors=False, service_workers='block')
        page = owner.new_page(); _a08.restrict_browser(page, {'notebooks.datamancy.net'}, allow_local=True)
        login(page, 'alice', accounts['alice'])
        if phase == 'INSTALL' and product == 'jupyterhub':
            _a08.artifact(request['artifactDirectory'], 'hub-notebook-intent.json',
                _a08.encoded({'invocationId': invocation['invocationId'], 'notebookName': oracle['notebookName']}))
            create_once(page, oracle['notebookName'])
            # Native file, not a recomputed fixture; record original cell ID and raw bytes.
            path = Path(context['aliceHomeReadOnlyPath']) / 'work' / oracle['notebookName']
            _a08.require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 10 * 1024 * 1024,
                'Original notebook save did not reach Alice native home')
            raw = path.read_bytes(); original = json.loads(raw, object_pairs_hook=_a08.unique)
            _a08.require(len(original['cells']) == 1 and original['cells'][0]['execution_count'] >= 1,
                'Actual JupyterLab cell was not executed and saved')
            oracle.update(rawSha256=_a08.sha(raw), cellId=original['cells'][0]['id'],
                          executionCount=original['cells'][0]['execution_count'])
            validate(oracle)
        else:
            open_original(page, oracle['notebookName'])
        raw = native_file(context, oracle)
        _a08.require(_a08.sha(raw) == oracle['rawSha256'], 'Source native notebook bytes changed')
        screenshot = _a08.artifact(request['artifactDirectory'], 'hub-browser.png', page.screenshot())
        foreign = browser.new_context(ignore_https_errors=False, service_workers='block')
        denied = foreign.new_page(); _a08.restrict_browser(denied, {'notebooks.datamancy.net'}, allow_local=True)
        login(denied, 'outsider', accounts['outsider'])
        denied.goto(ORIGIN + 'user/alice/lab/tree/' + quote(oracle['notebookName'], safe=''),
                    wait_until='domcontentloaded', timeout=30000)
        _a08.require('55' not in denied.locator('body').inner_text() and
                     denied.locator('.jp-Notebook').count() == 0,
                     'Foreign Hub principal can open original Alice notebook')
        second = browser.new_context(ignore_https_errors=False, service_workers='block')
        bob = second.new_page(); _a08.restrict_browser(bob, {'notebooks.datamancy.net'}, allow_local=True)
        login(bob, 'bob', accounts['bob'])
        if phase == 'RESTORE' or product == 'jupyter-notebook':
            bob.goto(ORIGIN + 'hub/home', wait_until='domcontentloaded', timeout=30000)
            _a08.require(oracle['notebookName'] not in bob.locator('body').inner_text() and
                bob.locator('.jp-Notebook').count() == 0,
                'Retired Bob server or original Alice notebook was relaunched on RESTORE')
        else:
            bob.goto(ORIGIN + 'user/bob/lab', wait_until='domcontentloaded', timeout=60000)
            _a08.require(bob.locator('.jp-LabShell').count() == 1 and
                oracle['notebookName'] not in bob.locator('body').inner_text(),
                'Hub second user was not provisioned in an isolated notebook home')
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    proof = {'phase': phase, 'notebookName': oracle['notebookName'], 'nativeSha256': oracle['rawSha256'],
             'sourceCellId': oracle['cellId'], 'sourceExecutionCount': oracle['executionCount'],
             'physicalOwner': 'jupyterhub', 'observedCapability': product}
    artifact = _a08.artifact(request['artifactDirectory'], 'hub-browser-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'hub-browser.png': screenshot, 'hub-browser-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        value = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(value))
    except Exception:
        raise SystemExit('Original Hub JupyterLab cell/authentication uncertain; no source replay') from None


if __name__ == '__main__':
    main()
