"""Read original jupyterhub evidence for the native adapters; no browser is launched."""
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
