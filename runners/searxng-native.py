#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
import json
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def execute(request):
    invocation = request['invocation']; context = request['context']
    a.require(invocation['serviceId'] == 'searxng' and invocation['variant'] == 'NATIVE' and
        invocation['surface'] == 'HEADLESS', 'Foreign private search invocation')
    phase = invocation['binding']['phase']
    if phase == 'RESTORE': a.startup(request, ['searxng-corpus-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Unowned original search oracle')
    a.qclient_gate(request, a.case_host(request))
    client = a.Https('searxng', context, phase, request=request)
    def search(term, fmt='json'):
        code, body, _ = client.request('POST', '/search', urlencode({'q':term,'format':fmt,
            'engines':'private corpus'}).encode(), {'Content-Type':'application/x-www-form-urlencoded'})
        return code, body
    code, body = search('otter')
    a.require(code == 200, 'Original native corpus query failed')
    parsed = json.loads(body, object_pairs_hook=a.unique)
    records = [(hit['title'], hit['url'], hit['content']) for hit in parsed['results']]
    a.require(len(records) == 2 and all('otter' in title.lower() and
        url.startswith('https://example.invalid/fixture/') for title, url, _ in records),
        'Native search was not the persisted private corpus')
    denied, _ = search('otter', 'csv')
    a.require(denied in (400, 403, 404), 'Unapproved response format allowed to anonymous search')
    code, empty = search('intentional-no-public-engine-quux-9687179')
    a.require(code == 200 and not json.loads(empty, object_pairs_hook=a.unique)['results'],
        'Unapproved public search engines or external data surfaced')
    result = {'originalRecords': [list(row) for row in records], 'privateEngine': 'private corpus'}
    if phase == 'RESTORE': a.require(result == request['sourceOracle'], 'Original FTS corpus or exact records changed')
    return a.complete(request, result, {'originalRecordsSha256': a.sha(body), 'publicEngineCount':0,
        'disallowedFormatStatus': denied}, 'searxng-native')

if __name__ == '__main__': a.cli(execute)
