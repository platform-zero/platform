#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
import time
from pathlib import Path
from urllib.parse import urlencode
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)


def execute(request):
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'jellyfin' and invocation['variant'] == 'NATIVE' and
        invocation['surface'] == 'HEADLESS', 'Foreign native media invocation')
    if phase == 'RESTORE': a.startup(request, ['jellyfin-media-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign original media oracle')
    a.qclient_gate(request, a.case_host(request))
    client = a.Https('jellyfin', context, phase, request=request); accounts = context['jellyfin']
    a.require(accounts['owner']['username'] != accounts['outsider']['username'] and
        all(isinstance(account['password'],str) and 12 <= len(account['password']) <= 256
            for account in accounts.values()), 'Distinct original media principals required')
    active_token = ''
    def api(method, path, data=None, raw=False):
        header = {'Authorization':'MediaBrowser Client="P0 private probe", Device="Private fixture", '
            'DeviceId="p0v3-private-media-' + invocation['variant'].lower() + '", Version="1"' +
            (', Token="' + active_token + '"' if active_token else '')}
        if data is not None: header['Content-Type'] = 'application/json'
        code, body, _ = client.request(method, path, json.dumps(data).encode() if data is not None else None, header)
        return code, (body if raw else json.loads(body, object_pairs_hook=a.unique) if body else None)
    def login(account):
        nonlocal active_token
        active_token = ''
        status, response = api('POST','/Users/AuthenticateByName',
            {'Username':account['username'],'Pw':account['password']})
        a.require(status == 200 and response['User']['Name'] == account['username'], 'Original Jellyfin account refused')
        active_token = response['AccessToken']
        return response['User']['Id']
    status, info = api('GET','/System/Info/Public')
    a.require(status == 200, 'Native Jellyfin public identity unavailable')
    if phase == 'INSTALL':
        a.require(info['StartupWizardCompleted'] is False, 'Original media owner already initialized')
        a.evidence(request['artifactDirectory'], 'jellyfin-onboarding-intent.json',
            {'invocationId':invocation['invocationId'],'owner':accounts['owner']['username']})
        for method, path, data in [('POST','/Startup/Configuration', {'UICulture':'en-US',
            'MetadataCountryCode':'US','PreferredMetadataLanguage':'en'}),
            ('GET','/Startup/User',None), ('POST','/Startup/User',{
                'Name':accounts['owner']['username'],'Password':accounts['owner']['password']}),
            ('POST','/Startup/RemoteAccess',{'EnableRemoteAccess':False,'EnableAutomaticPortMapping':False}),
            ('POST','/Startup/Complete',{})]:
            code, _ = api(method,path,data)
            a.require(code in (200,204), 'Original Jellyfin first-owner onboarding uncertain; no replay')
    else: a.require(info['StartupWizardCompleted'] is True, 'Restored media wizard was replayed')
    owner_id = login(accounts['owner'])
    status, config = api('GET','/System/Configuration')
    a.require(status == 200, 'Media configuration unavailable')
    if phase == 'INSTALL' and any(repo['Enabled'] for repo in config['PluginRepositories']):
        config['PluginRepositories'] = [dict(repo, Enabled=False) for repo in config['PluginRepositories']]
        a.evidence(request['artifactDirectory'], 'jellyfin-disable-plugins-intent.json',
            {'invocationId':invocation['invocationId'], 'configSha256':a.sha(json.dumps(config, sort_keys=True).encode())})
        code, _ = api('POST','/System/Configuration', config)
        a.require(code in (200,204), 'Unattended plugin repository could not be disabled')
    status, config = api('GET','/System/Configuration')
    a.require(status == 200 and all(not repo['Enabled'] for repo in config['PluginRepositories']),
        'Native media attempted unapproved plugin source')
    status, libraries = api('GET','/Library/VirtualFolders')
    a.require(status == 200 and all(folder['Name'] == 'Private fixture audio' and folder['Locations'] == ['/media']
        for folder in libraries), 'Foreign media host library reached native app')
    if phase == 'INSTALL':
        a.require(not libraries, 'Original synthetic media library existed before onboarding')
        query = urlencode({'name':'Private fixture audio','collectionType':'music','refreshLibrary':'true'})
        a.evidence(request['artifactDirectory'], 'jellyfin-library-intent.json',
            {'invocationId':invocation['invocationId'], 'name':'Private fixture audio', 'path':'/media'})
        status, _ = api('POST','/Library/VirtualFolders?' + query, {'LibraryOptions':{
            'PathInfos':[{'Path':'/media'}], 'EnableRealtimeMonitor':False,
            'EnableInternetProviders':False, 'TypeOptions':[{'Type':'Audio', 'MetadataFetchers':[],
                'ImageFetchers':[]}]}})
        a.require(status in (200,204), 'Original private library mutation uncertain')
        a.evidence(request['artifactDirectory'], 'jellyfin-outsider-intent.json',
            {'invocationId':invocation['invocationId'], 'username':accounts['outsider']['username']})
        status, user = api('POST','/Users/New',{'Name':accounts['outsider']['username'],
            'Password':accounts['outsider']['password']})
        a.require(status in (200,201) and user['Name'] == accounts['outsider']['username'],
            'Independent media outsider identity creation uncertain')
        outsider_id = user['Id']
        status, outsider = api('GET','/Users/' + outsider_id)
        policy = outsider['Policy']; policy.update({'EnableAllFolders':False,'EnabledFolders':[],
            'EnableMediaPlayback':False,'EnableContentDeletion':False})
        a.evidence(request['artifactDirectory'], 'jellyfin-outsider-policy-intent.json',
            {'invocationId':invocation['invocationId'], 'outsiderId':outsider_id,
             'policySha256':a.sha(json.dumps(policy, sort_keys=True).encode())})
        code, _ = api('POST','/Users/' + outsider_id + '/Policy',policy)
        a.require(code in (200,204), 'Media outsider least-privilege policy not adopted')
    else: outsider_id = request['sourceOracle']['outsiderId']
    status, outsider = api('GET','/Users/' + outsider_id)
    a.require(status == 200 and outsider['Name'] == accounts['outsider']['username'] and
        outsider['Policy']['EnableMediaPlayback'] is False and
        outsider['Policy']['EnableAllFolders'] is False,
        'Original restricted media outsider was recreated or promoted')
    result = []
    for _ in range(60 if phase == 'INSTALL' else 1):
        status, response = api('GET','/Users/' + owner_id + '/Items?Recursive=true&IncludeItemTypes=Audio')
        result = response['Items']
        if status == 200 and len(result) == 1 and result[0]['Name'] == 'Platform Zero private tone': break
        time.sleep(1)
    a.require(len(result) == 1 and result[0]['Name'] == 'Platform Zero private tone',
        'Native original media item missing or mixed with foreign library')
    item_id = result[0]['Id']
    status, audio = api('GET','/Audio/' + item_id + '/stream?static=true',raw=True)
    a.require(status == 200 and audio[:4] == b'RIFF' and audio[8:12] == b'WAVE' and len(audio) > 250000,
        'Original audio was not streamed through native server')
    if phase == 'INSTALL':
        a.evidence(request['artifactDirectory'], 'jellyfin-favorite-intent.json',
            {'invocationId':invocation['invocationId'], 'ownerId':owner_id, 'itemId':item_id})
        status, _ = api('POST','/Users/' + owner_id + '/FavoriteItems/' + item_id,{})
        a.require(status in (200,204), 'Original media favorite intent uncertain')
    status, item = api('GET','/Users/' + owner_id + '/Items/' + item_id)
    a.require(status == 200 and item['UserData']['IsFavorite'] is True,
        'Original synthetic media favorite not preserved')
    login(accounts['outsider'])
    denied, reply = api('GET','/Audio/' + item_id + '/stream?static=true',raw=True)
    a.require(denied in (401,403,404) and audio[:256] not in reply,
        'Restricted native user streamed original private audio')
    oracle = {'ownerId':owner_id, 'outsiderId':outsider_id,'itemId':item_id,'audioSha256':a.sha(audio),
        'itemName':item['Name'],'favorite':True}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original media item/IDs/bytes changed')
    return a.complete(request, oracle, {'audioSha256':a.sha(audio), 'ownerId':owner_id,
        'outsiderId':outsider_id,'deniedStatus':denied,'noPlugins':True}, 'jellyfin-native')

if __name__ == '__main__': a.cli(execute)
