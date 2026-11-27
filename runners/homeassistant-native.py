#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
from pathlib import Path
from datetime import datetime, timedelta
from urllib.parse import urlencode, quote
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def execute(request):
    HOST = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'homeassistant' and invocation['variant'] == 'NATIVE' and
        invocation['surface'] == 'HEADLESS', 'Foreign native home invocation')
    if phase == 'RESTORE': a.startup(request, ['homeassistant-config-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign HA source oracle')
    a.qclient_gate(request, HOST)
    client = a.Https('homeassistant', context, phase, request=request)
    accounts = context['homeAssistant']; owner = accounts['owner']
    a.require(owner['username'] != accounts['outsider']['username'] and
        all(isinstance(value, str) and 8 <= len(value) <= 512 for value in
            (owner['username'], owner['password'], accounts['outsider']['username'])),
        'Distinct sealed original HA accounts required')
    def api(method, path, token, body=None):
        headers = {'Authorization':'Bearer ' + token, 'Content-Type':'application/json'}
        return client.request(method, path, json.dumps(body).encode() if body is not None else None, headers)
    def token(code=None, refresh=None):
        payload = {'client_id':'https://' + HOST + '/'}
        if code:
            payload.update({'grant_type':'authorization_code', 'code':code})
        else:
            payload.update({'grant_type':'refresh_token', 'refresh_token':refresh})
        status, raw, _ = client.request('POST', '/auth/token', urlencode(payload).encode(),
            {'Content-Type':'application/x-www-form-urlencoded'})
        a.require(status == 200, 'Original HA token exchange or refresh denied')
        return json.loads(raw, object_pairs_hook=a.unique)['access_token']
    if phase == 'INSTALL':
        status, data, _ = client.request('GET', '/api/onboarding')
        steps = json.loads(data, object_pairs_hook=a.unique)
        a.require(status == 200 and isinstance(steps, list) and
            [item['done'] for item in steps if item['step'] == 'user'] == [False],
            'HA original owner existed before explicit onboarding; no replay')
        a.evidence(request['artifactDirectory'], 'homeassistant-onboarding-intent.json',
            {'invocationId':invocation['invocationId'],'generationId':invocation['binding']['generationId'],
                'username':owner['username'],'noPasswordIncluded':True})
        status, data, _ = client.request('POST', '/api/onboarding/users',
            json.dumps({'name':'Original private owner','username':owner['username'],
                'password':owner['password'], 'client_id':'https://' + HOST + '/',
                'language':'en'}).encode(), {'Content-Type':'application/json'})
        a.require(status == 200 and 'auth_code' in json.loads(data, object_pairs_hook=a.unique),
            'Original HA owner creation uncertain; retain intent')
        owner_token = token(code=json.loads(data, object_pairs_hook=a.unique)['auth_code'])
        a.evidence(request['artifactDirectory'], 'homeassistant-core-config-intent.json',
            {'invocationId':invocation['invocationId'],'step':'core_config'})
        status, _, _ = api('POST','/api/onboarding/core_config',owner_token,{})
        a.require(status in (200,201), 'Original HA core configuration uncertain')
        # The tagged 2026.10.4 guard explicitly requires ALL four original steps.
        # Integration redirects only to the exact already owned hostname; never
        # an unrelated IndieAuth endpoint. A lost acknowledgement is not replayed.
        a.evidence(request['artifactDirectory'], 'homeassistant-integration-intent.json',
            {'invocationId':invocation['invocationId'],'step':'integration','redirectHost':HOST})
        status, result, _ = api('POST','/api/onboarding/integration',owner_token,
            {'client_id':'https://' + HOST + '/', 'redirect_uri':'https://' + HOST + '/'})
        a.require(status == 200 and 'auth_code' in json.loads(result,object_pairs_hook=a.unique),
            'Original HA integration onboarding uncertain; no retry')
        a.evidence(request['artifactDirectory'], 'homeassistant-analytics-intent.json',
            {'invocationId':invocation['invocationId'],'step':'analytics'})
        status, _, _ = api('POST','/api/onboarding/analytics',owner_token,{})
        a.require(status == 200, 'Original HA analytics onboarding uncertain; no retry')
        status, data, _ = client.request('GET','/api/onboarding')
        a.require(status == 200 and {entry['step'] for entry in
            json.loads(data,object_pairs_hook=a.unique) if entry['done'] is True} ==
            {'user','core_config','integration','analytics'},
            'Not all original source HA onboarding steps completed')
    else:
        status, data, _ = client.request('GET', '/api/onboarding')
        a.require(status == 200 and {entry['step'] for entry in
            json.loads(data,object_pairs_hook=a.unique) if entry['done'] is True} ==
            {'user','core_config','integration','analytics'},
            'Original restored Home Assistant onboarding incomplete; never recreate')
    def login(account):
        status, raw, _ = client.request('POST', '/auth/login_flow', json.dumps({
            'client_id':'https://' + HOST + '/', 'handler':['homeassistant', None],
            'redirect_uri':'https://' + HOST + '/'}).encode(), {'Content-Type':'application/json'})
        a.require(status == 200, 'Original HA login flow unavailable')
        flow_id = json.loads(raw, object_pairs_hook=a.unique)['flow_id']
        status, raw, _ = client.request('POST', '/auth/login_flow/' + flow_id,
            json.dumps({'username':account['username'], 'password':account['password']}).encode(),
            {'Content-Type':'application/json'})
        a.require(status == 200, 'Source HA account identity login failed')
        result = json.loads(raw, object_pairs_hook=a.unique)
        a.require(result['type'] == 'create_entry' and 'result' in result,
            'Source HA login did not produce original identity authorization')
        return token(code=result['result'])
    owner_token = login(owner)
    if phase == 'INSTALL':
        a.evidence(request['artifactDirectory'],'homeassistant-outsider-intent.json',
            {'invocationId':invocation['invocationId'],
             'username':accounts['outsider']['username'],'nonAdmin':True})
        created = a.ha_websocket_commands(client, owner_token, [{'type':'config/auth/create',
            'name':'Original restricted private user','local_only':True}])[0]
        outsider_created = created['user']['id']
        a.require(created['user']['is_owner'] is False and outsider_created != '',
            'Original HA outsider unexpectedly obtained owner privilege')
        a.evidence(request['artifactDirectory'], 'homeassistant-outsider-credential-intent.json',
            {'invocationId':invocation['invocationId'],'userId':outsider_created,
             'username':accounts['outsider']['username'],'noPasswordIncluded':True})
        a.ha_websocket_commands(client,owner_token,[{'type':'config/auth_provider/homeassistant/create',
            'user_id':outsider_created,'username':accounts['outsider']['username'],
            'password':accounts['outsider']['password']}])
    registered = a.ha_websocket_commands(client,owner_token,[{'type':'config/auth/list'}])[0]
    matches = [entry for entry in registered if entry['username'] == accounts['outsider']['username']]
    a.require(len(matches) == 1 and matches[0]['is_owner'] is False,
        'Original non-admin HA account absent or became owner')
    outsider_id = matches[0]['id']
    owners = [entry for entry in registered if entry.get('is_owner') is True]
    a.require(len(owners) == 1 and owners[0]['id'] != outsider_id and
        isinstance(owners[0]['id'],str) and owners[0]['id'],
        'Original HA owner identity absent or ambiguous')
    owner_id = owners[0]['id']
    if phase == 'INSTALL': a.require(outsider_id == outsider_created, 'New account identity changed')
    outsider = login(accounts['outsider'])
    denied_status, denied, _ = api('POST','/api/config/core/check_config',outsider,{})
    a.require(denied_status in (401,403) and b'private_probe' not in denied,
        'Non-admin native account can mutate protected HA core settings')
    if phase == 'INSTALL':
        a.evidence(request['artifactDirectory'], 'homeassistant-automation-intent.json',
            {'invocationId':invocation['invocationId'],'entity':'input_boolean.private_probe'})
        status, _, _ = api('POST','/api/services/input_boolean/turn_on',owner_token,
            {'entity_id':'input_boolean.private_probe'})
        a.require(status == 200, 'HA original automation mutation uncertain')
    states = []
    for name in ('input_boolean.private_probe','input_boolean.private_result'):
        status, body, _ = api('GET','/api/states/' + name, owner_token)
        state = json.loads(body, object_pairs_hook=a.unique)
        a.require(status == 200 and state['entity_id'] == name and state['state'] == 'on',
            'Original virtual device and automated result not preserved')
        states.append({'entityId':name, 'state':state['state']})
    history_path = '/api/history/period?filter_entity_id=input_boolean.private_result'
    if phase == 'RESTORE':
        source_event = request['sourceOracle']['originalRecorderEvent']
        a.require(isinstance(source_event,str) and len(source_event) < 128,
            'Original recorder timestamp invalid')
        instant = datetime.fromisoformat(source_event.replace('Z','+00:00'))
        a.require(instant.tzinfo is not None and instant.utcoffset() is not None,
            'Original recorder timestamp has no timezone')
        history_path = ('/api/history/period/' + quote((instant - timedelta(minutes=1)).isoformat(),safe='') +
            '?filter_entity_id=input_boolean.private_result&end_time=' +
            quote((instant + timedelta(minutes=1)).isoformat(),safe=''))
    status, data, _ = api('GET', history_path, owner_token)
    history = json.loads(data, object_pairs_hook=a.unique)
    a.require(status == 200 and any(row['entity_id'] == 'input_boolean.private_result' and
        row['state'] == 'on' for period in history for row in period),
        'Original HA recorder history not read back')
    historical = [row['last_updated'] for period in history for row in period if
        row['entity_id'] == 'input_boolean.private_result' and row['state'] == 'on']
    a.require(historical, 'HA recorder contains no original automated result')
    event = request['sourceOracle']['originalRecorderEvent'] if phase == 'RESTORE' else historical[0]
    notify_id = 'a12_' + invocation['invocationId'].replace('-', '_')
    original_id = request['sourceOracle']['originalNotificationId'] if phase == 'RESTORE' else notify_id
    original_message = (request['sourceOracle']['originalNotificationMessage'] if phase == 'RESTORE' else
        'Original recorder event ' + event + ' notification ' + original_id)
    a.require(isinstance(event,str) and isinstance(original_id,str) and
        event in original_message and original_id in original_message and len(original_message) < 512,
        'Source notification does not identify the genuine original recorder event')
    oracle = {'states': states, 'ownerUsername':owner['username'], 'ownerId':owner_id,
        'outsiderId':outsider_id,'originalRecorderEvent':event,
        'originalNotificationId':original_id,'originalNotificationMessage':original_message}
    if phase == 'RESTORE':
        a.require(event in historical and oracle == request['sourceOracle'],
            'Original HA recorded event or owner was recreated')
        a.ha_notification_over_ws(client, owner_token, original_id, original_message)
    message = original_message if phase == 'INSTALL' else (
        'Restored recorder event ' + event + ' notification ' + notify_id)
    # A fresh notification is allowed in either isolated phase, but its effect is
    # uncertain if the HTTP ACK is lost. Persist the exact one-use intent first.
    a.evidence(request['artifactDirectory'], 'homeassistant-notification-intent.json',
        {'invocationId': invocation['invocationId'], 'phase': phase,
         'notificationId': notify_id, 'messageSha256': a.sha(message.encode())})
    status, _, _ = api('POST','/api/services/persistent_notification/create',owner_token,
        {'message':message,'title':'Private owner proof','notification_id':notify_id})
    a.require(status == 200, 'HA native notification creation uncertain; no retry')
    a.ha_notification_over_ws(client, owner_token, notify_id, message)
    return a.complete(request, oracle, {'ownerUsername':owner['username'], 'ownerId':owner_id,
        'originalRecorderEvent':oracle['originalRecorderEvent'],
        'originalNotificationId':original_id, 'notificationId':notify_id,
        'nonAdminDenied':denied_status}, 'homeassistant-native')

if __name__ == '__main__': a.cli(execute)
