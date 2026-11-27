#!/usr/bin/python3
"""Read a controller-selected native oracle and observation, never a caller oracle.

The executor and client runtime must independently prove the predecessor result
passed; this domain check does not replace their lifecycle/trust admission.
"""
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
from pathlib import Path
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)


def original(request, service, phase, receipt=None):
    a.require(service in ('homeassistant', 'jellyfin') and phase in ('INSTALL', 'RESTORE'),
        'Foreign original native predecessor')
    ctx = request['context']; invocation = request['invocation']
    source = Path(ctx['sourceNativeOracleFile']); result = Path(ctx['sourceNativeObservationFile'])
    a.require(source.name == 'oracle.json' and result == source.parent / 'native-result.json' and
        a.DIGEST.fullmatch(ctx['sourceNativeOracleSha256']) and
        a.DIGEST.fullmatch(ctx['sourceNativeObservationSha256']),
        'Original native oracle and observation must be co-located protected files')
    raw = a.protected(source); observation = a.protected(result)
    a.require(a.sha(raw) == ctx['sourceNativeOracleSha256'] and
        a.sha(observation) == ctx['sourceNativeObservationSha256'],
        'Original native predecessor raw bytes changed')
    oracle = json.loads(raw, object_pairs_hook=a.unique)
    native = json.loads(observation, object_pairs_hook=a.unique)
    generation = (invocation['binding']['generationId'] if phase == 'INSTALL'
        else receipt['sourceGeneration'])
    assertions = ({'authorization-denial','notification-delivery','virtual-automation'}
        if service == 'homeassistant' else
        {'authorization-denial','media-authorization','synthetic-stream'})
    a.require(native['schemaVersion'] == 2 and native['serviceId'] == service and
        native['surface'] == 'HEADLESS' and native['variant'] == 'NATIVE' and
        native['phase'] == 'INSTALL' and native['generationId'] == generation and
        native['artifacts']['oracle.json'] == ctx['sourceNativeOracleSha256'] and
        set(native['assertions']) == assertions and
        all(value is True for value in native['assertions'].values()) and
        isinstance(oracle, dict), 'Original native observation invalid or from another generation')
    if phase == 'RESTORE':
        a.require(receipt['sourceGeneration'] != receipt['targetGeneration'] and
            receipt['targetGeneration'] == invocation['binding']['generationId'],
            'Restored native predecessor came from the target, not held source')
    if service == 'homeassistant':
        a.require(set(oracle) == {'states','ownerUsername','ownerId','outsiderId',
            'originalRecorderEvent','originalNotificationId','originalNotificationMessage'} and
            oracle['states'] == [{'entityId':name, 'state':'on'} for name in
                ('input_boolean.private_probe','input_boolean.private_result')] and
            all(isinstance(oracle[key],str) and oracle[key] for key in
                ('ownerUsername','ownerId','outsiderId','originalRecorderEvent',
                 'originalNotificationId','originalNotificationMessage')) and
            oracle['originalRecorderEvent'] in oracle['originalNotificationMessage'] and
            oracle['originalNotificationId'] in oracle['originalNotificationMessage'] and
            oracle['ownerId'] != oracle['outsiderId'], 'Missing native original recorder/account identity')
    else:
        a.require(set(oracle) == {'ownerId','outsiderId','itemId','audioSha256','itemName','favorite'} and
            oracle['itemName'] == 'Platform Zero private tone' and oracle['favorite'] is True and
            a.DIGEST.fullmatch(oracle['audioSha256']) and
            all(isinstance(oracle[key],str) and oracle[key] for key in ('ownerId','outsiderId','itemId')) and
            oracle['ownerId'] != oracle['outsiderId'], 'Missing original native media bytes/account/item ID')
    return oracle
