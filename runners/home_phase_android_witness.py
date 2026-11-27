#!/usr/bin/python3
"""Witnesses supported by the actual signed release client and Android OS.

Jellyfin v2.7.3 publishes EXTRA_ITEM_ID as METADATA_KEY_MEDIA_ID in its
RemotePlayerService MediaSession. HA 2026.10.1 has a normal frontend WebView,
not an app-origin HTTP trace export; its original notification is observed in UI.
No logcat/token dumps, WebView debug switches, or invented transport producer.
"""
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
from pathlib import Path
import re
import time
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)


def visible_original_notification(nodes, original):
    """UI evidence of the persisted source notification referencing the original event.

    Caller must navigate the authenticated official app to Notifications first;
    a native API readback of the original recorder event is separately required.
    """
    a.require(isinstance(nodes,list) and len(nodes) in range(1,4097) and
        isinstance(original,dict), 'Missing official app notification view')
    message=original['originalNotificationMessage']
    a.require(isinstance(message,str) and
        original['originalRecorderEvent'] in message and
        original['originalNotificationId'] in message,
        'Source notification is not bound to original event and source identity')
    seen=[(node.get('text','')+' '+node.get('content-desc','')).strip() for node in nodes
        if node.get('package')=='io.homeassistant.companion.android.minimal']
    a.require(any(message in text for text in seen),
        'Official app did not expose original source event notification verbatim')
    return {'originalRecorderEvent':original['originalRecorderEvent'],
        'originalNotificationId':original['originalNotificationId']}


def jellyfin_media_session(dump, package, original):
    """Only an active Android OS MediaSession owned by the pinned package.

    Actual APK v2.7.3 RemotePlayerService.notify calls MediaMetadata.Builder
    .putString(METADATA_KEY_MEDIA_ID, itemId) from EXTRA_ITEM_ID. OS dumpsys
    formatting and app playback mode still require genuine API34/36 verification.
    """
    a.require(package == 'org.jellyfin.mobile' and isinstance(dump,str) and len(dump) <= 1048576,
        'Unbounded or foreign Android media session')
    sections = re.split(r'(?=\bownerPid=\d+\s*,?\s*ownerUid=\d+)', dump)
    matches = []
    for block in sections:
        if not re.search(r'\bpackage=org\.jellyfin\.mobile\b',block) or not re.search(r'\bactive=true\b',block):
            continue
        uid = re.search(r'\bownerUid=(\d+)\b',block)
        media = re.search(r'(?:android\.media\.metadata\.MEDIA_ID|mediaId)=([^,\s}\]]+)',block)
        state = re.search(r'\bstate=PlaybackState\s*\{state=(\d+),\s*position=(\d+),',block)
        title = re.search(r'android\.media\.metadata\.TITLE=([^,}\]]+)',block)
        if uid and media and state and title and int(uid[1]) >= 10000:
            matches.append({'uid':int(uid[1]), 'itemId':media[1], 'state':int(state[1]),
                'positionMs':int(state[2]),'title':title[1].strip()})
    a.require(len(matches) == 1 and matches[0]['itemId'] == original['itemId'] and
        matches[0]['title'] == original['itemName'] and matches[0]['state'] == 3,
        'No unique active official Android session for original media ID and title')
    return matches[0]


def jellyfin_session(rows, original, prior=None):
    """Corroborate app media metadata; arbitrary server state alone is insufficient."""
    a.require(isinstance(rows,list) and len(rows) <= 64, 'Unbounded Jellyfin sessions')
    matches = [row for row in rows if isinstance(row,dict) and
        row.get('UserId') == original['ownerId'] and
        isinstance(row.get('NowPlayingItem'),dict) and
        row['NowPlayingItem'].get('Id') == original['itemId'] and
        row.get('Client') in ('Jellyfin Android', 'Jellyfin Mobile') and
        row.get('IsActive') is True]
    a.require(len(matches) == 1, 'Missing or ambiguous original official app session')
    row = matches[0]; play_state=row.get('PlayState')
    position = play_state.get('PositionTicks') if isinstance(play_state,dict) else None
    a.require(isinstance(position,int) and not isinstance(position,bool) and position >= 0 and
        isinstance(row.get('DeviceId'),str) and len(row['DeviceId']) in range(8,129) and
        isinstance(row.get('Id'),str) and len(row['Id']) in range(8,129) and
        isinstance(row.get('LastPlaybackCheckIn'),str) and row['LastPlaybackCheckIn'],
        'App session lacks bounded device, playback position or check-in')
    record = {'sessionId':row['Id'],'deviceId':row['DeviceId'],
        'positionTicks':position,'checkIn':row['LastPlaybackCheckIn']}
    if prior is not None:
        a.require(record['sessionId'] == prior['sessionId'] and
            record['deviceId'] == prior['deviceId'] and
            record['positionTicks'] > prior['positionTicks'] and
            record['checkIn'] != prior['checkIn'],
            'Original mobile playback did not advance in the SAME device session')
    return record


def jellyfin_playback(request, original, play):
    """Observer logs in once after intent; only the official UI starts playback."""
    ctx = request['context']; invocation = request['invocation']
    a.evidence(request['artifactDirectory'],'jellyfin-session-observer-intent.json',
        {'invocationId':invocation['invocationId'], 'generationId':invocation['binding']['generationId'],
         'ownerId':original['ownerId'],'readOnlySessions':True,'noPasswordIncluded':True})
    client = a.Https('jellyfin',ctx,invocation['binding']['phase'])
    account = ctx['jellyfin']['owner']
    auth = {'Authorization':'MediaBrowser Client="P0 isolated session observer", Device="Observer", '
        'DeviceId="p0-observer-' + invocation['invocationId'] + '", Version="1"',
        'Content-Type':'application/json'}
    status, body, _ = client.request('POST','/Users/AuthenticateByName',
        json.dumps({'Username':account['username'],'Pw':account['password']}).encode(),auth)
    a.require(status == 200, 'Original media observer login denied')
    identity = json.loads(body,object_pairs_hook=a.unique)
    a.require(identity['User']['Id'] == original['ownerId'] and
        isinstance(identity['AccessToken'],str) and len(identity['AccessToken']) >= 16,
        'Original media observer login changed identity')
    auth['Authorization'] += ', Token="' + identity['AccessToken'] + '"'
    def sessions():
        status,body,_ = client.request('GET','/Sessions',headers=auth)
        a.require(status == 200,'Owned media session readback denied')
        return json.loads(body,object_pairs_hook=a.unique)
    play()  # Exactly one already-admitted UI action; never POST playback from observer.
    first_app = jellyfin_media_session(a.android_device(ctx,'shell','dumpsys','media_session'),
        'org.jellyfin.mobile',original)
    first = jellyfin_session(sessions(),original)
    time.sleep(0.7)
    second_app = jellyfin_media_session(a.android_device(ctx,'shell','dumpsys','media_session'),
        'org.jellyfin.mobile',original)
    second = jellyfin_session(sessions(),original,first)
    a.require(first_app['uid'] == second_app['uid'] and
        second_app['positionMs'] > first_app['positionMs'] and
        second_app['positionMs'] < 30000 and second['positionTicks'] < 300000000,
        'Android native player did not advance original private audio with server session')
    return {'itemId':original['itemId'],'deviceId':second['deviceId'],
        'sessionId':second['sessionId'],'androidUid':second_app['uid'],
        'androidPositionMs':second_app['positionMs'],'serverPositionTicks':second['positionTicks']}
