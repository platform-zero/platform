#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import time
from urllib.parse import urlencode
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def parse_torrent(data, *, piece=None):
    """Exact single private torrent info dictionary, never a public magnet/tracker."""
    def item(offset, depth=0):
        a.require(depth < 24 and offset < len(data), 'Unbounded original private torrent')
        start = offset
        if data[offset:offset+1] == b'i':
            end = data.find(b'e',offset+1)
            a.require(end != -1 and re.fullmatch(rb'-?(0|[1-9][0-9]*)',data[offset+1:end]),
                'Malformed original torrent integer')
            return int(data[offset+1:end]),end+1,(start,end+1)
        if data[offset:offset+1] in (b'l',b'd'):
            table = data[offset:offset+1] == b'd'; offset += 1
            values = {} if table else []; previous = None
            while offset < len(data) and data[offset:offset+1] != b'e':
                if table:
                    key,offset,_ = item(offset,depth+1)
                    a.require(isinstance(key,bytes) and (previous is None or previous < key),
                        'Unsorted or duplicate private torrent keys')
                    previous = key
                    value,offset,span = item(offset,depth+1); values[key] = (value,span)
                else:
                    value,offset,_ = item(offset,depth+1); values.append(value)
            a.require(offset < len(data), 'Unterminated private torrent')
            return values if table else values, offset+1, (start,offset+1)
        match = re.match(rb'(0|[1-9][0-9]*):',data[offset:])
        a.require(match is not None, 'Malformed private torrent string')
        count = int(match.group(1)); left = offset+match.end(); right = left+count
        a.require(count <= 1048576 and right <= len(data), 'Oversized private torrent string')
        return data[left:right],right,(start,right)
    torrent,end,_ = item(0)
    a.require(end == len(data) and isinstance(torrent,dict) and set(torrent) == {b'info'},
        'Private transfer must not contact ANY tracker or use additional metadata')
    info,span = torrent[b'info']
    a.require(isinstance(info,dict) and set(info) ==
        {b'length',b'name',b'piece length',b'pieces',b'private'} and info[b'private'][0] == 1 and
        info[b'piece length'][0] == 262144 and isinstance(info[b'pieces'][0], bytes) and
        len(info[b'pieces'][0]) == 20 and (piece is None or info[b'pieces'][0] == piece) and
        info[b'length'][0] == 131072 and info[b'name'][0] == b'p0v3-original-private.bin',
        'Torrent was public or altered original one-piece metadata')
    return hashlib.sha1(data[span[0]:span[1]]).hexdigest(), info[b'length'][0]

def session_cookie(status, body, headers):
    # Selected 5.3.0, daemon port 8080; see commission-observer.sh:verify_qbt.
    cookies = [value.split(';',1)[0] for key,value in headers if key.lower() == 'set-cookie'
        and value.startswith('QBT_SID_8080=')]
    a.require(status == 204 and body == b'' and len(cookies) == 1 and
        re.fullmatch(r'QBT_SID_8080=[A-Za-z0-9+/]{32}',cookies[0]),
        'Original torrent owner session not authenticated')
    return cookies[0]


def imported_original(call, cookie, info_hash, length, *, before):
    # 5.3 can return structured per-file add results. Establish the state
    # transition at the target; neither an HTTP 200 nor a nonempty body proves it.
    path = '/api/v2/torrents/info?hashes=' + info_hash
    for _ in range(1 if before else 20):
        status, body, _headers = call('GET', path, cookie=cookie)
        a.require(status == 200, 'Original torrent import readback denied')
        rows = json.loads(body, object_pairs_hook=a.unique)
        if before:
            a.require(rows == [], 'Original torrent already present before one-use import')
            return
        if rows != []:
            a.require(isinstance(rows,list) and len(rows)==1 and rows[0]['hash']==info_hash and
                rows[0]['name']=='p0v3-original-private.bin' and rows[0]['size']==length and
                rows[0]['progress']==0 and rows[0]['downloaded']==rows[0]['downloaded_session']==0,
                'New original torrent not empty before private peer enrollment')
            return
        time.sleep(.25)  # repeat the read only, never the import
    raise a.Refused('Original torrent import uncertain; no retry')


def original_payload_digest(actual, expected):
    a.require(a.DIGEST.fullmatch(actual) and actual == expected,
        'Target file differs from the sealed original private payload')
    return actual


def execute(request):
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'qbittorrent' and invocation['variant'] == 'NATIVE' and
        invocation['surface'] == 'HEADLESS', 'Foreign native torrent invocation')
    if phase == 'RESTORE': a.startup(request, ['qbittorrent-config-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign source torrent oracle')
    host = a.case_host(request)
    a.qclient_gate(request, host)
    client = a.Https('qbittorrent', context, phase, request=request)
    owner = context['qbittorrent']['owner']
    def call(method,path,body=None,headers=None,cookie=None):
        return client.request(method,path,body,{'Referer':'https://' + host + '/',
            'Origin':'https://' + host, **({'Cookie':cookie} if cookie else {}),
            **(headers or {})})
    status, _, _ = call('GET','/api/v2/torrents/info')
    a.require(status in (401,403), 'Unauthenticated original torrent session was readable')
    status, result, headers = call('POST','/api/v2/auth/login',
        urlencode({'username':owner['username'],'password':owner['password']}).encode(),
        {'Content-Type':'application/x-www-form-urlencoded'})
    cookie = session_cookie(status, result, headers)
    status, config, _ = call('GET','/api/v2/app/preferences',cookie=cookie)
    prefs = json.loads(config, object_pairs_hook=a.unique)
    a.require(status == 200 and all(prefs[name] is False for name in ('dht','pex','lsd','upnp')) and
        prefs['web_ui_host_header_validation_enabled'] is True,
        'Public swarm discovery, port mapping or host validation changed')
    def actor(action, tag, info_hash, torrent_sha):
        a.require(action in ('INSPECT_PEER','READ_DOWNLOADED','STOP_PEER','RESTORED_READ') and
            (phase == 'INSTALL' or action == 'RESTORED_READ') and
            re.fullmatch(r'[a-z][a-z0-9-]{1,63}',tag),
            'No restored peer creation or unreviewed private transfer action')
        target = context['nativeTargets']['qbittorrent']
        binding = {'generationId':invocation['binding']['generationId'],
            'invocationId':invocation['invocationId'], 'caseDirectory':context['hostCaseDirectory'],
            'caseIntentSha256':a.sha(a.protected('/case/intent.json')),
            'caseClaimSha256':a.os.environ['P0V3_NATIVE_CASE_CLAIM_SHA256'],
            'serviceId':'qbittorrent','phase':phase,
            'targetMemberName':target['targetMemberName'],
            'targetFingerprint':target['targetFingerprint']}
        operation='qp-'+a.sha((invocation['invocationId']+'\n'+tag).encode())[:12]
        wire={'operation':operation,'binding':binding,'action':action,
            'infoHash':info_hash,'torrentSha256':torrent_sha,
            'payloadSha256':context['privatePayloadSha256'],
            'originalSourceOracleSha256':context['sourceOracleFileSha256'] if phase == 'RESTORE' else None}
        a.case_bytes('/case',operation+'-request.json',
            (json.dumps(wire,separators=(',',':'),ensure_ascii=True)+'\n').encode())
        result=a.wait_broker(request,operation,'qbittorrent')
        a.require(result['action'] == action and
            result['targetFingerprint'] == target['targetFingerprint'] and
            result['infoHash'] == info_hash and
            result['torrentSha256'] == torrent_sha and
            result['payloadSha256'] == context['privatePayloadSha256'] and
            result['nativeProcessId'] == 'qbittorrent',
            'Real native private peer target/member/image/request lost before transfer')
        return result
    if phase == 'INSTALL':
        torrent = a.protected(context['privateTorrentFile'],1048576)
        a.require(a.sha(torrent) == context['privateTorrentSha256'],
            'Original sealed trackerless torrent changed before one-use transfer')
        info_hash, length = parse_torrent(torrent)
        boundary = b'----p0v3-original-private-torrent'
        body = b'--'+boundary+b'\r\nContent-Disposition: form-data; name="torrents"; filename="original.torrent"\r\nContent-Type: application/x-bittorrent\r\n\r\n'+torrent+b'\r\n--'+boundary+b'--\r\n'
        imported_original(call, cookie, info_hash, length, before=True)
        a.evidence(request['artifactDirectory'],'qbittorrent-original-transfer-intent.json',
            {'invocationId':invocation['invocationId'],'torrentSha256':a.sha(torrent),
                'infoHash':info_hash,'expectedPayloadSha256':context['privatePayloadSha256']})
        status, response, _ = call('POST','/api/v2/torrents/add',body,
            {'Content-Type':'multipart/form-data; boundary='+boundary.decode('ascii')},cookie)
        a.require(status == 200 and (response in (b'Ok.',b'') or
            isinstance(json.loads(response,object_pairs_hook=a.unique),(list,dict))),
            'Original torrent import uncertain; no retry')
        imported_original(call, cookie, info_hash, length, before=False)
        # Exact protected host actor inspects TWO same-image processes and binds the
        # seeder IP; the actual target addPeers call uses this original WebUI session,
        # not a host-minted cookie, caller-provided peer address or tracker URL.
        enrolled=actor('INSPECT_PEER','original-peer',info_hash,a.sha(torrent))
        peer_ip=a.ipaddress.ip_address(enrolled['peerAddress'])
        a.require(enrolled['peerStarted'] is True and peer_ip.version == 4 and peer_ip.is_private and
            enrolled['peerContainerId'] != enrolled['targetContainerId'] and
            enrolled['peerNetnsInode'] != enrolled['targetNetnsInode'] and
            enrolled['peerPort'] == 6881 and enrolled['targetMemberName'] ==
                context['nativeTargets']['qbittorrent']['targetMemberName'],
            'No genuine distinct same-image private seeder entered the owned network')
        body=urlencode({'hashes':info_hash,'peers':str(peer_ip)+':6881'}).encode()
        a.evidence(request['artifactDirectory'],'qbittorrent-original-peer-intent.json',
            {'invocationId':invocation['invocationId'],'infoHash':info_hash,
             'seederContainerId':enrolled['peerContainerId'], 'peerAddress':str(peer_ip),
             'bodySha256':a.sha(body)})
        status, response, _=call('POST','/api/v2/torrents/addPeers',body,
            {'Content-Type':'application/x-www-form-urlencoded'},cookie)
        a.require(status == 200 and response in (b'Ok.',b''),
            'Original native peer injection uncertain; no replay')
    else:
        info_hash = request['sourceOracle']['infoHash']; length = request['sourceOracle']['length']
    history = None
    for _ in range(120 if phase == 'INSTALL' else 1):
        status, response, _ = call('GET','/api/v2/torrents/info?hashes='+info_hash,cookie=cookie)
        found = json.loads(response, object_pairs_hook=a.unique)
        if (status == 200 and len(found) == 1 and found[0]['hash'] == info_hash and
            found[0]['progress'] == 1 and
            max(found[0]['downloaded'],found[0]['downloaded_session']) >= length):
            history = found[0]; break
        if phase == 'INSTALL': time.sleep(1)
    a.require(history is not None and history['dlspeed'] >= 0 and history['name'] == 'p0v3-original-private.bin',
        'Original private peer did not complete a native download')
    status, tracker_body, _ = call('GET','/api/v2/torrents/trackers?hash='+info_hash,cookie=cookie)
    trackers = json.loads(tracker_body,object_pairs_hook=a.unique)
    a.require(status == 200 and all(row['url'].startswith('** [') and row['url'].endswith('] **')
        for row in trackers), 'Public tracker URL appeared in original private torrent')
    # Controller's target-isolation-locked native readback binds actual /downloads bytes;
    # WebUI green progress alone is NOT a successful torrent transfer.
    torrent_sha = context['privateTorrentSha256'] if phase == 'INSTALL' else request['sourceOracle']['torrentSha256']
    peer_result=actor('READ_DOWNLOADED' if phase == 'INSTALL' else 'RESTORED_READ',
        'original-download-bytes',info_hash,torrent_sha)
    if phase == 'INSTALL':
        stopped=actor('STOP_PEER','stopped-before-source-resume',info_hash,torrent_sha)
        a.require(stopped['peerStoppedProofSha256'] and stopped['peerAbsent'] is True,
            'Same-image original peer not durably stopped/fenced before capture')
        peer_result['peerStoppedProofSha256']=stopped['peerStoppedProofSha256']
    readback = peer_result['targetReadback']
    a.require(set(readback) == {'infoHash','size','sha256','isolationProofSha256','containerId'} and
        peer_result['targetGeneration'] == invocation['binding']['generationId'] and
        readback['infoHash'] == info_hash and readback['size'] == length and
        readback['isolationProofSha256'] == context['targetIsolationProofSha256'] and
        readback['containerId'] == peer_result['targetContainerId'] and
        ((phase == 'INSTALL' and re.fullmatch(r'[a-f0-9]{64}',
            peer_result['peerStoppedProofSha256']) is not None) or
         (phase == 'RESTORE' and peer_result['peerAbsent'] is True)),
        'Host actor did not bind original target downloaded bytes and real peer stop/absence')
    oracle = {'infoHash':info_hash,'length':length,'downloadSha256':original_payload_digest(
        readback['sha256'],context['privatePayloadSha256']),
        'torrentSha256':torrent_sha,'originalTorrentName':history['name'],'addedOn':history['added_on']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original private torrent/session/bytes recreated')
    return a.complete(request, oracle, {'infoHash':info_hash,'downloadSha256':readback['sha256'],
        'seeder':peer_result['peerStoppedProofSha256'] if phase == 'INSTALL' else 'no-new-peer',
        'unauthorizedSessionDenied':True}, 'qbittorrent-native')

if __name__ == '__main__': a.cli(execute)
