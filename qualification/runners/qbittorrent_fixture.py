"""Owner-side checks for the opted-in qBittorrent v2 Case. No CLI or product transport.

Inputs to each callback are observations from the *same synchronous, isolated*
owner actor, never a browser-provided assertion or a path to an imported receipt.
Case.claim/begin/publish/unchanged and the existing cold_copy/source_fence own
custody and fsync. None of these functions grants authority to start a process.
"""
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re

_spec = importlib.util.spec_from_file_location('qbt_native', Path(__file__).with_name('qbittorrent-native.py'))
native = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(native)
a = native.a
KEY = 'qbittorrent--workflow--web--browser'
OPTION = 'temporary-private-original-v1'
TARGET = 'p0v3-vm-qbittorrent'
PEER = 'p0v3-vm-qbittorrent-private-peer'
DATA = 'p0v3-vm-net-transfer-data'
WEB = 'p0v3-vm-net-transfer-web'
NAME = 'p0v3-original-private.bin'
LENGTH = 131072
PHASES = ('first-use', 'reboot', 'restore')


def need(ok):
    a.require(ok, 'qBittorrent original fixture contract refused')


def digest(value):
    return type(value) is str and a.DIGEST.fullmatch(value) is not None


def bound(case, phase):
    case.unchanged()
    need(case.binding['case'] == KEY and case.binding.get('qbittorrentFixture') == OPTION and
         case.index == PHASES.index(phase) and digest(case.pending) and
         case.pending == case.records[phase+'-intent.json'])
    # Opt-in and candidate/closure/policy must be in the immutable new case,
    # not just added to mutable binding after first use.
    intent = load(case, 'case-intent.json')
    need(intent['mode'] == 'scoped-appliance-browser' and intent['invocationId'] == case.id and
         all(intent[k] == case.binding[k] for k in ('case','qbittorrentFixture','imageSha256',
                                                     'policySha256','manifestSha256','sourceClosureSha256','qbittorrentImageId')))
    phase_intent = load(case, phase+'-intent.json')
    need(phase_intent['invocationId'] == case.id and phase_intent['phase'] == phase and
         phase_intent['caseIntentSha256'] == case.records['case-intent.json'])


def load(case, name):
    raw = a.protected(case.root / name, 16384)
    need(a.sha(raw) == case.records[name])
    return json.loads(raw, object_pairs_hook=a.unique)


def slot(stage):
    return 'qbt-'+stage+'.json'


def publish(case, stage, previous, **data):
    # Case.publish -> v2 qualified-runner.save (O_EXCL + file and directory fsync).
    # Uncertain, partial or completed intents cannot be spent a second time.
    return case.publish(slot(stage), dict(caseIntentSha256=case.records['case-intent.json'],
        phaseIntentSha256=case.pending, previousSha256=case.records[previous], **data))


def custody(case):
    path = case.root/'vm/site-custody.json'
    if not path.exists():
        # Only during original native handshake before the stock browser relay.
        need(case.index == 0 and case.original is None)
        site = load(case,'qbt-site.json')
        raw = json.dumps(site,sort_keys=True,separators=(',',':')).encode()
    else:
        raw = a.protected(path,16384)
        site = json.loads(raw,object_pairs_hook=a.unique)
        if 'qbt-site.json' in case.records: need(site == load(case,'qbt-site.json'))
    need(site['site']['disposable'] is True and site['policySha256'] == case.binding['policySha256'])
    return a.sha(raw), site


def measured(case, sample, phase):
    # Phase nonce from the owner's intent, site from handoff, boot_id and
    # PID->netns symlinks from the same admitted guest collection, not from a page.
    pin, site = custody(case)
    need(sample['phaseIntentSha256'] == case.pending and sample['siteId'] == site['siteId'] and
         re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',sample['bootId']))
    if slot('seed-intent') in case.records:
        seed = load(case,slot('seed-intent'))
        need(seed['siteSha256'] == pin and ((sample['bootId'] == seed['bootId']) == (phase == 'first-use')))
    if phase != 'first-use': need(case.original == pin)
    if phase == 'restore': need(sample['bootId'] != load(case,slot('reboot-read'))['bootId'])
    return pin


def receiver_mounts():
    return {f'/{dest}':'/var/lib/p0/volumes/qbittorrent-'+dest for dest in ('config','downloads')}


def inspect(doc, proc_links, image, *, peer=False):
    """Reduce exact podman inspect + /proc/<inspected pid>/ns/net readlink; no env/log retained."""
    name = PEER if peer else TARGET
    need(doc['Name'].removeprefix('/') == name and digest(doc['Id']) and digest(image) and
         doc['Image'].removeprefix('sha256:') == image and doc['State']['Running'] is True and
         not doc['HostConfig']['PortBindings'] and doc['HostConfig']['Privileged'] is False and
         doc['HostConfig']['ReadonlyRootfs'] is True and not doc['HostConfig']['CapAdd'] and
         doc['Config']['Labels']['io.p0v3.private-deployment'] == 'vm' and doc['Config']['User'] == '1000:1000' and
         doc['Config']['Entrypoint'] == ['/app/qbittorrent-nox'] and doc['Config']['Cmd'] == ['--webui-port=8080'])
    pid = doc['State']['Pid']
    need(type(pid) is int and pid > 1)
    inode = re.fullmatch(r'net:\[([1-9][0-9]{0,19})\]', proc_links['links'][pid])
    need(inode and int(inode[1]) > 1)
    mounts = [(m['Destination'],m['Source']) for m in doc['Mounts'] if m['Type'] == 'bind']
    required = ({'/config':'/run/p0-qbt-peer/config','/downloads':'/run/p0-qbt-peer/downloads'}
                if peer else receiver_mounts())
    scratch = [m['Destination'] for m in doc['Mounts'] if m['Type'] == 'tmpfs']
    need(scratch in ([],['/tmp']) and len(mounts)+len(scratch) == len(doc['Mounts']) and
         len(mounts) == len(required) and dict(mounts) == required)
    if peer:
        need(doc['HostConfig']['RestartPolicy']['Name'] in ('','no'))
    nets = doc['NetworkSettings']['Networks']
    need(set(nets) == ({DATA} if peer else {DATA,WEB}) and digest(nets[DATA]['NetworkID']))
    ip = ipaddress.IPv4Address(nets[DATA]['IPAddress'])
    need(any(ip in ipaddress.IPv4Network(block) for block in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
    return dict(cid=doc['Id'], pid=pid, netns=int(inode[1]), dataNet=nets[DATA]['NetworkID'], ip=str(ip))


def file_bytes(read, process, seed):
    # Fixed actor reads only this regular file under the inspected /downloads mount.
    need(set(read) == {'cid','path','bytes'} and read['cid'] == process['cid'] and
         read['path'] == '/downloads/'+NAME and type(read['bytes']) is bytes and
         len(read['bytes']) == LENGTH and a.sha(read['bytes']) == seed['payloadSha256'])


def private_prefs(prefs):
    need(all(prefs[k] is False for k in ('dht','pex','lsd','upnp')) and
         prefs['web_ui_host_header_validation_enabled'] is True)


def isolated(net, *members):
    # Actual internal network inspect and attached container IDs, not a private-looking address.
    need(net['name'] == DATA and net['internal'] is True and
         all(m['dataNet'] == net['id'] for m in members) and
         set(net['containers']) == {m['cid'] for m in members})


def empty_receiver(receiver,directory,hash_rows):
    need(directory == {'cid':receiver['cid'],'path':'/downloads','entries':[]} and hash_rows == [])


def seal(case, payload, torrent, image, target, proc_links, network, download_entries, hash_rows, target_prefs):
    """Before first peer writer. Consume canonical QbittorrentPrivatePeer.original bytes
    at the owner, never materialize payload on the receiver or inside Chromium."""
    bound(case, 'first-use')
    need(image == case.binding['qbittorrentImageId'] and type(payload) is bytes and len(payload) == LENGTH and type(torrent) is bytes and
         0 < len(torrent) <= 512)
    site_sha = measured(case,proc_links,'first-use')
    need(case.original is None)
    private_prefs(target_prefs)
    info_hash, length = native.parse_torrent(torrent, piece=hashlib.sha1(payload).digest())
    receiver = inspect(target,proc_links,image)
    isolated(network,receiver)
    empty_receiver(receiver,download_entries,hash_rows)
    return publish(case,'seed-intent','first-use-intent.json',image=image,target=receiver,
        siteSha256=site_sha,bootId=proc_links['bootId'],infoHash=info_hash,length=length,
        payloadSha256=a.sha(payload),torrentSha256=a.sha(torrent))


def arm_import(case, target, peer, proc_links, net, seed_bytes, receiver_entries, hash_rows, target_prefs, seed_prefs):
    bound(case,'first-use')
    measured(case,proc_links,'first-use')
    seed = load(case,slot('seed-intent'))
    receiver = inspect(target,proc_links,seed['image'])
    seeder = inspect(peer,proc_links,seed['image'],peer=True)
    need(receiver == seed['target'] and all(receiver[k] != seeder[k] for k in ('cid','pid','netns','ip')))
    empty_receiver(receiver,receiver_entries,hash_rows)
    private_prefs(target_prefs)
    private_prefs(seed_prefs)
    file_bytes(seed_bytes,seeder,seed)
    isolated(net,receiver,seeder)
    return publish(case,'import-intent',slot('seed-intent'),peer=seeder)


def history(rows, seed, *, complete):
    need(type(rows) is list and len(rows) == 1)
    r = rows[0]
    need(r['hash'] == seed['infoHash'] and r['size'] == LENGTH and r['name'] == NAME and
         type(r['added_on']) is int and r['added_on'] > 0 and type(r['progress']) in (int,float) and
         all(type(r[k]) is int and r[k] >= 0 for k in ('downloaded','downloaded_session')) and
         (r['progress'] == 1 and max(r['downloaded'],r['downloaded_session']) >= LENGTH if complete else
          r['progress'] == 0 and r['downloaded'] == r['downloaded_session'] == 0))
    return r['added_on']


def original_pair(case, target, peer, sample, net):
    measured(case,sample,'first-use')
    seed = load(case,slot('seed-intent'))
    receiver = inspect(target,sample,seed['image'])
    seeder = inspect(peer,sample,seed['image'],peer=True)
    isolated(net,receiver,seeder)
    need(receiver == seed['target'] and seeder == load(case,slot('import-intent'))['peer'])
    return seed, receiver, seeder


def arm_attach(case, target, peer, sample, net, rows, target_prefs, seed_prefs, trackers, seed_trackers):
    bound(case,'first-use')
    seed, _, seeder = original_pair(case,target,peer,sample,net)
    for prefs, observed in ((target_prefs,trackers),(seed_prefs,seed_trackers)):
        private_prefs(prefs)
        need(type(observed) is list and
             len(observed) <= 3 and all(r['url'] in ('** [DHT] **','** [PeX] **','** [LSD] **') for r in observed))
    return publish(case,'attach-intent',slot('import-intent'),peerCid=seeder['cid'],
        endpoint=seeder['ip']+':6881',addedOn=history(rows,seed,complete=False))


def arm_stop(case, target, peer, proc_links, net, received, peers, rows):
    bound(case,'first-use')
    seed, receiver, seeder = original_pair(case,target,peer,proc_links,net)
    attach = load(case,slot('attach-intent'))
    need(set(peers) == {attach['endpoint']} and type(peers[attach['endpoint']]['downloaded']) is int and
         peers[attach['endpoint']]['downloaded'] >= LENGTH and history(rows,seed,complete=True) == attach['addedOn'])
    file_bytes(received,receiver,seed)
    return publish(case,'stop-intent',slot('attach-intent'),peer=seeder,target=receiver)


def absent(stopped, target, net, exists_by_key, peer_units, scratch_entries):
    # Keys are the original CID AND fixed name on this site. `container exists`
    # status 1 means missing; status 125, no result or a stopped container fail.
    cid = stopped['peer']['cid']
    need(set(exists_by_key) == {cid,PEER} and all(type(rc) is int and rc == 1 for rc in exists_by_key.values()) and
         peer_units == [] and scratch_entries == [])
    isolated(net,target)


def finish_stop(case, stopped_inspect, removed_cid, target, proc_links, net, exists_by_key, peer_units, scratch_entries):
    bound(case,'first-use')
    stopped = load(case,slot('stop-intent'))
    measured(case,proc_links,'first-use')
    receiver = inspect(target,proc_links,load(case,slot('seed-intent'))['image'])
    need(stopped_inspect['Name'].removeprefix('/') == PEER and stopped_inspect['State']['Running'] is False and
         type(stopped_inspect['State']['Pid']) is int and stopped_inspect['State']['Pid'] == 0 and
         stopped_inspect['Id'] == removed_cid == stopped['peer']['cid'] and receiver == stopped['target'])
    absent(stopped,receiver,net,exists_by_key,peer_units,scratch_entries)
    return publish(case,'fence',slot('stop-intent'),removed=removed_cid,remaining=receiver['cid'])


def browser_owner(case, phase):
    bound(case,phase)
    pin, site = custody(case)
    need(pin == load(case,slot('seed-intent'))['siteSha256'])
    return dict(subject=site['site']['subject'],login=site['site']['ownerLogin'])


def browser_original(case, phase):
    """Projection of the pinned native install chain only; never derive it from the UI."""
    bound(case,phase)
    seed = load(case,slot('seed-intent'))
    attach = load(case,slot('attach-intent'))
    fence = load(case,slot('fence'))
    need(fence['removed'] == attach['peerCid'] and fence['remaining'] == seed['target']['cid'] and
         fence['previousSha256'] == case.records[slot('stop-intent')])
    if phase == 'restore':
        need(load(case,slot('snapshot-intent'))['previousSha256'] == case.records[slot('reboot-read')])
    return dict(infoHash=seed['infoHash'],originalTorrentName=NAME,length=seed['length'],
                downloadSha256=seed['payloadSha256'],torrentSha256=seed['torrentSha256'],addedOn=attach['addedOn'])


def arm_local_login(case, phase):
    oracle = browser_original(case,phase)
    return publish(case,phase+'-app-login-intent',slot('fence'),infoHash=oracle['infoHash'])


def before_snapshot(case, source_sha):
    """Called with the stopped-source digest immediately BEFORE existing cold backup."""
    bound(case,'restore')
    reboot = load(case,slot('reboot-read'))
    need(digest(source_sha) and reboot['previousSha256'] == case.records[slot('fence')] and
         reboot['phaseIntentSha256'] == case.records['reboot-intent.json'])
    return publish(case,'snapshot-intent',slot('reboot-read'),sourceSha256=source_sha)


def validate_recovered(case, phase, target, proc_links, net, exists_by_key, peer_units, scratch_entries,
                       received, peers, rows):
    """Only read observations from the no-policy reboot or source-fenced cold target."""
    need(phase in ('reboot','restore'))
    bound(case,phase)
    measured(case,proc_links,phase)
    seed = load(case,slot('seed-intent'))
    fence = load(case,slot('fence'))
    stopped = load(case,slot('stop-intent'))
    receiver = inspect(target,proc_links,seed['image'])
    absent(stopped,receiver,net,exists_by_key,peer_units,scratch_entries)
    need(fence['previousSha256'] == case.records[slot('stop-intent')] and fence['removed'] == stopped['peer']['cid'] and
         peers == {} and history(rows,seed,complete=True) == load(case,slot('attach-intent'))['addedOn'] and
         rows[0]['downloaded_session'] == 0)
    file_bytes(received,receiver,seed)
    return receiver['cid'],proc_links['bootId']


def recovered(case, phase, *observations, stopped_source=None, **named):
    cid,boot_id = validate_recovered(case,phase,*observations,**named)
    if phase == 'restore':
        need(case.fenced and digest(stopped_source) and load(case,slot('snapshot-intent'))['sourceSha256'] == stopped_source)
    else:
        need(not case.fenced and stopped_source is None)
    return publish(case,phase+'-read',slot('snapshot-intent' if phase=='restore' else 'fence'),
                   target=cid,bootId=boot_id)
