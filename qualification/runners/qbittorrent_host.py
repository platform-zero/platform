"""Fixed host consumer called by the existing v2 VM cycle. No daemon/CLI/mount.
Generate the original at the owner, outside the receiver. Treat every byte on the
observer port as a candidate observation, never as the expected peer or payload.
"""
import base64
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import time

ROOT=Path(__file__).resolve().parents[2]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
f=module('qbt_fixture',Path(__file__).with_name('qbittorrent_fixture.py'))
actor=module('qbt_actor',ROOT/'image/tests/qbittorrent-actor.py')
need=f.need
IMAGE='d4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346'
PROFILE=b'P0-COMMISSION-QBITTORRENT1'


def policy(path):
    # This is the HUMAN'S complete record. Never synthesize or append consent.
    need(path.is_absolute() and path.resolve(strict=True)==path and path.is_file())
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as fp:
        st=os.fstat(fp.fileno()); need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=49152)
        raw=fp.read(49153); need(len(raw)==st.st_size)
    return policy_record(raw)


def policy_record(raw):
    """Validate retained operator bytes; never author or toggle acceptance."""
    need(type(raw) is bytes)
    lines=raw.split(b'\n'); need(len(raw)<=49152 and len(lines)>=8 and lines[0]==PROFILE and
        lines[1:6]==[b'owner-login=labowner',b'owner-email=labowner@p0.invalid',b'qbittorrent=accept-notice',
                     b'owner-mail=private-delivery',b'qbt-fixture=temporary-private-original-v1'] and lines[-1]==b'' and
        any(x.strip() for x in lines[6:]) and all(all(c.isprintable() and c not in '<>' for c in x.decode('utf8')) and
        not re.match(rb'^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)',x) for x in lines[6:]))
    return raw


def original():
    # Exact QbittorrentPrivatePeer.original v1 single-piece, private, trackerless wire.
    payload=os.urandom(f.LENGTH); torrent,h=actor.metadata(payload)
    need(f.native.parse_torrent(torrent,piece=hashlib.sha1(payload).digest())==(h,f.LENGTH))
    return payload,torrent,h


def file_view(doc):
    need(set(doc)=={'cid','path','data'} and type(doc['data']) is str and len(doc['data'])==174764)
    return dict(cid=doc['cid'],path=doc['path'],bytes=base64.b64decode(doc['data'],validate=True))


def sample(doc):
    data=doc['sample']; need(1<=len(data['links'])<=2 and all(re.fullmatch('[1-9][0-9]{0,8}',k) for k in data['links']))
    return dict(data,links={int(k):v for k,v in data['links'].items()})


def absent(doc,cid):
    return ({cid:doc['cid'],f.PEER:doc['name']},doc['units'],doc['scratch'])


def consume(case,phase,stream):
    f.bound(case,phase); wire=actor.Wire(stream); install=(phase=='first-use')
    if install: payload,torrent,h=original(); extra={}
    else:
        h=f.load(case,f.slot('seed-intent'))['infoHash']; cid=f.load(case,f.slot('stop-intent'))['peer']['cid']; extra={'originalPeer':cid}
    wire.send('begin',phase=phase,nonce=case.pending,hash=h,**extra)
    doc=wire.receive('site'); site=doc['site']; need(doc['image']==IMAGE==case.binding['qbittorrentImageId'] and
         set(doc)==({'site','image','local'} if install else {'site','image'}) and
         site['policySha256']==case.binding['policySha256'] and set(site)=={'site','siteId','policySha256','leafDerSha256'} and
         f.digest(site['leafDerSha256']) and set(site['site'])=={'schemaVersion','disposable','ownerLogin','ownerEmail','subject','caSha256'} and
         site['site']['schemaVersion']==1 and site['site']['disposable'] is True and site['site']['ownerLogin']=='labowner' and
         site['site']['ownerEmail']=='labowner@p0.invalid' and f.digest(site['site']['caSha256']) and
         all(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',u) for u in (site['siteId'],site['site']['subject'])))
    if install:
        need(f.digest(doc['local'])); case.publish('qbt-site.json',site)
        # Same private custody across boots. Not an oracle or part of a public record.
        case.publish('vm/qbt-local.json',doc.pop('local'))
    else: need(site==f.load(case,'qbt-site.json'))
    f.publish(case,phase+'-native-login-intent',phase+'-intent.json'); wire.send('login-intent')
    if install:
        d=wire.receive('empty'); f.seal(case,payload,torrent,IMAGE,d['target'],sample(d),d['net'],d['directory'],d['rows'],d['prefs'])
        wire.send('seed',payload=base64.b64encode(payload).decode(),torrent=base64.b64encode(torrent).decode())
        d=wire.receive('pair'); need(f.digest(d['startedCid']) and d['startedCid']==d['peer']['Id']); f.arm_import(case,d['target'],d['peer'],sample(d),d['net'],file_view(d['file']),d['directory'],d['rows'],d['targetPrefs'],d['seedPrefs'])
        wire.send('seed-import'); d=wire.receive('seed-ready'); row,=d['rows']; need(row['hash']==h and row['name']==f.NAME and row['size']==f.LENGTH and row['progress']==1 and
             all(t['url'] in ('** [DHT] **','** [PeX] **','** [LSD] **') for t in d['trackers']))
        f.publish(case,'receiver-import-intent',f.slot('import-intent'),infoHash=h); wire.send('target-import')
        d=wire.receive('empty-row'); f.arm_attach(case,d['target'],d['peer'],sample(d),d['net'],d['rows'],d['targetPrefs'],d['seedPrefs'],d['trackers'],d['seedTrackers'])
        attach=f.load(case,f.slot('attach-intent')); cid=attach['peerCid']; wire.send('attach',endpoint=attach['endpoint'],cid=cid)
        d=wire.receive('bytes'); f.arm_stop(case,d['target'],d['peer'],sample(d),d['net'],file_view(d['file']),d['peers'],d['rows']); wire.send('stop',cid=cid)
        d=wire.receive('stopped'); f.finish_stop(case,d['stopped'],d['removed'],d['target'],sample(d),d['net'],*absent(d['absence'],cid))
    else:
        d=wire.receive('recovered'); args=(d['target'],sample(d),d['net'],*absent(d['absence'],cid),file_view(d['file']),d['peers'],d['rows'])
        # Recovery cannot close here: the VM still runs under the v2 source lease.
        f.validate_recovered(case,phase,*args)  # do not spend even a UI login on a surrogate target
        case.qbt_read=args
    # Pin the immutable input for the isolated UI child. No passwords in it.
    oracle=f.browser_original(case,phase); f.arm_local_login(case,phase)
    case.publish('qbt-'+phase+'-ui-input.json',dict(original=oracle,owner=f.browser_owner(case,phase),phase=phase,
        phaseIntentSha256=case.pending,siteId=site['siteId'],sourceFence=case.records[f.slot('fence')]))
    wire.send('closed')


def observe(case,phase,work,seconds):
    end=time.monotonic()+seconds; path=work/'qbt.sock'
    need(path.parent==case.root/'vm'/phase)
    with socket.socket(socket.AF_UNIX) as s:
        while True:
            try: s.connect(str(path)); break
            except (FileNotFoundError,ConnectionRefusedError): need(time.monotonic()<end); time.sleep(.1)
        s.settimeout(seconds)
        with s.makefile('rwb') as stream: consume(case,phase,stream)


def source_stat(st):
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600)
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns


def source_identity(case,path):
    need(path==case.root/'vm/site.raw' and path.resolve(strict=True)==path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as fp:
        before=source_stat(os.fstat(fp.fileno())); pin=hashlib.file_digest(fp,'sha256').hexdigest()
        need(before==source_stat(os.fstat(fp.fileno()))==source_stat(path.lstat()))
        return dict(identity=before,sha256=pin)


def close_phase(case,phase,source,cold_sha):
    # Called only after the stock run_phase shutdown/unmount/fsck path and, on
    # RESTORE, AFTER v2 source_fence has verified the lease and released it.
    if phase!='first-use':
        f.recovered(case,phase,*case.qbt_read,stopped_source=cold_sha); del case.qbt_read
    expected=f.load(case,'qbt-'+phase+'-ui-input.json'); ui=json.loads(f.a.protected(case.root/'vm'/phase/'qbt-ui.json',16384),object_pairs_hook=f.a.unique)
    row=ui['row']; original=expected['original']; need(set(ui)=={'inputSha256','row','gatewayOwner','denial','progress','anonymous'} and
        ui['inputSha256']==case.records['qbt-'+phase+'-ui-input.json'] and ui['gatewayOwner']==expected['owner']['subject'] and
        type(ui['denial']) is int and ui['denial']==403 and ui['anonymous']==401 and ui['progress'] in ('100%','100.0%') and
        f.history([row],original,complete=True)==original['addedOn'] and f.custody(case)[0]==f.load(case,f.slot('seed-intent'))['siteSha256'])
    attempt='vm/'+phase+'/qbt-local-attempt.json'; result='vm/'+phase+'/qbt-ui.json'
    raw=f.a.protected(case.root/attempt,16384)
    need(json.loads(raw,object_pairs_hook=f.a.unique)==dict(inputSha256=ui['inputSha256'],phaseIntentSha256=case.pending))
    # Include the original, private DOM projection and spent login in Case.unchanged.
    need(attempt not in case.records and result not in case.records)
    case.records[attempt]=f.a.sha(raw); case.records[result]=f.a.sha(f.a.protected(case.root/result,16384))
    if phase=='reboot': f.publish(case,'source-cut',f.slot('reboot-read'),**source_identity(case,source))
    return case.records[result]


def checked_cut(case,source):
    f.bound(case,'restore')
    need(not case.fenced and source==case.root/'vm/site.raw' and source.resolve(strict=True)==source)
    cut=f.load(case,f.slot('source-cut')); fence=f.load(case,f.slot('fence'))
    reboot=f.load(case,f.slot('reboot-read')); receipt=f.load(case,'reboot-check.json')
    install=f.load(case,'install-result.json'); install_pin=case.records['install-result.json']
    need(install['case']==f.KEY and install['phase']=='INSTALL' and install['invocationId']==case.id and
         install['siteOracleSha256']==case.original and install['phaseIntentSha256']==case.records['first-use-intent.json'] and
         install['strictUiWitnessSha256']==case.records['vm/first-use/qbt-ui.json'] and
         install['originalTransferFenceSha256']==case.records[f.slot('fence')] and
         all(f.load(case,p+'-intent.json')['installResultSha256']==install_pin for p in ('reboot','restore')))
    attempt=case.records['reboot-intent.json']; intent=case.records['case-intent.json']
    need(fence['phaseIntentSha256']==case.records['first-use-intent.json'] and
         fence['previousSha256']==case.records[f.slot('stop-intent')] and
         all(r['caseIntentSha256']==intent for r in (cut,fence,reboot)) and
         cut['phaseIntentSha256']==reboot['phaseIntentSha256']==attempt and
         cut['previousSha256']==case.records[f.slot('reboot-read')] and
         reboot['previousSha256']==case.records[f.slot('fence')])
    need(receipt['case']==f.KEY and receipt['phase']=='reboot' and receipt['invocationId']==case.id and
         receipt['siteOracleSha256']==case.original and receipt['phaseIntentSha256']==attempt and
         receipt['strictUiWitnessSha256']==case.records['vm/reboot/qbt-ui.json'] and
         receipt['originalTransferFenceSha256']==case.records[f.slot('fence')] and
         receipt['targetReadSha256']==case.records[f.slot('reboot-read')] and
         receipt['stoppedSourceCutSha256']==case.records[f.slot('source-cut')])
    identity=source_stat(source.lstat()); pin=cut['sha256']
    need(tuple(cut['identity'])==identity and f.digest(pin))
    return identity,pin


def capture(case,source):
    cut=checked_cut(case,source)
    f.before_snapshot(case,cut[1])
    return cut


@contextmanager
def restore_source(case,source,work,timeout,cold_copy):
    """Prepare an independent disk and recheck the same cut under the restore lease."""
    cut=capture(case,source)  # Journal before allocating a key/archive or the copy.
    disk,identity,pin=cold_copy(work,source,timeout,expected_cut=cut)
    need((identity,pin)==cut and not disk.samefile(source))
    with case.source_fence(source,expected_cut=cut):
        need(checked_cut(case,source)==cut)
        snapshot=f.load(case,f.slot('snapshot-intent'))
        need(snapshot['phaseIntentSha256']==case.pending and snapshot['sourceSha256']==pin and
             snapshot['previousSha256']==case.records[f.slot('reboot-read')])
        yield disk,identity,pin  # Caller must finish the restored phase before returning.
        need(checked_cut(case,source)==cut)
