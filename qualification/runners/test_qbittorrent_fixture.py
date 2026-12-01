"""Offline callbacks against a temporary intent journal; no fixture actor/VM/peer."""
from copy import deepcopy
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import appliance_keycloak_case as v2
import qbittorrent_fixture as f
import qbittorrent_host as host
from test_a12_qbittorrent_phase_contract import bencode

save = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/qualified-runner.py'))['save']
IMAGE, RX, TX, NETWORK = (c*64 for c in 'abcd')
PAYLOAD = bytes(range(256))*512
INFO = {b'name':f.NAME.encode(), b'length':f.LENGTH, b'pieces':hashlib.sha1(PAYLOAD).digest(),
        b'piece length':262144, b'private':1}
METADATA = bencode({b'info':INFO})
LINKS = {31:'net:[331]',32:'net:[332]'}
EMPTY = {'cid':RX,'path':'/downloads','entries':[]}
PREFS = dict(dict.fromkeys(('dht','pex','lsd','upnp'),False),web_ui_host_header_validation_enabled=True)


def container(peer):
    mounts = {'/config':'/run/p0-qbt-peer/config','/downloads':'/run/p0-qbt-peer/downloads'} if peer else f.receiver_mounts()
    networks = {f.DATA:{'NetworkID':NETWORK,'IPAddress':('10.0.0.3' if peer else '10.0.0.2')}}
    if not peer: networks[f.WEB] = {}
    return dict(Name=f.PEER if peer else f.TARGET, Id=TX if peer else RX, Image=IMAGE,
                Config={'User':'1000:1000','Labels':{'io.p0v3.private-deployment':'vm'},'Entrypoint':['/app/qbittorrent-nox'],'Cmd':['--webui-port=8080']},
                State={'Pid':32 if peer else 31,'Running':True},HostConfig={'PortBindings':{},'RestartPolicy':{'Name':'no'},
                'Privileged':False,'ReadonlyRootfs':True,'CapAdd':[]},NetworkSettings={'Networks':networks},
                Mounts=[dict(Destination=k,Source=v,Type='bind') for k,v in mounts.items()])


def net(*ids): return dict(name=f.DATA,id=NETWORK,internal=True,containers=dict.fromkeys(ids,{}))
def read(cid): return dict(cid=cid,path='/downloads/'+f.NAME,bytes=PAYLOAD)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        binding = dict(case=f.KEY,qbittorrentFixture=f.OPTION,imageSha256='1'*64,policySha256='2'*64,
                       manifestSha256='3'*64,sourceClosureSha256='4'*64,qbittorrentImageId=IMAGE)
        # Enable only the Case data object for this fixture. No launcher dispatch,
        # admission, real custody record, Case.completed or appliance result.
        with patch.dict(v2.ORIGINS,{f.KEY:'https://qbittorrent.p0.home.arpa/'}):
            self.c = v2.Case(Path(tmp.name)/'sandbox',binding,{'assertions':[],'restoreAssertions':[]},lambda:None,save,None)
            self.c.claim()
        self.c.begin('first-use')
        (self.c.root/'vm').mkdir(mode=0o700)
        self.site_sha = save(self.c.root/'vm/site-custody.json',dict(siteId='synthetic-site',
            policySha256=binding['policySha256'],site=dict(disposable=True,subject='synthetic-sub',ownerLogin='synthetic')))
        self.target,self.peer = container(False),container(True)
        self.row = dict(hash=hashlib.sha1(bencode(INFO)).hexdigest(),name=f.NAME,size=f.LENGTH,
                        added_on=20,progress=0,downloaded=0,downloaded_session=0)
        self.done = dict(self.row,progress=1,downloaded=f.LENGTH)
        self.gone = {f.PEER:1,TX:1}
        self.stopped = dict(self.peer,State={'Running':False,'Pid':0})

    @property
    def sample(self):
        return dict(links=LINKS, phaseIntentSha256=self.c.pending, siteId='synthetic-site',
                    bootId='00000000-0000-4000-8000-00000000000'+str(self.c.index))

    def phase(self,phase):
        # Inject just a phase INTENT to unit-test the callback; the source fence,
        # shutdown/backup/restore and phase completions are not being simulated.
        self.c.index = f.PHASES.index(phase)
        self.c.original = self.site_sha
        self.c.pending = self.c.publish(phase+'-intent.json',dict(phase=phase,invocationId=self.c.id,
            caseIntentSha256=self.c.records['case-intent.json']))

    def seal(self,metadata=METADATA,directory=EMPTY):
        return f.seal(self.c,PAYLOAD,metadata,IMAGE,self.target,self.sample,net(RX),directory,[],PREFS)
    def enroll(self):
        self.seal(); f.arm_import(self.c,self.target,self.peer,self.sample,net(RX,TX),read(TX),EMPTY,[],PREFS,PREFS)
        f.arm_attach(self.c,self.target,self.peer,self.sample,net(RX,TX),[self.row],PREFS,PREFS,[],[])
    def stop(self):
        f.arm_stop(self.c,self.target,self.peer,self.sample,net(RX,TX),read(RX),{'10.0.0.3:6881':{'downloaded':f.LENGTH}},[self.done])
    def fence(self):
        f.finish_stop(self.c,self.stopped,TX,self.target,self.sample,net(RX),self.gone,[],[])
    def recovery(self,phase,**overrides):
        args = dict(target=self.target,proc_links=self.sample,net=net(RX),exists_by_key=self.gone,peer_units=[],
                    scratch_entries=[],received=read(RX),peers={},rows=[self.done]); args.update(overrides)
        return f.recovered(self.c,phase,**args)

    def test_fence_reboot_snapshot_and_read_only_restore(self):
        self.enroll(); self.stop(); self.fence()
        original = f.browser_original(self.c,'first-use')
        self.assertEqual(original['infoHash'],self.row['hash'])
        f.arm_local_login(self.c,'first-use')
        with self.assertRaises(FileExistsError): f.arm_local_login(self.c,'first-use')
        self.phase('reboot'); self.recovery('reboot'); self.phase('restore')
        with self.assertRaises(ValueError): self.seal()
        pin = f.before_snapshot(self.c,'9'*64)
        with self.assertRaises(FileExistsError): f.before_snapshot(self.c,'8'*64)
        with self.assertRaises(ValueError): self.recovery('restore',stopped_source='9'*64)
        self.assertEqual(f.browser_original(self.c,'restore'),original)
        self.c.fenced = True  # branch input, not a simulated lease
        with self.assertRaises(ValueError): self.recovery('restore',stopped_source='8'*64)
        with self.assertRaises(ValueError): self.recovery('restore',stopped_source='9'*64,rows=[dict(self.done,added_on=21)])
        self.recovery('restore',stopped_source='9'*64)
        self.assertEqual(f.load(self.c,f.slot('restore-read'))['previousSha256'],pin)

    def prepare_cut(self, *, wrong_pin=False):
        # Synthetic bytes and observations only. Use the real production receipt
        # publisher, cold copy and lease, but no site initializer, actor or VM.
        image = Path(__file__).resolve().parents[2]/'image'
        with patch.object(sys,'path',[str(image),*sys.path]):
            tr = runpy.run_path(str(image/'test-private-browser-transport.py'))
        self.c.cold = runpy.run_path(str(image/'cold-site.py'))
        source = self.c.root/'vm/site.raw'
        with source.open('xb') as stream:
            stream.truncate(8*1024**2)
        source.chmod(0o600)
        subprocess.run(['/usr/sbin/mke2fs','-q','-F','-t','ext4','-L','P0SITE',source],check=True)
        self.enroll(); self.stop(); self.fence()
        def finish(phase):
            (self.c.root/'vm'/phase).mkdir(mode=0o700)
            self.c.publish(f'vm/{phase}/qbt-local-attempt.json',{'model':phase})
            witness=self.c.publish(f'vm/{phase}/qbt-ui.json',{'model':phase})
            self.c.completed(phase,self.site_sha,witness,None)
        finish('first-use'); self.c.begin('reboot'); self.recovery('reboot')
        cut=host.source_identity(self.c,source)
        if wrong_pin: cut['sha256']='9'*64
        f.publish(self.c,'source-cut',f.slot('reboot-read'),**cut)
        finish('reboot'); self.c.begin('restore')
        return source,tr

    def test_actual_cold_copy_and_fence_share_the_original_cut(self):
        source,tr=self.prepare_cut()
        work=source.parent
        with host.restore_source(self.c,source,work,20,tr['cold_copy']) as (disk,identity,pin):
            self.assertFalse(self.c.fenced)
            self.assertEqual(pin,hashlib.sha256(disk.read_bytes()).hexdigest())
            self.assertEqual((identity,pin),host.checked_cut(self.c,source))
            self.assertFalse(disk.samefile(source))
        self.assertTrue(self.c.fenced)
        self.assertEqual(f.load(self.c,f.slot('snapshot-intent'))['sourceSha256'],pin)
        with self.assertRaises(ValueError):
            host.capture(self.c,source)

    def test_stale_cut_cannot_publish_archive_or_yield_restore(self):
        source,tr=self.prepare_cut(wrong_pin=True)
        with self.assertRaisesRegex(tr['TransportError'],'encrypted cold backup failed'):
            with host.restore_source(self.c,source,source.parent,20,tr['cold_copy']):
                self.fail('stale cut entered restore fence')
        self.assertFalse(self.c.fenced)
        self.assertFalse((source.parent/'site.age').exists())
        self.assertFalse((source.parent/'restored.raw').exists())
        with self.assertRaises(FileExistsError): host.capture(self.c,source)

    def test_changed_source_or_reboot_receipt_refused_before_copy(self):
        source,tr=self.prepare_cut()
        path=self.c.root/'reboot-check.json'
        raw=path.read_bytes(); path.write_bytes(b'{}')
        for expected in ('receipt','source'):
            with self.subTest(expected=expected),self.assertRaises(ValueError):
                with host.restore_source(self.c,source,source.parent,20,tr['cold_copy']):
                    self.fail('changed cut entered restore fence')
            if expected == 'receipt':
                path.write_bytes(raw)
                with source.open('r+b') as stream:stream.write(b'drift')
        self.assertNotIn(f.slot('snapshot-intent'),self.c.records)
        self.assertFalse((source.parent/'recovery.key').exists())

    def test_same_bytes_replacement_under_fence_does_not_close_restore(self):
        source,tr=self.prepare_cut()
        with self.assertRaises(ValueError):
            with host.restore_source(self.c,source,source.parent,20,tr['cold_copy']) as (disk,_,_):
                replacement=source.with_suffix('.replacement')
                replacement.write_bytes(disk.read_bytes()); replacement.chmod(0o600)
                replacement.rename(source)
        self.assertFalse(self.c.fenced)

    def test_seal_must_precede_writes_and_have_no_tracker_or_surrogate(self):
        for metadata in (bencode({b'info':{**INFO,b'pieces':b'z'*20}}),bencode({b'info':INFO,b'announce':b'no'})):
            with self.assertRaises(ValueError): self.seal(metadata)
        with self.assertRaises(ValueError): self.seal(directory=dict(EMPTY,entries=[f.NAME]))
        self.seal()
        with self.assertRaises(FileExistsError): self.seal()

    def test_missing_opt_in(self):
        del self.c.binding['qbittorrentFixture']
        with self.assertRaises(ValueError): self.seal()

    def test_peer_identity_is_inspection_not_an_address(self):
        self.seal()
        for mutation in (lambda p:p.update(Image='7'*64),lambda p:p['State'].update(Pid=31),
                         lambda p:p['NetworkSettings']['Networks'][f.DATA].update(IPAddress='203.0.113.10'),
                         lambda p:p['Mounts'][1].update(Source=f.receiver_mounts()['/downloads'])):
            peer = deepcopy(self.peer); mutation(peer)
            with self.assertRaises(ValueError): f.arm_import(self.c,self.target,peer,self.sample,net(RX,TX),read(TX),EMPTY,[],PREFS,PREFS)
        with self.assertRaises(ValueError): f.arm_import(self.c,self.target,self.peer,self.sample,net(RX,TX,'f'*64),read(TX),EMPTY,[],PREFS,PREFS)
        with self.assertRaises(ValueError): f.arm_import(self.c,self.target,self.peer,self.sample,net(RX,TX),read(TX),EMPTY,[],PREFS,dict(PREFS,dht=True))

    def test_replaced_peer_at_original_address_cannot_arm_attach(self):
        self.seal(); f.arm_import(self.c,self.target,self.peer,self.sample,net(RX,TX),read(TX),EMPTY,[],PREFS,PREFS)
        other = dict(self.peer,Id='e'*64)
        with self.assertRaises(ValueError):
            f.arm_attach(self.c,self.target,other,self.sample,net(RX,other['Id']),[self.row],PREFS,PREFS,[],[])
        self.assertNotIn(f.slot('attach-intent'),self.c.records)

    def test_no_snapshot_from_intent_or_peer_absence_alone(self):
        self.enroll()
        for data in (read(TX),dict(read(RX),bytes=b'x'*f.LENGTH)):
            with self.assertRaises(ValueError):
                f.arm_stop(self.c,self.target,self.peer,self.sample,net(RX,TX),data,{'10.0.0.3:6881':{'downloaded':f.LENGTH}},[self.done])
        self.stop()
        with self.assertRaises(ValueError): f.finish_stop(self.c,self.peer,TX,self.target,self.sample,net(RX),self.gone,[],[])
        self.phase('restore')
        with self.assertRaises((KeyError,OSError)): f.before_snapshot(self.c,'9'*64)
        self.assertNotIn(f.slot('snapshot-intent'),self.c.records)

    def test_recovery_rejects_peer_restart_fresh_download_and_changed_fence(self):
        self.enroll(); self.stop(); self.fence(); old = self.sample; self.phase('reboot')
        for delta in (dict(proc_links=old),dict(proc_links=dict(self.sample,bootId=old['bootId'])),dict(peers={'10.0.0.3:6881':{}}),dict(exists_by_key={TX:125,f.PEER:1}),
                      dict(peer_units=[f.PEER]),dict(scratch_entries=['downloads']),dict(net=net(RX,TX)),
                      dict(rows=[dict(self.done,downloaded_session=f.LENGTH)])):
            with self.assertRaises(ValueError): self.recovery('reboot',**delta)
        (self.c.root/f.slot('fence')).write_bytes(b'{}')
        with self.assertRaises(ValueError): self.recovery('reboot')


if __name__ == '__main__': unittest.main()
