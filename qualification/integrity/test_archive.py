"""Exercise the real age/zstd pipeline and fail-closed publication on small images."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import archive
import generation as g


@unittest.skipUnless(all(shutil.which(tool) for tool in ('age','age-keygen','zstd')), 'requires age and zstd')
class RecoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root/'cuts'
        g.initialize(self.store)
        self.key = self.root/'key'
        self.recipient = self.generate(self.key)
        self.bindings = self.root/'bindings'
        self.bindings.mkdir(mode=0o700)
        self.out = self.root/'encrypted'
        self.copy = self.root/'copy'
        sources, releases = {}, {}
        for role, label in g.LABELS.items():
            data = g.paths(self.root,role)
            sp.run(['qemu-img','create','-q','-f','qcow2',data.image,'16M'],check=True)
            with data.disk.open('xb') as f:
                os.fchmod(f.fileno(),0o600)
                f.truncate(16<<20)
            sp.run(['/usr/sbin/mke2fs','-q','-t','ext4','-F','-L',label,data.disk],check=True)
            sources[role] = data.disk, g.digest(data.disk)
            releases[role] = data.image, g.digest(data.image)
        apps = dict(research=str(uuid4()),parked=str(uuid4()))
        rows,ids = [],[]
        archive.principals.initialize(self.bindings)
        for i, uid in enumerate(sorted(apps.values())):
            actor = dict(issuer='https://issuer.invalid',sub=str(uuid4()))
            rows.append(dict(lane=uid,actor=actor))
            g.durable(self.bindings/(uid+'.json'),g.canonical(rows[-1]))
            label='research' if uid==apps['research'] else 'parked'
            ids.extend([['lane'+uid.replace('-','')[:24],str(i)],['service-account-p0-search-'+label,str(i)]])
            for app, dns in [('searxng','websearch'),('planka','planka')]:
                archive.principals.provision(self.bindings,app,f'https://{dns}.p0.home.arpa',actor,lambda:str(i))
        apps['actors']=hashlib.sha256(g.canonical(rows).rstrip()).hexdigest()
        apps['accounts']=hashlib.sha256(g.canonical(sorted(ids)).rstrip()).hexdigest()
        apps.update(site=str(uuid4()), task='1'*64, notebook='2'*64, matrix='3'*64, issuer='4'*64, shared='5'*64)
        self.apps = apps
        self.proof = dict(apps=apps,version=1,source='6'*64,ledger='7'*64,completion='8'*64)
        self.releases = releases
        self.cut = g.publish(self.store,None,releases,lambda _:True,install=sources,proof=self.proof)
        self.pin = archive.pack(self.store,self.cut,self.bindings,self.out,self.recipient)

    def generate(self,key):
        sp.run(['age-keygen','-o',key],stderr=sp.DEVNULL,check=True)
        return sp.check_output(['age-keygen','-y',key],text=True).strip()

    def test_swapped_principal_not_enough_to_match_set_of_ids(self):
        path=self.bindings/archive.principals.FILE
        rows=json.loads(path.read_bytes())
        for row in rows:
            if row[0]=='planka':row[4]=str(1-int(row[4]))
        path.write_bytes(g.canonical(rows))
        apps=json.loads((self.store/self.cut/'cut.json').read_bytes())['proof']['apps']
        with self.assertRaisesRegex(g.Invalid,'native IDs'):
            archive.records(self.bindings,apps)

    def test_archive_holds_directory_lock_and_rejects_replaced_snapshot(self):
        out = self.root/'interrupted'
        path = self.bindings/archive.principals.FILE
        replacement = self.root/'replacement'
        g.durable(replacement,path.read_bytes())
        stream = archive.stream
        def contend(*args,**kwargs):
            with self.assertRaises(BlockingIOError), g.locked(self.bindings):
                self.fail('registry writer admitted during backup')
            stream(*args,**kwargs)
            if replacement.exists():replacement.replace(path)
        with patch.object(archive,'stream',side_effect=contend), self.assertRaisesRegex(g.Invalid,'backup sources changed'):
            archive.pack(self.store,self.cut,self.bindings,out,self.recipient)
        self.assertFalse((out/'pack.json').exists())
        self.assertEqual(g.selected(self.store)[0],self.cut)

    def test_changed_selection_or_earlier_ciphertext_refuses_final_pack_receipt(self):
        stream = archive.stream
        for changed in ('CURRENT','services.raw.age'):
            out = self.root/('changed-'+changed)
            def replace(*args, **kwargs):
                stream(*args, **kwargs)
                if (out/'services.raw.age').exists() and not (out/'workplace.raw.age').exists():
                    target = (self.store if changed=='CURRENT' else out)/changed
                    twin = self.root/'twin'
                    g.durable(twin, target.read_bytes())
                    twin.replace(target)
            with self.subTest(changed=changed), patch.object(archive,'stream',replace), \
                 self.assertRaisesRegex(g.Invalid,'backup (sources|outputs) changed'):
                archive.pack(self.store,self.cut,self.bindings,out,self.recipient)
            self.assertFalse((out/'pack.json').exists())
            self.assertEqual(g.selected(self.store)[0],self.cut)

    def test_different_device_recipient_or_question_cannot_publish_ready(self):
        import secrets
        other = self.root/'other-key'
        different = self.generate(other)
        fixture = self.root/'device.age'
        question = hashlib.sha256(b'synthetic').hexdigest()
        row = dict(device='0'*16, digest=question, password=secrets.token_urlsafe(32),
                   peer=dict(user='@chatalice:matrix.p0.home.arpa', id='TEST', curve='A'*43, signing='B'*43),
                   room='!room',event='$'+secrets.token_urlsafe(32))
        with fixture.open('xb') as output:
            os.fchmod(output.fileno(),0o600)
            sp.run(['age','-e','-r',self.recipient],input=g.canonical(row),stdout=output,check=True)
        proof = dict(self.proof,apps=dict(self.apps, decrypted=question),device=g.digest(fixture))
        cut = g.publish(self.store,self.cut,self.releases,lambda _:True,proof=proof)
        pack = self.root/'different-recipient'
        pin = archive.pack(self.store,cut,self.bindings,pack,different)
        with self.assertRaisesRegex(g.Invalid, 'authenticate original device'):
            archive.restore(pack,pin,other,self.copy)
        self.assertFalse((self.copy/'READY').exists())
        with self.assertRaisesRegex(g.Invalid, 'different sealed question'):
            archive.verified_device(self.copy, self.key, dict(proof, apps=dict(self.apps, decrypted='0'*64)))
        good = self.root/'same-recipient'
        ok = archive.pack(self.store,cut,self.bindings,good,self.recipient)
        out = self.root/'restored-device'
        self.assertEqual(archive.restore(good,ok,self.key,out),cut)
        self.assertEqual(g.digest(out/'device.age'),g.digest(fixture))

    def test_restored_receipts_must_match_original_bytes_not_just_parsed_ids(self):
        archive.restore(self.out,self.pin,self.key,self.copy)
        folder = self.copy/'bindings'
        receipt = archive.exact(self.out/'pack.json', self.pin)
        archive.check_bindings(folder, receipt, self.apps)
        with (folder/(self.apps['research']+'.json')).open('ab') as file:
            file.write(b'\n')
        self.assertEqual(archive.records(folder, self.apps)[1],receipt['registry'])
        with self.assertRaisesRegex(g.Invalid, 'unreviewed receipt'):
            archive.check_bindings(folder, receipt, self.apps)

    def test_only_the_authenticated_inode_can_be_accepted_after_link(self):
        from contextlib import contextmanager
        publish = g.cold['new_output']
        @contextmanager
        def replace(path):
            with publish(path) as fd:
                yield fd
            if path.name == 'services.raw':
                # Even an exact copy is not the unnamed inode just checked.
                twin = self.root/'twin'
                g.durable(twin, path.read_bytes())
                twin.replace(path)
        with patch.dict(g.cold,new_output=replace), \
             self.assertRaisesRegex(g.Invalid,'changed restored output'):
            archive.restore(self.out,self.pin,self.key,self.copy)
        self.assertFalse((self.copy/'READY').exists())

    def test_unexpected_pack_member_refused_before_destination_claim(self):
        g.durable(self.out/'extra.raw.age',b'not part of this recovery')
        with self.assertRaisesRegex(g.Invalid,'unexpected pack files'):
            archive.restore(self.out,self.pin,self.key,self.copy)
        self.assertFalse(self.copy.exists())

    def test_replaced_identity_or_consumed_pack_input_withholds_ready(self):
        check = archive.check_bindings
        for target in (self.key,self.out/'pack.json',self.out/'services.raw.age'):
            out = self.root/('restored-'+target.name)
            def replace(*args):
                check(*args)
                twin = self.root/'twin'
                g.durable(twin,target.read_bytes())
                twin.replace(target)
            with self.subTest(name=target.name),patch.object(archive,'check_bindings',side_effect=replace), \
                 self.assertRaisesRegex(g.Invalid,'recovery inputs changed'):
                archive.restore(self.out,self.pin,self.key,out)
            self.assertFalse((out/'READY').exists())

    def test_late_disk_replacement_cannot_publish_ready(self):
        check = archive.check_bindings
        def replace(*args):
            check(*args)
            path = self.copy/'disposable/services.raw'
            path.rename(self.root/'earlier')
            g.durable(path, b'other')
        with patch.object(archive, 'check_bindings', side_effect=replace), self.assertRaisesRegex(g.Invalid, 'before READY'):
            archive.restore(self.out,self.pin,self.key,self.copy)
        self.assertFalse((self.copy/'READY').exists())

    def test_unexpected_files_not_in_the_pack_cannot_publish_ready(self):
        check = archive.check_bindings
        for name in ('boot','disposable/extra.raw','bindings/other.json'):
            out = self.root/('unexpected-'+Path(name).name)
            def extra(*args):
                check(*args)
                g.durable(out/name,b'unexpected')
            with self.subTest(name=name), patch.object(archive,'check_bindings',extra), \
                 self.assertRaisesRegex(g.Invalid,'before READY'):
                archive.restore(self.out,self.pin,self.key,out)
            self.assertFalse((out/'READY').exists())

    def test_incomplete_cut_proof_refused_before_restoring_any_files(self):
        cut=archive.exact(self.out/'cut.json',self.cut)
        receipt=archive.exact(self.out/'pack.json',self.pin)
        for problem in ('ledger','completion','shared','truthy version','same lane','unsealed device','malformed digest'):
            proof=dict(self.proof,apps=self.apps.copy())
            if problem=='truthy version':proof['version']=True
            elif problem=='same lane':proof['apps']['parked']=self.apps['research']
            elif problem=='unsealed device':proof['apps']['decrypted']='1'*64
            elif problem=='malformed digest':proof['ledger']='not a digest'
            elif problem=='shared':del proof['apps']['shared']
            else:del proof[problem]
            (self.out/'cut.json').write_bytes(g.canonical(dict(cut,proof=proof)))
            (self.out/'pack.json').write_bytes(g.canonical(dict(receipt,cut=g.digest(self.out/'cut.json'))))
            with self.subTest(problem=problem),self.assertRaises(g.Invalid):
                archive.restore(self.out,g.digest(self.out/'pack.json'),self.key,self.copy)
            self.assertFalse(self.copy.exists())

    def test_boot_is_one_shot_even_when_the_first_readback_fails(self):
        import rehearse
        archive.restore(self.out,self.pin,self.key,self.copy)
        with patch.object(rehearse,'preflight') as admission, patch.object(rehearse,'observe',return_value={}) as observe, \
             patch.object(rehearse,'ledger') as ledger, patch.object(rehearse,'schema') as schema:
            with self.assertRaisesRegex(g.Invalid,'readback differs'):
                archive.boot(self.out,self.pin,self.key,self.copy)
            admission.assert_called_once_with(self.copy)
            with self.assertRaisesRegex(g.Invalid,'never retry'):
                archive.boot(self.out,self.pin,self.key,self.copy)
            observe.assert_called_once_with(self.copy/'disposable',self.copy/'boot',None,completion=self.proof['completion'])
            ledger.assert_not_called();schema.assert_not_called()
        self.assertFalse((self.copy/'boot/checked.json').exists())

    def test_boot_rejects_added_file_before_launch_or_replacement_during_readback(self):
        import rehearse
        archive.restore(self.out,self.pin,self.key,self.copy)
        g.durable(self.copy/'unexpected',b'unexpected')
        with patch.object(rehearse,'preflight'),patch.object(rehearse,'observe') as observe, \
             self.assertRaisesRegex(g.Invalid,'unexpected restored storage'):
            archive.boot(self.out,self.pin,self.key,self.copy)
        observe.assert_not_called()
        self.assertFalse((self.copy/'boot').exists())
        for changed in ('disposable/services.qcow2','disposable/workplace.raw','READY','bindings/principals.json'):
            out=self.root/('during-'+Path(changed).name)
            archive.restore(self.out,self.pin,self.key,out)
            def replace(*_):
                path=out/changed
                twin=self.root/'twin'
                g.durable(twin,path.read_bytes())
                twin.chmod(path.stat().st_mode & 0o777)
                twin.replace(path)
            with self.subTest(changed=changed),patch.object(rehearse,'preflight'), \
                 patch.object(rehearse,'observe',return_value=self.apps),patch.object(rehearse,'ledger'), \
                 patch.object(rehearse,'schema',side_effect=replace),self.assertRaisesRegex(g.Invalid,'during boot'):
                archive.boot(self.out,self.pin,self.key,out)
            self.assertFalse((out/'boot/checked.json').exists())

    def test_restored_boot_routes_version_and_rechecks_bindings_before_receipt(self):
        import rehearse
        for version in (1,2):
            out=self.root/f'restore-{version}'
            cut,pack,pin=self.cut,self.out,self.pin
            if version==2:
                cut=g.publish(self.store,self.cut,self.releases,lambda _:True,proof=dict(self.proof,version=2))
                pack=self.root/'upgraded'
                pin=archive.pack(self.store,cut,self.bindings,pack,self.recipient)
            archive.restore(pack,pin,self.key,out)
            with patch.object(rehearse,'preflight'), patch.object(rehearse,'observe',return_value=self.apps) as observe, \
                 patch.object(rehearse,'ledger') as ledger,patch.object(rehearse,'schema') as schema, \
                 patch.object(archive,'check_bindings',wraps=archive.check_bindings) as check:
                self.assertEqual(archive.boot(pack,pin,self.key,out),cut)
                self.assertEqual(check.call_count,2)
                observe.assert_called_once_with(out/'disposable',out/'boot',None,completion=self.proof['completion'])
                ledger.assert_called_once_with(out/'disposable',out/'boot','recover' if version==1 else 'verify',self.proof['ledger'])
                schema.assert_called_once_with(out/'disposable',out/'boot','db-check' if version==1 else 'db-verify',
                                               self.apps['task'],self.proof['completion'])
            self.assertEqual(json.loads((out/'boot/checked.json').read_bytes())['cut'],cut)

    def test_relocated_sparse_pair(self):
        self.assertEqual(archive.restore(self.out,self.pin,self.key,self.copy), self.cut)
        self.assertEqual(g.digest(self.copy/'READY'),self.cut)
        for name in ['workplace.raw','services.raw']:
            p = self.copy/'disposable'/name
            self.assertLess(p.stat().st_blocks*512,p.stat().st_size)
            self.assertEqual(g.digest(p),g.digest(self.store/self.cut/name))
        with self.assertRaises(FileExistsError):archive.restore(self.out,self.pin,self.key,self.copy)

    def test_wrong_key_and_manifest(self):
        key = self.root/'other'
        self.generate(key)
        with self.assertRaises(g.Invalid):archive.restore(self.out,'f'*64,key,self.copy)
        with self.assertRaises(g.Invalid):archive.restore(self.out,self.pin,key,self.copy)
        self.assertFalse((self.copy/'READY').exists())
        self.assertFalse(list((self.copy/'disposable').iterdir()))

    def test_truncated_second_ciphertext_with_recomputed_outer_pin(self):
        # Test AEAD failure, not merely the outer checksum. No READY, no partial second disk.
        cipher = self.out/'workplace.raw.age'
        cipher.write_bytes(cipher.read_bytes()[:-1])
        file = self.out/'pack.json'
        receipt = json.loads(file.read_bytes())
        receipt['entries']['workplace.raw']['cipher']=g.digest(cipher)
        file.write_bytes(g.canonical(receipt))
        with self.assertRaisesRegex(g.Invalid,'pipeline'):
            archive.restore(self.out,g.digest(file),self.key,self.copy)
        self.assertFalse((self.copy/'READY').exists())
        self.assertFalse((self.copy/'disposable/workplace.raw').exists())
        self.assertEqual(g.selected(self.store)[0],self.cut)
