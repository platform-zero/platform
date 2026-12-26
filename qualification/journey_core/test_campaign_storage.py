"""Offline controls for storage admission, evidence cutoff and legacy receipts."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'image'), *sys.path]):
    import assurance_storage as storage
    import assurance_retention as retention
    import assurance_campaign as campaign


class CampaignStorage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.args = NS(**{k: self.base / k for k in ('ssd', 'archive', 'workplace_ssd', 'recovery_ssd',
                                                      'services', 'domain', 'workplace', 'baseline', 'android')})
        for path in storage.pools(self.args):
            path.mkdir(mode=0o700)
        self.archive = self.args.archive

    def test_idle_excludes_other_readers_of_immutable_template(self):
        disk = self.base / 'immutable'
        disk.write_bytes(b'template')
        disk.chmod(0o400)
        campaign.idle(disk)
        with disk.open('rb'), self.assertRaises(BlockingIOError):
            campaign.idle(disk)
        campaign.idle(disk)
        link = self.base / 'link'
        link.symlink_to(disk)
        with self.assertRaises(OSError):
            campaign.idle(link)

    def test_image_generation_requires_pinned_inventory_and_table(self):
        import subprocess
        table=b'sample.oci\t'+b'a'*64+b'\n';pin=campaign.sha(table)
        meta=dict(format='pilot-ext4-v1',template='b'*64,guest='c'*64,ids=['a'*64],table=pin,sha256='d'*64)
        unit=self.base/'sample.container';text='[Container]\nImage='+'a'*64+'\nPull=never\n';unit.write_text(text)
        def check(value,volume='d'*64,receipt=None):
            raw=campaign.record(value)
            return campaign.image_generation(raw,dict(image_store=volume,image_receipt=receipt or campaign.sha(raw)),self.base)
        expected=check(meta);self.assertEqual(expected['table'],pin)
        for change in (dict(ids=[]),dict(ids=['a'*64]*2),dict(ids=['e'*64]),dict(table=''),dict(format='other'),dict(extra=True)):
            with self.assertRaises(RuntimeError):check(dict(meta,**change))
        with self.assertRaises(RuntimeError):check(meta,volume='e'*64)
        with self.assertRaises(RuntimeError):check(dict(meta,table='f'*64),receipt=expected['receipt'])
        for bad in (text+'Pull=always\n',text.replace('never','newer'),text+'Image='+'a'*64+'\n'):
            unit.write_text(bad)
            with self.assertRaises(RuntimeError):check(meta)
        unit.unlink()
        with self.assertRaises(RuntimeError):check(meta)
        # Run the installed selector up to (but not including) device access.
        source=(Path(__file__).parents[2]/'image/guest/prepare-site.sh').read_text()
        block=source[source.index('image_store=${'):source.index('        device=/dev/disk/by-id/')]
        script='set -eu; die(){ exit 8; }; bundle=$PWD\n'+block+'        : ;; *) exit 9 ;; esac'
        def select(mode,**env):
            return subprocess.run(['bash','-c',script],cwd=self.base,env=dict(PATH='/usr/bin',P0_IMAGE_STORE=mode,**env)).returncode
        (self.base/'images.tsv').write_bytes(table)
        self.assertEqual(select('embedded'),0)
        self.assertEqual(select('embedded',P0_IMAGE_TABLE_SHA256=pin),8)
        self.assertEqual(select('block-v1'),8)
        self.assertEqual(select('block-v1',P0_IMAGE_TABLE_SHA256=pin),0)
        (self.base/'images.tsv').write_bytes(table+b'\n')
        self.assertEqual(select('block-v1',P0_IMAGE_TABLE_SHA256=pin),8)

    def test_image_store_requires_readonly_clean_pinned_format(self):
        disk = self.base / 'images.raw'
        data = bytearray(2048)
        data[1080:1084] = b'\x53\xef\x01\x00'
        data[1144:1152] = b'P0IMAGES'
        disk.write_bytes(data)
        with patch.object(storage, 'approved') as place:
            with self.assertRaises(RuntimeError):campaign.image_drive(disk)
            disk.chmod(0o400)
            args = campaign.image_drive(disk)
            self.assertIn('format=raw,readonly=on', args[1])
            self.assertIn('serial=p0-images', args[3])
            for index in (1080,1082,1144):
                invalid = data.copy();invalid[index]=0
                disk.chmod(0o600);disk.write_bytes(invalid);disk.chmod(0o400)
                with self.assertRaises(RuntimeError):campaign.image_drive(disk)
            place.assert_called_with(disk)

    def test_physical_separation_and_phase_space(self):
        args = self.args
        devices = {args.workplace_ssd: 'sda', args.recovery_ssd: 'sda'}
        space = {args.archive: 338, args.recovery_ssd: 178}
        with patch.object(storage, 'sata', side_effect=lambda p: devices.get(p, 'sdb')), \
             patch.object(storage.shutil, 'disk_usage', side_effect=lambda p: NS(free=space[p] << 30)):
            def admit(lane=None):return storage.admit(args, 160 << 10, lane)
            self.assertEqual(admit()['phaseBytes']['recovery'], [338 << 30, 178 << 30])
            space[args.archive] -= 1
            with self.assertRaisesRegex(RuntimeError, 'space'):admit('recovery')
            admit('clients')
            space[args.archive] = 178
            space[args.recovery_ssd] = 110
            admit('sibling')
            space[args.recovery_ssd] -= 1
            with self.assertRaisesRegex(RuntimeError, 'space'):admit('sibling')
            admit('edge')
            space[args.archive] -= 1
            with self.assertRaisesRegex(RuntimeError, 'space'):admit('edge')
            for p in (args.baseline, args.archive, args.workplace_ssd, args.recovery_ssd):
                with self.subTest(p=p), patch.dict(devices, {p: 'sdb' if p in devices else 'sda'}):
                    with self.assertRaises(RuntimeError):storage.layout(args)
            with patch.object(args, 'recovery_ssd', args.ssd), self.assertRaisesRegex(RuntimeError, 'overlapping'):
                storage.layout(args)

    def test_nvme_and_rotating_storage_rejected(self):
        for device, rotational in [('nvme0n1', '0'), ('sda', '1'), ('dm-0', '0')]:
            with self.subTest(device=device), patch.object(storage, '_block_device', return_value=Path('/sys/ata3/block') / device), \
                 patch.object(Path, 'read_text', return_value=rotational), self.assertRaises(RuntimeError):
                storage.sata(self.archive)

    def test_reject_foreign_paths_before_lookup(self):
        with patch.object(Path, 'stat', side_effect=AssertionError('unexpected stat')):
            for path in (Path('/mnt/foreign/input'), Path('/mnt/stack/../foreign'), Path('/tmp/fallback')):
                with self.assertRaisesRegex(RuntimeError, 'outside approved'):storage.approved(path)

    def test_successful_client_stays_on_primary_and_legacy_paths_survive(self):
        work = self.archive / 'case' / 'clients'
        work.mkdir(parents=True)
        raw = self.args.ssd / 'ca43-testsite' / 'site.raw'
        storage.private_file(work / 'site.json', storage.record(dict(path=str(raw))))
        self.assertEqual(retention.paths(self.args, work, True)['site'][0], raw)
        with patch.object(self.args, 'recovery_ssd', None):
            self.assertEqual(retention.paths(self.args, work, True)['site'][0], work / 'client.raw')
        self.assertIn(self.args.recovery_ssd, storage.pools(self.args))
        with patch.object(campaign.Campaign, 'fresh', side_effect=RuntimeError('before write')) as create:
            job = object.__new__(campaign.Campaign);job.args = self.args
            with self.assertRaisesRegex(RuntimeError, 'before write'):job.recovery(work)
            create.assert_called_once_with(work, self.args.recovery_ssd)

    def publish(self, i, *, fail=False, held=False, abort=False):
        root = self.archive / f'run-{50-i}'  # lexical order intentionally backwards
        root.mkdir(mode=0o700)
        lane = root / 'clients';lane.mkdir(mode=0o700)
        nonce = f'{i:064x}'
        contract = dict(acceptance=False, mode='coordinated-development',
                        storage=dict(rotation='sealed-iterations-v1', diagnosticsKeep=3),
                        paths=dict(archive=str(self.archive), output=str(root)))
        body = storage.record(dict(contract=contract, nonce=nonce))
        storage.private_file(root / 'contract.json', body)
        pin = storage.sha(body)
        job = NS(nonce=nonce, args=self.args, contract=contract)
        with storage.iteration(job, root, pin):
            for p in ('host.flight.jsonl.gz', 'clients/coordinated.flight.jsonl.gz', 'clients/coordinated.mem',
                      'clients/coordinated.serial.log', 'clients/site.age', 'clients/site.raw', 'clients/unknown.log'):
                storage.private_file(root / p, b'fixture')
            if held:(lane / 'hold').touch()
            if abort:raise TimeoutError('primary failure')
            storage.private_file(lane / 'result.json', storage.record(dict(contract=pin, passed=[] if fail else ['ok'])))
        return root

    def test_last_three_include_negative_and_interrupted_attempts(self):
        first = self.publish(0)
        second = self.publish(1, fail=True)
        with self.assertRaisesRegex(TimeoutError, 'primary failure'):self.publish(2, abort=True)
        self.assertTrue((first / 'host.flight.jsonl.gz').exists())
        self.publish(3)
        old = first / 'clients/coordinated.mem'
        self.assertFalse(old.exists())
        self.assertTrue(retention.matches_proof(old, storage.sha(b'fixture')))
        self.assertFalse(retention.matches_proof(old, 'f'*64))
        self.assertFalse(retention.matches_proof(first / 'clients/coordinated.shutdown', '0'*64))
        self.publish(4)
        self.assertTrue((second / 'clients/coordinated.serial.log').exists())
        for root in (first, second):
            self.assertFalse((root / 'clients/coordinated.flight.jsonl.gz').exists())
            for name in ('unknown.log', 'site.raw', 'site.age', 'result.json'):
                self.assertTrue((root / 'clients' / name).exists())
        self.assertEqual(len(list(self.archive.glob('*/host.flight.jsonl.gz'))), 3)
        (first / 'diagnostics.pruned').write_bytes(b'{}')
        self.assertFalse(retention.matches_proof(old, storage.sha(b'fixture')))

    def test_hold_open_file_and_changed_bytes_block_pruning(self):
        first = self.publish(0, held=True)
        for n in (1, 2, 3):self.publish(n)
        log = first / 'clients/coordinated.mem'
        (first / 'clients/hold').unlink()
        with log.open('rb'), self.assertRaises(OSError):storage.rotate(self.archive)
        self.assertFalse((first / 'diagnostics.pending').exists())
        self.assertTrue((first / 'clients/coordinated.flight.jsonl.gz').exists())
        log.write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'changed diagnostic'):storage.rotate(self.archive)
        self.assertTrue(log.exists())

    def test_preview_and_interrupted_rotation(self):
        first = self.publish(0, held=True)
        for n in (1, 2, 3):self.publish(n)
        self.assertFalse(list(storage.candidates(self.archive)))
        (first / 'clients/hold').unlink()
        rows = list(storage.candidates(self.archive))
        self.assertEqual(len(rows), 1)
        self.assertIn('host.flight.jsonl.gz', rows[0][3])
        self.assertNotIn('clients/site.raw', rows[0][3])
        log = first / 'host.flight.jsonl.gz'
        self.assertTrue(log.exists())
        pending = first / 'diagnostics.pending'
        storage.private_file(pending, b'interrupted')
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):storage.rotate(self.archive)
        self.assertTrue(log.exists())
        self.assertEqual(pending.read_bytes(), b'interrupted')

    def test_no_import_or_deletion_by_name(self):
        foreign = self.archive / 'other';foreign.mkdir(mode=0o700)
        target = foreign / 'host.flight.jsonl.gz';target.write_bytes(b'private')
        first = self.publish(0, held=True)
        for n in (1, 2, 3):self.publish(n)
        (first / 'clients/hold').unlink()
        p = first / 'host.flight.jsonl.gz';p.unlink();p.symlink_to(target)
        with self.assertRaises(OSError):storage.rotate(self.archive)
        self.assertEqual(target.read_bytes(), b'private')
        (self.archive / storage.INDEX / '000000001.json').unlink()
        with self.assertRaisesRegex(RuntimeError, 'sequence'):storage.rotate(self.archive)
