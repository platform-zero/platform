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
