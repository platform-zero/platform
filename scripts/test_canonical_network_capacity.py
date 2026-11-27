import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

p = Path(__file__).with_name('canonical-network-capacity.py')
spec = importlib.util.spec_from_file_location('canonical_capacity', p)
cap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cap)


class CapacityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name) / 'runtime-stores' / 'canonical-v2'
        self.networks = self.store / 'networks'
        for directory in (self.store.parent, self.store, self.networks):
            directory.mkdir(mode=0o700)
        module = b'test fixture module only\n'
        digest = hashlib.sha256(module).hexdigest()
        substitute = patch.object(cap, 'MODULE_SHA256', digest); substitute.start(); self.addCleanup(substitute.stop)
        self.put(self.store/'containers.conf', module); self.put(self.store/'ready', (digest+'\n').encode())

    @staticmethod
    def put(path, raw):
        path.write_bytes(raw)
        path.chmod(0o644)  # temp fixtures only

    def network(self, n, subnet):
        body = {'name':f'test-{n}', 'id':f'{n:064x}', 'subnets':[{'subnet':subnet}]}
        self.put(self.networks / f'test-{n}.json', json.dumps(body).encode())

    def run_report(self, count=37, proposed=(), get_host=lambda: set()):
        return cap.run(count, proposed, self.store, get_host, os.getuid())

    def test_full_old_range_additive_proposal_does_not_install_or_mutate(self):
        for n in range(256): self.network(n+1, f'10.203.{n}.0/24')
        initial = sorted(self.networks.iterdir())
        report = self.run_report(proposed=['172.16.32.0/20:26'])
        self.assertEqual((report['current']['status'],report['current']['shortfall']),('SHORTAGE',45))
        self.assertEqual((report['projected']['status'],report['projected']['observedFreeSlots']),('ENOUGH_SLOTS',64))
        self.assertFalse(report['admission']); self.assertFalse((self.store/'network-pools.json').exists())
        self.assertEqual(initial,sorted(self.networks.iterdir()))

    def test_intersecting_hosts_and_networks_count_distinct_slots(self):
        self.network(1, '10.203.16.0/22')
        h = cap.host_prefixes([{'dst':'default'},{'dst':'10.203.17.3'},{'dst':'10.203.21.200'}],
                             [{'addr_info':[{'family':'inet','local':'10.203.20.222','prefixlen':24}]}],
                             [{'src':'all'},{'src':'10.203.21.0/24'},{'dst':'10.203.0.0/29'}])
        row = self.run_report(0, get_host=lambda:h)['current']['pools'][0]
        self.assertEqual((row['configuredSlots'],row['extraHostConflictSlots'],row['freeSlots']),(4,3,249))

    def test_read_enrolled_supplement_headroom_at_boundary(self):
        self.put(self.store/'network-pools.json', b'{"schemaVersion":1,"pools":[{"base":"172.16.0.0/24","size":28}]}')
        self.assertEqual(self.run_report(264)['current']['status'],'ENOUGH_SLOTS')
        self.assertEqual(self.run_report(265)['current']['shortfall'],1)

    def test_refuse_bad_ranges_duplicates_and_ambiguous_or_drifting_inventory(self):
        for pool in ('172.16.0.1/24:28','172.16.0.0/29:28','192.0.2.0/24:26','10.203.4.0/24:26',
                     '10.204.0.0/24:28','100.64.0.0/10:24','172.16.0.0/16:30','10.0.0.0/8:28'):
            with self.subTest(pool=pool),self.assertRaises(ValueError): self.run_report(proposed=[pool])
        with self.assertRaisesRegex(ValueError,'overlapping'): self.run_report(proposed=['172.16.0.0/22:24','172.16.1.0/24:26'])
        with self.assertRaisesRegex(ValueError,'local state'):
            self.run_report(proposed=['172.16.0.0/22:24'],get_host=lambda:{cap.V4('172.16.1.2/32')})
        views=iter([set(),{cap.V4('10.0.0.0/8')}])
        with self.assertRaisesRegex(ValueError,'drift'): self.run_report(get_host=lambda:next(views))
        self.network(2,'10.203.0.0/24')
        (self.networks/'bad.json').symlink_to(self.networks/'test-2.json')
        with self.assertRaises(OSError): self.run_report()

    def test_invalid_or_inaccessible_policy_never_falls_back_to_default(self):
        self.put(self.store/'network-pools.json',b'{"schemaVersion":1,"schemaVersion":1,"pools":[]}')
        with self.assertRaisesRegex(ValueError,'duplicate JSON'): self.run_report()
        with patch.object(cap,'guarded_read',side_effect=PermissionError()):
            with self.assertRaises(PermissionError): self.run_report()
        self.put(self.store/'ready',b'0'*64+b'\n')
        with self.assertRaisesRegex(ValueError,'module or ready'): self.run_report()

    def test_cli_returns_shortage_even_for_successful_proposal_and_unknown_on_error(self):
        for status, rc in [('ENOUGH_SLOTS',0),('SHORTAGE',1)]:
            with patch('sys.argv',[str(p),'--needed','37']), patch.object(cap,'run',return_value={'current':{'status':status},'projected':{'status':'ENOUGH_SLOTS'}}), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cap.main(),rc)
        with patch('sys.argv',[str(p),'--needed','37']), patch.object(cap,'run',side_effect=PermissionError('private')), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cap.main(),2); self.assertNotIn('private',out.getvalue()); self.assertEqual(json.loads(out.getvalue())['status'],'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
