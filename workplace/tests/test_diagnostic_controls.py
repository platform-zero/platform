"""Offline controls: mapped-user seed and same-window cgroup witnesses."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from limits_probe import witness


class Controls(unittest.TestCase):
    def test_no_combining_activity_windows(self):
        zero=dict(usage=0,memory=0,pids=0,throttled=0)
        lane=dict(usage=300000,memory=48<<20,pids=2)
        root=dict(memory=96<<20,throttled=1)
        for sample in ([zero,lane],[lane,zero]):
            self.assertFalse(witness(zero,[zero,zero],root,sample)['bothActive'])
        self.assertFalse(witness(zero,[zero,zero],zero,[lane,lane])['aggregateThrottled'])
        self.assertTrue(all(witness(zero,[zero,zero],root,[lane,lane]).values()))

    def test_joint_handoff_never_aliases_the_two_nonmembers(self):
        sys.path.insert(0,str(HERE.parents[1]/'qualification/journey_core'))
        from disposable_vm import expected_handoff
        chat=expected_handoff('element-sso')
        combined=expected_handoff('element-sso',lane_review=True)
        self.assertEqual(combined-chat,{'forgejo-subs'}|{
            'fj-'+role+'-'+kind for role in ('owner','reader','outsider','nonmember')
            for kind in ('issuer','mailbox')})
        self.assertIn('nonmember-issuer',chat)
        with self.assertRaises(ValueError): expected_handoff('element-direct',lane_review=True)

    def test_private_ext4_seed(self):
        # Exercise the same non-root UID mapping that rejected chown(0) in pair5.
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(['unshare','--user','--map-current-user','--net','--keep-caps',
                            'setpriv','--no-new-privs','--inh-caps=-all','--ambient-caps=-all',
                            sys.executable,'-IB',str(Path(__file__).resolve()),'seed'],
                           check=True,cwd=work,timeout=60,stdout=subprocess.DEVNULL)
            self.assertEqual((Path(work)/'work.raw').stat().st_uid,os.getuid())
            for name in ('ssh/host','ssh/disposable_ca','ssh/policy.json','peer/ca.pem','accounts.json'):
                result=subprocess.check_output(['/usr/sbin/debugfs','-R','stat /'+name,'work.raw'],
                                               cwd=work,stderr=subprocess.DEVNULL)
                self.assertRegex(result,rb'User:\s+0\s+Group:\s+0\s+')
                self.assertRegex(result,rb'Mode:\s+0600\s+')


if __name__=='__main__':
    if sys.argv[1:]==['seed']:
        from diagnostic import seed
        os.umask(0o077)
        Path('fixture.pem').write_text('fixture')
        seed({'test':True},Path('fixture.pem'))
    else:
        unittest.main()
