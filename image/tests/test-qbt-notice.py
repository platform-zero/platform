"""Offline operator preference and encoded startup policy, independent of the operator's HOME."""
import os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
IMAGE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(IMAGE));import qbt_notice

class Notice(unittest.TestCase):
    def test_default_remember_override_revoke(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ,XDG_CONFIG_HOME=work):
            root=Path(work);notice=root/'planka';notice.write_text('Test operator notice.\n');out=root/'record'
            def policy(*options):
                subprocess.run([sys.executable,'-B',IMAGE/'commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',notice,*options,out],check=True)
                s=out.read_text().splitlines();out.unlink();self.assertNotIn('qbt-fixture=temporary-private-original-v1',s);self.assertEqual(s[-1],'Test operator notice.');return s[3]
            self.assertEqual(policy(),'qbittorrent=not-accepted');qbt_notice.remember();qbt_notice.remember()
            self.assertEqual(policy(),'qbittorrent=accept-notice');self.assertEqual(policy('--decline-qbittorrent-notice'),'qbittorrent=not-accepted')
            path=qbt_notice.location();path.chmod(0o644);self.assertFalse(qbt_notice.saved());path.chmod(0o600)
            path.write_bytes(b'not this notice\n');self.assertFalse(qbt_notice.saved());path.unlink();self.assertFalse(qbt_notice.saved())
            self.assertEqual(policy(),'qbittorrent=not-accepted');self.assertEqual(policy('--accept-qbittorrent-notice'),'qbittorrent=accept-notice')

    def test_reviewed_versions_require_separate_exact_records(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ,XDG_CONFIG_HOME=work):
            qbt_notice.remember()
            original=qbt_notice.location()
            self.assertTrue(qbt_notice.saved('5.3.0'))
            self.assertFalse(qbt_notice.saved('5.3.1'))
            qbt_notice.remember('5.3.1'); qbt_notice.remember('5.3.1')
            refreshed=qbt_notice.location('5.3.1')
            self.assertNotEqual(original,refreshed)
            self.assertTrue(qbt_notice.saved('5.3.1'))
            self.assertEqual(original.read_bytes(),qbt_notice.NOTICE)
            self.assertEqual(refreshed.read_bytes().split(b': ',1)[1],original.read_bytes().split(b': ',1)[1])
            refreshed.write_bytes(original.read_bytes())
            self.assertFalse(qbt_notice.saved('5.3.1'))
            self.assertTrue(qbt_notice.saved('5.3.0'))
            with self.assertRaises(FileExistsError): qbt_notice.remember('5.3.1')
            self.assertEqual(refreshed.read_bytes(),original.read_bytes())
            with self.assertRaises(ValueError): qbt_notice.remember('5.3.2')

if __name__=='__main__':unittest.main()
