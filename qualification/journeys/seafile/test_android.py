"""Offline tests for evidence parsing; these are not client runs."""
import unittest
from unittest.mock import Mock
from android_vm import SERVER, file_status, transferred
from device_ui import Device


class EvidenceTest(unittest.TestCase):
    def test_disabled_row_applies_to_its_label_not_other_actions(self):
        d=object.__new__(Device)
        d.cmd=Mock(side_effect=[b'UI hierchary dumped to: /data/local/tmp/sea-ui.xml',b'<hierarchy><node enabled="false"><node><node text="Upload file" enabled="true"/></node></node><node text="Cancel" enabled="true"/></hierarchy>'])
        labels={n.get('text'):n.get('enabled') for n in d.nodes() if n.get('text')}
        self.assertEqual({'Upload file':'false','Cancel':'true'},labels)

    def test_file_specific_denial_not_an_outage_or_another_origin(self):
        d=Mock();d.shell.return_value=b'123\n';repo='8902a600-ef48-4fd8-9097-dcc26d6c0534'
        url=f'https://{SERVER}/api2/repos/{repo}/file/detail/?p=%2Ffresh.txt'
        def statuses(log):
            d.cmd.return_value=log.encode()
            return file_status(d,'123',SERVER,repo,'fresh.txt')
        good=f'[<-- 403 {url} (8ms)]'
        self.assertEqual(statuses(good),{403})
        self.assertEqual(statuses(good.replace('detail/','')),{403})
        for bad in (url.replace('fresh.txt','other.txt'),url.replace(SERVER,SERVER+':8443'),url.replace(repo,'7'+repo[1:])):
            self.assertEqual(statuses(f'<-- 403 {bad}'),set())
        self.assertEqual(statuses(f'HTTP FAILED: SSLHandshakeException {url}'),set())
        for code in (200,404,502):self.assertEqual(statuses(f'<-- {code} {url}\n'+good),{403,code})
        with self.assertRaises(RuntimeError):statuses(f'<-- 403 {url}&p=')
        d.shell.return_value=b'456\n'
        with self.assertRaises(RuntimeError):statuses(good)

    def test_downloaded_bytes_require_one_named_file_and_a_valid_digest(self):
        d=Mock();p='/sdcard/Android/media/com.seafile.seadroid2/reader (files)/proof.txt'
        d.shell.side_effect=[(p+'\n').encode(),('a'*64+'  '+p+'\n').encode()];self.assertEqual('a'*64,transferred(d,'proof.txt'))
        for replies in [[(p+'\n'+p+'\n').encode()],[(p+'\n').encode(),('a'*64+'  /other/proof.txt\n').encode()]]:
            d.shell.side_effect=replies
            with self.assertRaises(RuntimeError): transferred(d,'proof.txt')


if __name__=='__main__': unittest.main()
