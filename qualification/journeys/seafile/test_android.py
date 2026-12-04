"""Offline tests for evidence parsing; these are not client runs."""
import unittest
from unittest.mock import Mock
from android_vm import SERVER, refused_request, transferred
from device_ui import Device


class EvidenceTest(unittest.TestCase):
    def test_disabled_row_applies_to_its_label_not_other_actions(self):
        d=object.__new__(Device)
        d.cmd=Mock(side_effect=[b'UI hierchary dumped to: /data/local/tmp/sea-ui.xml',b'<hierarchy><node enabled="false"><node><node text="Upload file" enabled="true"/></node></node><node text="Cancel" enabled="true"/></hierarchy>'])
        labels={n.get('text'):n.get('enabled') for n in d.nodes() if n.get('text')}
        self.assertEqual({'Upload file':'false','Cancel':'true'},labels)

    def test_file_specific_denial_not_an_outage_or_another_origin(self):
        d=Mock();d.shell.return_value=b'123\n';url='https://'+SERVER+'/api2/repos/abc-def/file/detail/?p=%2Ffresh.txt'
        d.cmd.return_value=f'[<-- 403 {url} (8ms)]'.encode();self.assertEqual(403,refused_request(d,'fresh.txt'))
        for line in (f'<-- 404 {url}',f'<-- 502 {url}',f'<-- 403 {url.replace("fresh.txt","other.txt")}',f'<-- 403 {url.replace(SERVER,SERVER+":8443")}',f'HTTP FAILED: SSLHandshakeException {url}'):
            d.cmd.return_value=line.encode()
            with self.assertRaises(RuntimeError): refused_request(d,'fresh.txt')

    def test_downloaded_bytes_require_one_named_file_and_a_valid_digest(self):
        d=Mock();p='/sdcard/Android/media/com.seafile.seadroid2/reader (files)/proof.txt'
        d.shell.side_effect=[(p+'\n').encode(),('a'*64+'  '+p+'\n').encode()];self.assertEqual('a'*64,transferred(d,'proof.txt'))
        for replies in [[(p+'\n'+p+'\n').encode()],[(p+'\n').encode(),('a'*64+'  /other/proof.txt\n').encode()]]:
            d.shell.side_effect=replies
            with self.assertRaises(RuntimeError): transferred(d,'proof.txt')


if __name__=='__main__': unittest.main()
