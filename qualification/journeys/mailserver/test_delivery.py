import hashlib
import tempfile
import unittest
import zipfile
from email.message import EmailMessage
from pathlib import Path

from check_delivery import verify


class Downloads(unittest.TestCase):
    def test_separate_messages_and_corruption_are_rejected(self):
        content = b'private parcel\x00'; sha = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            sent,inbox,archive = [Path(tmp)/n for n in ('sent','inbox','payload.zip')]
            m = EmailMessage(); m['From']='alice@p0.home.arpa'; m['To']='bob@p0.home.arpa'
            m['Subject']='Trail'; m['Message-ID']='<parcel@p0.home.arpa>'; m.set_content('A note')
            m.add_attachment(content, maintype='application', subtype='octet-stream',filename='parcel.bin')
            sent.write_bytes(m.as_bytes()); m['Received']='from mail by mail'; inbox.write_bytes(m.as_bytes())
            with zipfile.ZipFile(archive, 'w') as z: z.writestr('parcel.bin', content)
            args = [sent, inbox, 'Trail', 'A note', 'parcel.bin', sha, archive]
            self.assertEqual(verify(*args), '<parcel@p0.home.arpa>')
            # Matching bytes and IDs are not enough if the wrong roster sent them.
            with self.assertRaises(AssertionError): verify(*args, disjoint=True)
            m.replace_header('From','postwriter@p0.home.arpa'); m.replace_header('To','postreader@p0.home.arpa')
            inbox.write_bytes(m.as_bytes())
            with self.assertRaises(AssertionError): verify(*args, disjoint=True)  # original still from Alice
            sent.write_bytes(m.as_bytes()); self.assertEqual(verify(*args, disjoint=True), '<parcel@p0.home.arpa>')
            with self.assertRaises(AssertionError): verify(*args)
            m.replace_header('From','alice@p0.home.arpa'); m.replace_header('To','bob@p0.home.arpa')
            sent.write_bytes(m.as_bytes())
            m.replace_header('Message-ID','<different@p0.home.arpa>'); inbox.write_bytes(m.as_bytes())
            with self.assertRaises(AssertionError): verify(*args)
            inbox.write_bytes(sent.read_bytes());
            with zipfile.ZipFile(archive,'w') as z: z.writestr('parcel.bin', b'changed')
            with self.assertRaises(AssertionError): verify(*args)


if __name__ == '__main__': unittest.main()
