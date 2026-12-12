"""Correlate two independent SOGo downloads. Transit headers may legitimately differ."""
from pathlib import Path
import hashlib
import re
import zipfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sogo'))
from check_message import check


def message_id(path, subject, body, filename, sha256, disjoint=False):
    sender, recipient = ('postwriter','postreader') if disjoint else ('alice','bob')
    m = check(path, subject, recipient+'@p0.home.arpa', body, filename, sha256)
    assert [a.addr_spec for a in m['From'].addresses] == [sender+'@p0.home.arpa']
    ids = m.get_all('Message-ID', [])
    assert len(ids) == 1 and re.fullmatch(r'<[^<>\s@]+@[^<>\s@]+>', str(ids[0]))
    return str(ids[0])


def verify(sent, received, subject, body, filename, digest, archive, *, disjoint=False):
    expected = (subject, body, filename, digest, disjoint)
    with zipfile.ZipFile(archive) as z:
        assert z.namelist() == [filename] and 0 < z.getinfo(filename).file_size <= 1_048_576
        assert hashlib.sha256(z.read(filename)).hexdigest() == digest
    original = message_id(sent, *expected)
    assert original == message_id(received, *expected), 'Inbox does not contain the original sent message'
    return original


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Optimized MIME checks are not evidence')
    args = sys.argv[1:]; disjoint = args[:1] == ['--disjoint']
    print(verify(*(args[1:] if disjoint else args), disjoint=disjoint))
