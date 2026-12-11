"""Check the original MIME attachment from SOGo's Download message action."""
from email import policy
from email.parser import BytesParser
from pathlib import Path
import hashlib
import sys


def check(path, subject, recipient, body, filename, digest):
    message = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    assert str(message['Subject']) == subject
    assert [a.addr_spec for a in message['To'].addresses] == [recipient]
    assert message.get_body(preferencelist=('plain',)).get_content().strip() == body
    parts = list(message.iter_attachments())
    assert len(parts) == 1 and parts[0].get_filename() == filename
    assert hashlib.sha256(parts[0].get_payload(decode=True)).hexdigest() == digest
    return message


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Optimized MIME checks are not evidence')
    check(*sys.argv[1:])
