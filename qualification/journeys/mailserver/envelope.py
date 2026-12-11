"""Guest-only transport control. Never issue DATA; SOGo must send the real message."""
import ipaddress
import re
import smtplib
import socket
import ssl
import sys
from pathlib import Path

addr, ca, handoff = sys.argv[1:]
assert ipaddress.IPv4Address(addr).is_private
match = re.fullmatch(r'login=alice\ninitial-password=([a-f0-9]{64})\n', Path(handoff).read_text())
assert match

class LocalSMTP(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        return self.context.wrap_socket(socket.create_connection((addr, port), timeout), server_hostname=host)

with LocalSMTP('mail', 2465, context=ssl.create_default_context(cafile=ca), timeout=15) as smtp:
    smtp.login('alice@p0.home.arpa', match[1])
    assert smtp.mail('alice@p0.home.arpa')[0] == 250
    local, _ = smtp.rcpt('bob@p0.home.arpa')
    remote, reason = smtp.rcpt('relay-check@external.invalid')
    assert local == 250 and 500 <= remote < 600 and b'relay' in reason.lower(), (local, remote)
    assert smtp.rset()[0] == 250
    print(f'local={local} relay={remote}')
