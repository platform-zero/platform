"""Private host-side dependency for the v2 gate, not a login endpoint or a CLI."""
from contextlib import contextmanager
import re

@contextmanager
def first_delivery(mail, phase, role, subject, ca, leaf_pin, mailbox_key):
    # Open before the first issuer action. No sender credential, resend, or recovery mail.
    if not (phase == 'install' and role in ('alice', 'bob', 'outsider') and
            re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', subject)):
        raise ValueError('Hub first-use mailbox binding refused')
    recipient = role + '@p0.home.arpa'
    try:
        with mail._inbox(ca, leaf_pin, mailbox_key, recipient) as inbox:
            used = False

            def take():
                nonlocal used
                if used:
                    raise ValueError('Hub verification already attempted')
                used = True
                return mail._await_link(inbox, 90, lambda raw: mail._verification_link(raw, subject, recipient, 'p0v3-edge'))

            yield take
    except Exception:
        raise ValueError('Hub private delivery uncertain; no replay') from None
