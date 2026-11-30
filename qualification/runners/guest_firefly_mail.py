"""Role-bound first-use delivery primitive for the v2 private custody side only.

The host must open both original, empty mailboxes before starting their UI
flows. No selectable client, issuer, URL, IMAP host or recovery operation.
"""
from contextlib import contextmanager
import hashlib
import re
import guest_owner_mail as mail


@contextmanager
def verification_inbox(phase, role, projection, ca, ca_pin, leaf_pin, password):
    # projection, CA pins and original mailbox slot come from independent site
    # custody (never from the tab). The action JWT is not proof of verification.
    mail.need(phase == 'install' and role in ('holder', 'outsider') and
              hashlib.sha256(ca).hexdigest() == ca_pin and set(projection['people']) == {'holder', 'outsider'})
    rows = [projection['operator'], *projection['people'].values()]
    mail.need(all(len({r[k] for r in rows}) == 3 for k in ('subject', 'login', 'user', 'administration')))
    actor = projection['people'][role]
    mail.need(re.fullmatch(r'[a-z][a-z0-9]{2,23}', actor['login']) and
              re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', actor['subject']))
    recipient = actor['login'] + '@p0.home.arpa'
    with mail._inbox(ca, leaf_pin, password, recipient) as inbox:
        spent = False

        def redeem():
            nonlocal spent
            mail.need(not spent)
            spent = True
            return mail._await_link(inbox, 90, lambda raw: mail._verification_link(
                raw, actor['subject'], recipient, 'firefly-sso'))
        try:
            yield redeem
        finally:
            spent = True
