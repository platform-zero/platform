"""Proposed INSTALL-only private mailbox capability for the pinned issuer worker.
No standalone entry point. Never accepts a URL, client, mailbox, or recipient
from the browser. Only Keycloak can authenticate and consume the action token.
"""
from contextlib import contextmanager
from hashlib import sha256
import re

from native_fixture import require, SUB, VIS


@contextmanager
def first_use_link(core, original, role, ca, leaf_pin, password):
    # `original` is the controller's verified NTFY1 policy + rendered realm/mail
    # projection. It precedes enrollment and is not created by this function.
    require(role in (SUB, VIS) and set(original['actors']) == {SUB, VIS})
    actors = original['actors']; person = actors[role]
    for key, login in ((SUB,'ntfyreader'), (VIS,'ntfyvisitor')):
        a = actors[key]
        require(a['login'] == login and a['email'] == login+'@p0.home.arpa' and
                a['groups'] == ['ntfyweb'] and a['emailVerified'] is False and
                a['requiredActions'] == ['UPDATE_PASSWORD','CONFIGURE_TOTP'] and a['temporary'] is True and
                re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}',a['sub']))
    require(actors[SUB]['sub'] != actors[VIS]['sub'] and sha256(ca).hexdigest() == original['mailCA'] and
            leaf_pin == original['mailLeaf'].encode('ascii') and sha256(password).hexdigest() == person['mailPassword'] and
            actors[SUB]['mailPassword'] != actors[VIS]['mailPassword'])
    with core._inbox(ca, leaf_pin, password, person['email']) as inbox:
        available = True
        def link():
            nonlocal available
            require(available)
            available = False
            return core._await_link(inbox, 90, lambda raw: core._verification_link(
                raw, person['sub'], person['email'], 'p0v3-edge'))
        try:
            yield link
        finally:
            available = False
