"""Offline guest admission tests. Only invented records; no site or client receipts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

from actor_guard import OWNER, USED
from catalog import JOURNEYS


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.claims = self.tmp/'claims'; self.claims.mkdir(mode=0o700)
        self.realm = self.tmp/'realm'
        self.realm.write_text(json.dumps({'users':[{'username':user,'id':str(uuid.uuid4())} for user in ('rootactor','writer','reader','visitor')]}))
        self.offer = self.tmp/'offer'; self.offer.mkdir()

    def actor(self, role, issuer, mailbox=None):
        for kind, login in [('issuer',issuer),('mailbox',(mailbox or issuer)+'@p0.home.arpa')]:
            (self.offer/f'{role}-{kind}').write_text('login='+login+'\ninitial-password=unit-test-marker\n')

    def admit(self, roles, expected):
        result = subprocess.run([sys.executable,'-IB',Path(__file__).with_name('actor_guard.py'),self.realm,
                                 self.offer,self.claims,'rootactor',roles], capture_output=True)
        self.assertEqual((result.returncode,result.stdout,result.stderr),(expected,b'',b''))

    def test_owner_under_any_role_never_claims_partial_roster(self):
        self.actor('member-a','writer'); self.actor('visitor','rootactor')
        self.admit('member-a,visitor',OWNER)
        self.assertEqual(list(self.claims.iterdir()),[])
        self.actor('visitor','reader','rootactor'); self.admit('member-a,visitor',OWNER)
        self.assertEqual(list(self.claims.iterdir()),[])

    def test_distinct_actor_allowed_repeated_actor_refused_across_case_roles(self):
        self.actor('owner','writer'); self.admit('owner',0)
        for path in self.offer.iterdir(): path.unlink()
        self.actor('reader','writer'); self.admit('reader',USED)
        self.actor('reader','reader'); self.admit('reader',0)
        ledger=(self.claims/'subjects').read_text().splitlines()
        self.assertEqual(len(ledger),2); self.assertTrue(all(str(uuid.UUID(x))==x for x in ledger))

    def test_malformed_or_unexpected_identity_fails_silently(self):
        self.actor('reader','writer','visitor'); self.admit('reader',1)
        self.actor('reader','writer'); self.actor('extra','visitor'); self.admit('reader',1)
        self.assertEqual(list(self.claims.iterdir()),[])

    def test_guest_checks_precede_case_side_effects_and_serial_export(self):
        script=(JOURNEYS/'seafile/guest.sh').read_text()
        guard=script.index('if python3 -IB "$CREDENTIALS_DIRECTORY/p0-full-actor-check"')
        for action in ('seed_jellyfin_media;;','check_envelope;;','    kt init','printf \'ITEM %s \''):
            self.assertGreater(script.index(action),guard)
        self.assertLess(script.index('[[ ${files[*]} == "${P0_FULL_ITEMS:?}" ]]'),script.index('printf \'ITEM %s \''))
