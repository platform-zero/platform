import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

import owner_prelogin as owner


class OwnerPrelogin(unittest.TestCase):
    def setUp(self):
        self.site = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.slot = self.site/'site-render/slots/site-owner-sub'
        self.slot.parent.mkdir(parents=True)
        self.slot.write_bytes(bytes(range(32)))
        self.subject = str(uuid.UUID(bytes=bytes(range(16)), version=4))
        inputs = self.site/'inputs'
        inputs.mkdir()
        self.hub = inputs/'jupyterhub-hub-settings.json'
        who = 'p0-notebook-owner'
        self.settings = dict(hubOidc=dict(profile='operator-one-notebook-v1', subjects={who:self.subject}),
                             passwords={}, servers={who:{}})
        self.hub.write_text(json.dumps(self.settings))
        self.catalog = inputs/'rss-accounts.json'
        self.feeds = [dict(account='rss_feed_'+str(i)) for i in range(47)]
        self.catalog.write_text(json.dumps(self.feeds))
        self.pin = hashlib.sha256(self.catalog.read_bytes()).hexdigest()
        self.sql = Mock(return_value=True)

    def test_requires_original_assignment_before_social(self):
        with patch.object(owner, 'CATALOG', self.pin):
            self.assertIsNone(owner.prelogin(self.sql, self.site))
        hub, social = self.sql.call_args_list
        self.assertEqual(hub.args, ('jupyterhub', owner.HUB_SQL))
        self.assertEqual(social.args[0], 'mastodon')
        self.assertIn(self.subject, social.args[1])
        for change in [dict(passwords={'alice':'test'}), dict(servers={'notelab':{}}),
                       dict(hubOidc=dict(self.settings['hubOidc'],subjects={'p0-notebook-owner':str(uuid.uuid4())}))]:
            self.sql.reset_mock()
            self.hub.write_text(json.dumps(self.settings | change))
            self.assertEqual(owner.prelogin(self.sql, self.site), 'owner-hub')
            self.sql.assert_not_called()
        self.slot.write_bytes(bytes(16))
        self.assertEqual(owner.prelogin(self.sql, self.site), 'owner-subject')
        self.sql.assert_not_called()

    def test_no_retries_or_error_text(self):
        for result in (False, RuntimeError('not for export')):
            for outcomes, stage in [([result],'owner-hub'), ([True,result],'owner-social')]:
                sql = Mock(side_effect=outcomes)
                with patch.object(owner, 'CATALOG', self.pin):
                    self.assertEqual(owner.prelogin(sql, self.site), stage)
                self.assertEqual(sql.call_count, len(outcomes))
        self.assertEqual(owner.prelogin(self.sql, self.site), 'owner-social')
        self.sql.assert_called_once_with('jupyterhub', owner.HUB_SQL)

    def test_unreviewed_catalog_and_invalid_owner_are_not_query_inputs(self):
        raw = self.catalog.read_bytes()
        with patch.object(owner, 'CATALOG', self.pin):
            for subject in (None, 'wrong', self.subject.upper(), str(uuid.uuid1())):
                with self.assertRaises(ValueError): owner.social_sql(subject, raw)
            with self.assertRaises(ValueError): owner.social_sql(self.subject, raw+b' ')
        for name in ('rss_observer', 'rss_feed_1', "rss_invalid'", 'labowner'):
            raw = json.dumps([dict(account=name), *self.feeds[1:]]).encode()
            with patch.object(owner, 'CATALOG', hashlib.sha256(raw).hexdigest()), self.assertRaises(ValueError):
                owner.social_sql(self.subject, raw)
