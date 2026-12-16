"""In-memory IMAP responses only. No sign-in or mailbox access."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, call

inventory = runpy.run_path(str(Path(__file__).resolve().parents[1]/'journeys/sogo/draft_inventory.py'))['inventory']


class Drafts(unittest.TestCase):
    def box(self, count, live, deleted, unseen):
        box = Mock(spec=['select', 'uid'])
        box.select.return_value = 'OK', [count]
        box.uid.side_effect = [('OK',[row]) for row in (live,deleted,unseen)]
        return box

    def test_one_unread_live_draft_and_optional_older_tombstone(self):
        for count, deleted, unseen, state in ((b'1',b'',b'4','single'),
                (b'2',b'1',b'4','deleted-seen'), (b'2',b'1',b'1 4','deleted-unseen')):
            box = self.box(count, b'4', deleted, unseen)
            self.assertEqual(inventory(box), (4,state))
            self.assertEqual(box.mock_calls, [call.select('Drafts',readonly=True),
                call.uid('SEARCH',None,'UNDELETED'),call.uid('SEARCH',None,'DELETED'),call.uid('SEARCH',None,'UNSEEN')])

    def test_failed_examine_or_search_stops_without_retry(self):
        for step in range(4):
            box = self.box(b'1', b'4', b'', b'4')
            if step == 0:
                box.select.return_value = 'NO', [b'1']
            else:
                rows = [('OK', [entry]) for entry in (b'4',b'',b'4')]
                rows[step-1] = 'NO', rows[step-1][1]
                box.uid.side_effect = rows
            with self.assertRaises(ValueError): inventory(box)
            self.assertEqual(box.uid.call_count, step)
            box.select.assert_called_once_with('Drafts', readonly=True)

    def test_ambiguous_members_and_flag_drift_are_not_tombstones(self):
        for args in ((b'2',b'3 4',b'',b'3 4'), (b'2',b'4',b'4',b'4'), (b'2',b'4',b'5',b'4'),
                     (b'2',b'4',b'',b'4'), (b'1',b'4',b'',b''), (b'1',b'4',b'',b'4 5'),
                     (b'1',b'4 4',b'',b'4'), (b'1',b'04',b'',b'4'), (b'1',b'4294967296',b'',b'4'),
                     (b'1',b'4',b'',b'4\n'), (b'1',b'4',b' ',b'4'), (b'1',b'0',b'',b'0'),
                     (b'1',None,b'',b'4'), (b'0',b'',b'',b'')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                inventory(self.box(*args))
