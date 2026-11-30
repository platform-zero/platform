import contextlib, sqlite3, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import coord as m

class Board(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)/'board'
        self.patch=patch.object(m,'ROOT',self.root);self.patch.start();self.addCleanup(self.patch.stop);m.init();self.c=m.db();self.addCleanup(self.c.close)
        self.c.execute("update flags set v='0'");self.c.commit();self.cfg={'coordinator':{},'workers':{}};self.rev='1'*40
    def enqueue(self,n='wikijs'):
        with self.c:m.change(self.c,n,'ready',self.rev);m.add(self.c,n,self.rev,'/example','2'*64,200)
    def take(self):
        with self.c:return m.claim(self.c,201)
    def test_slot_and_fifo(self):
        self.enqueue();self.enqueue('ntfy');a=self.take();self.assertEqual('wikijs',a['lane']);self.assertIsNone(self.take());
        with self.c:m.finish(self.c,a,'review-needed')
        self.assertEqual('ntfy',self.take()['lane'])
    def test_pause_persists_and_blocks(self):
        self.enqueue();self.c.execute("update flags set v='1'");self.c.commit();self.assertIsNone(self.take());c=m.db();self.assertTrue(m.flag(c));c.close()
        with patch.object(m,'occupant',side_effect=AssertionError):m.tick(self.c,self.cfg)
    def test_ambiguous_slot_never_auto_replaced(self):
        self.enqueue();q=self.take()
        with self.c:m.finish(self.c,q,'uncertain')
        with self.assertRaises(ValueError):self.enqueue('ntfy')
        self.assertIsNone(self.take())
    def test_retry_gets_new_attempt(self):
        self.enqueue();q=self.take()
        with self.c:m.finish(self.c,q,'stopped');m.add(self.c,'wikijs',self.rev,'/example','2'*64,201)
        self.assertIsNone(self.take())
        with self.c:self.assertNotEqual(q['id'],m.claim(self.c,m.NOW()+4000)['id'])
    def test_duplicate_ready_and_clean_idle_do_not_wake(self):
        with patch.object(m,'occupant',return_value='done'),patch.object(m,'herd') as prompt:
            m.tick(self.c,self.cfg);prompt.assert_not_called();m.change(self.c,'wikijs','ready',self.rev);m.change(self.c,'wikijs','ready',self.rev);self.c.commit();self.cfg['coordinator']['pane']='only-this-pane';m.tick(self.c,self.cfg);m.tick(self.c,self.cfg);self.assertEqual(1,prompt.call_count)
    def test_working_coordinator_not_interrupted(self):
        with self.c:m.event(self.c,'wikijs:ready')
        with patch.object(m,'occupant',return_value='working'),patch.object(m,'herd') as prompt:m.tick(self.c,self.cfg);prompt.assert_not_called()
        self.assertEqual(0,self.c.execute('select sent from events').fetchone()[0])
    def test_after_ambiguous_notification_do_not_type_twice(self):
        with self.c:m.event(self.c,'wikijs:ready')
        self.cfg['coordinator']['pane']='test'
        with patch.object(m,'occupant',return_value='idle'),patch.object(m,'herd',side_effect=OSError) as prompt:
            with self.assertRaises(OSError):m.tick(self.c,self.cfg)
            m.tick(self.c,self.cfg);self.assertEqual(1,prompt.call_count)
if __name__=='__main__':unittest.main()
