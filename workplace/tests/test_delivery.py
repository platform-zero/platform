"""Synthetic mail control order, not delivery evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock,patch

import delivery


class NativeMail(unittest.TestCase):
    def exercise(self,receiver,sender):
        with TemporaryDirectory() as name,patch('delivery.runpy.run_path',return_value={'inbox':receiver,'submit':sender}), \
                patch('delivery.ssl.create_default_context'),patch('delivery.socket.create_connection'), \
                patch('delivery.time.sleep'),patch('builtins.print'):
            root=Path(name)
            for filename,login in [('sender','alice'),('reader','bob'),('visitor','outsider')]:
                (root/filename).write_text('login='+login+'\ninitial-password='+'c'*64+'\n')
            delivery.main('10.1.2.3','test',root/'sender',root)

    def test_only_search_may_repeat(self):
        mid='<123@test.invalid>'
        sender=Mock(return_value={'result':{'accepted':True,'messageId':mid}})
        receiver=Mock(side_effect=[{'result':row} for row in [dict(messages=1,unseen=0),dict(matched=False),
                dict(matched=True),dict(messages=2,unseen=1),dict(matched=False)]])
        self.exercise(receiver,sender)
        sender.assert_called_once()
        self.assertEqual([c.args[2:3]+c.args[5:] for c in receiver.call_args_list],
                         [('bob@p0.home.arpa',v) for v in [None,mid,mid,None]]+[('outsider@p0.home.arpa',mid)])

    def test_unknown_acceptance_never_replays(self):
        sender=Mock(side_effect=TimeoutError)
        receiver=Mock(return_value={'result':dict(messages=1,unseen=0)})
        with self.assertRaises(TimeoutError): self.exercise(receiver,sender)
        receiver.assert_called_once();sender.assert_called_once()
