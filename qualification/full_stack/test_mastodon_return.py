"""An Android app handoff is not browser page authority or native login credit."""
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

from failure_steps import step_exit, client_step

with patch.object(sys,'path',sys.path.copy()),patch.dict(sys.modules):
    phone=runpy.run_path(str(Path(__file__).resolve().parents[1]/'journeys/mastodon/android.py'))
button=phone['handoff_button']
browser=phone['BROWSER']


class MastodonReturn(unittest.TestCase):
    def test_notification_denial_waits_for_the_bound_button(self):
        denial=phone['notification_denial'];system=phone['PERMISSIONS']
        question={'package':system,'text':'Allow \u2068Mastodon\u2069 to send you notifications?'}
        action={'package':system,'text':'Don’t allow','enabled':'true',
                'resource-id':system+':id/permission_deny_button'}
        self.assertIs(denial([question,action]),action)
        for nodes in ([question],[action],[question,dict(action,enabled='false')],
                      [question,dict(action,package=browser)],[question,dict(action,text='Allow')]):
            self.assertIsNone(denial(nodes))
        for nodes in ([question,action,action],[dict(question,text='Allow other to send you notifications?'),action]):
            with self.assertRaises(RuntimeError):denial(nodes)

    def test_only_native_mastodon_handoff(self):
        title={'package':browser,'resource-id':browser+':id/message_title',
               'text':'This site wants to open the \u2068Mastodon\u2069 app'}
        action={'package':browser,'resource-id':browser+':id/message_primary_button','text':'Open'}
        self.assertIs(button([title,action]),action)
        for other in (dict(title,package='other'),dict(title,text='This site wants to open the Other app'),
                      dict(title,**{'resource-id':''})):
            self.assertIsNone(button([other,action]))
        self.assertIsNone(button([title,dict(action,**{'resource-id':''})]))
        system=[dict(package='android',text=t) for t in ('Mastodon','Just once','Always')]
        self.assertIs(button(system),system[1])
        for tree in ([title,action,action],[title,title,action],[title,action,*system]):
            with self.assertRaises(RuntimeError):button(tree)
        case=('mastodon','stock-android')
        for stage in ('native-permission','native-chooser','native-confirm','native-browser','native-app','native-other'):
            self.assertEqual(client_step(case,step_exit(case,stage)),stage)
            self.assertEqual(step_exit(('mastodon','web'),stage),1)
