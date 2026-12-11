"""Offline locator tests, not evidence of a phone handoff."""
import contextlib
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.etree.ElementTree import Element, SubElement

from paired import PKG, assignment_checkmark, check_stock_receipt, stock_pair
from stock import cutover_host, visible


class CardTest(unittest.TestCase):
    def setUp(self):
        self.title = 'Water basil 0123456789'
        self.card = Element('node', {'package':PKG, 'bounds':'[28,302][694,495]'})
        for label in ('Daily', self.title, 'taskdoer'):
            SubElement(self.card, 'node', {'text':label, 'bounds':'[80,350][320,410]', 'package':PKG})
        self.action, self.menu = [SubElement(self.card, 'node', {'class':'android.widget.Button', 'bounds':box,
            'package':PKG, 'clickable':'true', 'enabled':'true'}) for box in ('[512,376][602,465]', '[582,400][647,465]')]

    def find(self, title=None):
        return assignment_checkmark(list(self.card.iter()), title or self.title)

    def test_selects_completion_not_adjacent_menu(self):
        self.assertIs(self.find(), self.action)

    def test_other_assignment_not_selected(self):
        with self.assertRaises(RuntimeError): self.find('Water basil 9999999999')
        self.card[2].set('text','another user')
        with self.assertRaises(RuntimeError): self.find()

    def test_no_guess_when_action_is_disabled_or_layout_changes(self):
        self.action.set('enabled','false')
        with self.assertRaises(RuntimeError): self.find()
        self.action.set('enabled','true'); self.menu.set('bounds','[604,376][694,465]')
        with self.assertRaises(RuntimeError): self.find()


class StockTest(unittest.TestCase):
    def test_origin_from_generated_direct_image_only(self):
        self.assertEqual(cutover_host('https://donetick-native.chores.unit.org\n'),'donetick-native.chores.unit.org')
        for record in ('https://donetick-native.p0.home.arpa','https://donetick-native.p0.test','http://donetick-native.x.org',
                       'https://elsewhere.unit.org','https://donetick-native.x.org/z','https://donetick-native.x.org:443',
                       'https://donetick-native.x.org,MAP *','https://donetick-native.x.org@another.org'):
            with self.subTest(record=record), self.assertRaises(ValueError): cutover_host(record+'\n')

    def test_stock_control_must_be_unique_and_visible(self):
        attrs={'package':PKG,'enabled':'true','text':'Mark as done','bounds':'[20,180][400,243]'}
        node=Element('node',attrs); self.assertIs(visible([node],'Mark as done'),node)
        for nodes in ([node,node],[Element('node',dict(attrs,enabled='false'))],
                      [Element('node',dict(attrs,bounds='[0,0][0,0]'))],[Element('node',dict(attrs,package='other'))]):
            with self.assertRaises(RuntimeError): visible(nodes,'Mark as done')

    @staticmethod
    def receipt(n):
        return dict(journey='donetick-phone-to-web',role='taskdoer',task=f'Water basil {n:010x}',previousDue='2026-12-06T12:59:59Z',
                    nextDue='2026-12-07T12:59:59Z',denied=404,editFormDenied=404)

    def test_missing_denial_or_wrong_action_does_not_count(self):
        for override in ({'journey':'donetick-direct-web'},{'editFormDenied':200},{'denied':401},{'role':'other'},
                         {'nextDue':'2026-12-08T12:59:59Z'}):
            with self.assertRaises(RuntimeError): check_stock_receipt(self.receipt(1)|override)

    def test_two_site_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); image=p/'fake'; image.write_bytes(b'unit test');(p/'chore-origin').write_text('https://donetick-native.chores.unit.org\n')
            for results,success in (([self.receipt(1),self.receipt(2)],True),([self.receipt(1),self.receipt(1)],False),([self.receipt(1),RuntimeError('failed')],False)):
                out=StringIO()
                with patch('paired.verify') as verify, patch('paired.fixture',side_effect=lambda *a: contextlib.nullcontext({'PW_SITE':tmp})) as sites, patch('paired.check_android_origin'), patch('paired.paired',side_effect=results), contextlib.redirect_stdout(out):
                    if success: stock_pair(image,p,p/'apk')
                    else:
                        with self.assertRaises(RuntimeError): stock_pair(image,p,p/'apk')
                    verify.assert_called_once_with(p/'apk','stock');self.assertEqual(sites.call_count,2)
                    self.assertTrue(all(call.args==(image,p,'donetick-stock') for call in sites.call_args_list))
                    self.assertEqual('stockSites' in out.getvalue(),success)


if __name__ == '__main__': unittest.main()
