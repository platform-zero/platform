"""Offline locator tests, not evidence of a phone handoff."""
import contextlib
import hashlib
from io import StringIO
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch
from xml.etree.ElementTree import Element, SubElement

from paired import PKG, assignment_checkmark, check_stock_receipt, stock_pair
from stock import cutover_host, open_assigned_card, save, visible
from disposable_vm import direct_image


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

    def test_stock_accessible_child_does_not_duplicate_its_button(self):
        attrs={'package':PKG,'enabled':'true','text':'No, Keep it Disabled','bounds':'[0,800][720,975]'}
        button=Element('node',dict(attrs,clickable='true'))
        child=SubElement(button,'node',dict(attrs,bounds='[30,825][710,955]'))
        self.assertIs(visible([button,child],attrs['text']),button)
        with self.assertRaises(RuntimeError): visible([button,child,Element('node',attrs)],attrs['text'])

    def test_stock_save_dismisses_optional_ime_before_tap(self):
        node=Element('node',{'package':PKG,'enabled':'true','text':'Save','bounds':'[20,890][700,950]'})
        for shown in (True,False):
            actions=[]
            class Phone:
                def shell(self,*args):
                    if args[0]=='sh': return b'shown\n' if shown and not actions else b''
                    actions.append(args)
                def nodes(self): return [node]
                def find(self,key,timeout): actions.append(('find',key))
            save(Phone())
            self.assertEqual(actions,[('input','keyevent',4)]*shown + [('input','tap',360,920),('find','email')])

    def test_stock_task_waits_for_dialog_without_tapping_behind_it(self):
        title='Water basil 0123456789'
        task=Element('node',{'package':PKG,'enabled':'true','text':title,'bounds':'[20,300][700,400]'})
        decline=Element('node',{'package':PKG,'enabled':'true','text':'No, Keep it Disabled','bounds':'[20,890][700,950]'})
        frames=iter(([task,decline],[task,decline],[task]))
        calls=[]
        class Phone:
            def nodes(self): return next(frames)
            def shell(self,*args):
                if args[0]=='sh': return b''
                calls.append(args)
        with patch('stock.time.sleep'):
            open_assigned_card(Phone(),title)
        self.assertEqual(calls,[('input','tap',360,920),('input','tap',360,350)])
        # Retry only the unchanged optional prompt, after a new read and grace.
        frames=iter(([task,decline],)*4+([task],)); calls.clear()
        with patch('stock.time.sleep'), patch('stock.time.monotonic',side_effect=[0,1,1,1,5,5,5,6]):
            open_assigned_card(Phone(),title)
        self.assertEqual(calls,[('input','tap',360,920)]*2+[('input','tap',360,350)])

    def test_stock_task_above_bottom_snackbar_is_not_obscured(self):
        title='Water basil 0123456789'
        def node(text,box):
            return Element('node',{'package':PKG,'enabled':'true','text':text,'bounds':box})
        task=node(title,'[20,300][700,400]')
        header=node('Need Notification?','[20,800][700,865]')
        decline=node('No, Keep it Disabled','[20,890][700,950]')
        calls=[]
        class Phone:
            def nodes(self):return [task,header,decline]
            def shell(self,*args):calls.append(args)
        open_assigned_card(Phone(),title)
        self.assertEqual(calls,[('input','tap',360,350)])

    @staticmethod
    def receipt(n):
        return dict(journey='donetick-phone-to-web',role='taskdoer',task=f'Water basil {n:010x}',previousDue='2026-12-06T12:59:59Z',
                    nextDue='2026-12-07T12:59:59Z',denied=404,editFormDenied=404)

    def test_missing_denial_or_wrong_action_does_not_count(self):
        check_stock_receipt(self.receipt(1))
        for override in ({'denied':403},{'editFormDenied':403},{'denied':403,'editFormDenied':403},
                         {'denied':404.0},{'journey':'donetick-direct-web'},{'editFormDenied':200},{'denied':401},{'role':'other'},
                         {'nextDue':'2026-12-08T12:59:59Z'}):
            with self.assertRaises(RuntimeError): check_stock_receipt(self.receipt(1)|override)

    def test_direct_leaf_requires_crl_and_exact_readonly_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); image=p/'fake'; image.write_bytes(b'unit test')
            pin=hashlib.sha256(b'unit test').hexdigest()
            with self.assertRaisesRegex(ValueError,'signed CRL'):
                stock_pair(image,p,p/'apk',pin,datamancy_direct=True)
            with self.assertRaisesRegex(ValueError,'unreviewed'), direct_image(image,pin): pass
            with patch('disposable_vm.DIRECT_IMAGES',{pin}):
                with self.assertRaisesRegex(ValueError,'immutable'), direct_image(image,pin): pass
                image.chmod(0o400)
                link=p/'alias';link.symlink_to(image)
                with self.assertRaises(OSError), direct_image(link,pin): pass
                with direct_image(image,pin) as fd:
                    self.assertTrue(Path(f'/proc/self/fd/{fd}').samefile(image))
                image.chmod(0o600);image.write_bytes(b'changed');image.chmod(0o400)
                with self.assertRaisesRegex(ValueError,'immutable'), direct_image(image,pin): pass

    def test_managed_direct_rejects_other_origin_before_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); image=p/'fake'; image.write_bytes(b'unit test')
            image.chmod(0o400)
            (p/'chore-origin').write_text('https://donetick-native.chores.unit.org\n')
            pin=hashlib.sha256(b'unit test').hexdigest()
            with patch('paired.verify'), patch('paired.fixture', return_value=contextlib.nullcontext({'PW_SITE':tmp})) as vm, \
                    patch('paired.check_android_origin') as control, patch('paired.paired') as journey:
                with self.assertRaisesRegex(RuntimeError, 'wrong managed'):
                    stock_pair(image,p,p/'apk',pin,datamancy_direct=True,direct_crl=p/'direct.der')
                vm.assert_called_once_with(image,p,'donetick-stock',managed_direct_leaf=True,direct_crl=p/'direct.der',direct_pin=pin)
                control.assert_not_called(); journey.assert_not_called()

    def test_two_site_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); image=p/'fake'; image.write_bytes(b'unit test'); (p/'chore-origin').write_text('https://donetick-native.chores.unit.org\n')
            pin=hashlib.sha256(b'unit test').hexdigest()
            for reused,dirty,results,success in (
                    (False,False,[self.receipt(1),self.receipt(2)],True),
                    (True,False,[self.receipt(1),self.receipt(2)],False),
                    (False,True,[self.receipt(1),self.receipt(2)],False),
                    (False,False,[self.receipt(1),self.receipt(1)],False),
                    (False,False,[self.receipt(1),RuntimeError('failed')],False)):
                calls=[]; out=StringIO()
                original = uuid.uuid4()
                @contextlib.contextmanager
                def site(*args):
                    calls.append(args)
                    identity = original if len(calls)==1 or reused else uuid.uuid4()
                    (p/'chore-site-id').write_text(str(identity)+'\n')
                    yield {'PW_SITE':tmp}
                    if dirty and len(calls)==2: raise RuntimeError('unclean teardown')
                with patch('paired.verify') as verify, patch('paired.fixture',side_effect=site), patch('paired.check_android_origin'), patch('paired.paired',side_effect=results) as journey, contextlib.redirect_stdout(out):
                    if success: stock_pair(image,p,p/'apk',pin)
                    else:
                        with self.assertRaises(RuntimeError): stock_pair(image,p,p/'apk',pin)
                    verify.assert_called_once_with(p/'apk','stock')
                    self.assertEqual(calls,[(image,p,'donetick-stock')]*2)
                    self.assertEqual(journey.call_count,1 if reused else 2)
                    self.assertEqual('stockSites' in out.getvalue(),success)
                    self.assertEqual('private-forward-stock-direct' in out.getvalue(),success)
            with patch('paired.fixture') as denied, self.assertRaisesRegex(ValueError, 'pin mismatch'):
                stock_pair(image,p,p/'apk','0'*64)
            denied.assert_not_called()


if __name__ == '__main__': unittest.main()
