"""Offline tests for exact app-owned text/description selection. No AVD or service."""
import importlib.util
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location('ntfy_ui_controls', Path(__file__).with_name('ntfy-android.py'))
ui = importlib.util.module_from_spec(spec); spec.loader.exec_module(ui)


def hierarchy(*attrs):
    tree = ET.Element('hierarchy')
    for fields in attrs:
        ET.SubElement(tree, 'node', {'package': ui.PACKAGE, 'bounds': '[20,10][80,30]', **fields})
    return ET.tostring(tree)


class NtfyControls(unittest.TestCase):
    def test_text_only_or_description_only_controls_match_without_padding(self):
        for field in ('text', 'content-desc'):
            with self.subTest(field=field), patch.object(ui.common, 'device') as device:
                system = {'package': 'com.android.permissioncontroller', 'text': 'Settings'}
                xml = hierarchy(system, {field: 'Settings'})
                device.side_effect = [xml, b'']
                ui.tap({}, '^Settings$')
                call = device.call_args_list[0]
                self.assertEqual(call.args, ({}, 'shell', '-T', 'sh'))
                script = call.kwargs['input_data']
                self.assertIn(b'umask 077', script)
                self.assertIn(b'mktemp -d /data/local/tmp/', script)
                self.assertNotIn(b'/sdcard', script)
                device.assert_called_with({}, 'shell', 'input', 'tap', '50', '20')

    def test_subscription_submits_once_only_after_exact_topic_and_original_origin_readback(self):
        topic = 'p0-owner-' + 'a' * 24
        origin = 'https://' + ui.ntfy.NATIVE
        def node(rid, **attrs):
            return {'resource-id': ui.PACKAGE + ':id/' + rid, 'enabled': 'true', **attrs}
        fab = node('fab', **{'content-desc': 'Add subscription'})
        check = node('add_dialog_subscribe_use_another_server_checkbox', text='Use another server',
                     checked='true', **{'class': 'android.widget.CheckBox'})
        entry = node('add_dialog_subscribe_topic_text', **{'class': 'android.widget.EditText'})
        server = node('add_dialog_subscribe_base_url_text', **{'class': 'android.widget.AutoCompleteTextView'})
        button = node('add_dialog_action_button', text='SUBSCRIBE', **{'class': 'android.widget.Button',
                      'bounds': '[100,100][120,120]'})
        for mode in ('ok', 'foreign', 'topic', 'lost-ack', 'ambiguous'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                entered = [check, dict(entry, text=topic if mode != 'topic' else 'different'),
                           dict(server, text=origin if mode != 'foreign' else 'https://public.invalid'), button]
                if mode == 'ambiguous': entered.append(dict(server, text=origin))
                final = hierarchy({'text': topic, 'class': 'android.widget.TextView'})
                if mode == 'lost-ack':
                    final = hierarchy(dict(entry, text=topic), button, {'text': topic, 'class': 'android.widget.TextView'})
                snapshots = iter([hierarchy(fab), hierarchy(dict(check, checked='false')),
                                  hierarchy(check, entry, server), hierarchy(check, dict(entry, text=topic), server),
                                  hierarchy(*entered), final, final, final])
                actions = []
                def device(_, *args, **kwargs):
                    if 'input_data' in kwargs: return next(snapshots)
                    self.assertTrue((Path(tmp) / 'ntfy-install-subscribe.intent.json').is_file())
                    actions.append(args[2:]); return b''
                with patch.object(ui.common, 'device', side_effect=device):
                    if mode == 'ok': ui.subscribe({}, topic, Path(tmp), 'INSTALL')
                    else:
                        with self.assertRaises(ValueError): ui.subscribe({}, topic, Path(tmp), 'INSTALL')
                    self.assertEqual(actions.count(('tap', '110', '110')), int(mode in ('ok', 'lost-ack')))
                    self.assertEqual([a for a in actions if a[0] == 'text'], [('text', topic), ('text', origin)])
                    with self.assertRaises(FileExistsError): ui.subscribe({}, topic, Path(tmp), 'INSTALL')

    def test_no_tap_on_foreign_hidden_disabled_ambiguous_or_malformed_control(self):
        for xml in (hierarchy({'text': 'Settings', 'package': 'com.android.settings'}),
                    hierarchy({'text': 'Settings', 'visible-to-user': 'false'}),
                    hierarchy({'text': 'Settings', 'enabled': 'false'}),
                    hierarchy({'text': 'Settings'}, {'content-desc': 'Settings'}),
                    hierarchy({'text': 'Settings', 'bounds': '[20,10][0,10]'}),
                    b'<unrelated/>', b'<!DOCTYPE hierarchy><hierarchy/>'):
            with self.subTest(xml=xml), patch.object(ui.common, 'device', return_value=xml) as device:
                with self.assertRaises(ValueError): ui.tap({}, '^Settings$')
                self.assertEqual(device.call_count, 1)
