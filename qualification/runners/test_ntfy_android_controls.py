"""Offline tests for exact app-owned text/description selection. No AVD or service."""
import importlib.util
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
