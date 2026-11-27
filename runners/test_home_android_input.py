#!/usr/bin/python3
"""Pure fake-transport checks: never start adb, guest, subprocess or shell."""
import contextlib
import io
import secrets
import traceback
import unittest

from home_android_input import enter_password


class FakeDevice:
    def __init__(self, *, fail_at=None, error=None, output=''):
        self.calls = []
        self.fail_at = fail_at
        self.error = error
        self.output = output

    def __call__(self, context, *argv, input_bytes=None):
        self.calls.append((context, argv, input_bytes))
        if self.fail_at == len(self.calls):
            raise self.error if self.error is not None else RuntimeError('fake failure')
        return self.output


def captured_events(test, device, context, secret):
    events = []
    for actual_context, argv, data in device.calls:
        test.assertIs(actual_context, context)
        test.assertEqual(len(argv), 4)
        test.assertEqual(argv[:3], ('shell', 'sh', '-c'))
        test.assertNotIn(secret, repr(argv))
        test.assertIn('input keyevent "$event"', argv[3])
        test.assertIn('input keycombination KEYCODE_SHIFT_LEFT', argv[3])
        test.assertIn('case "$event" in', argv[3])
        test.assertIsInstance(data, bytes)
        test.assertTrue(data.endswith(b'\n'))
        lines = data.decode('ascii').splitlines()
        test.assertEqual(lines[0], 'COUNT_' + str(len(lines) - 1))
        test.assertTrue(1 <= len(lines) - 1 <= 8)
        events.extend(lines[1:])
    return events


class HomeAndroidInputTest(unittest.TestCase):
    def test_mixed_case_punctuation_and_injection_are_literal_keyevents(self):
        # Synthetic input includes shell metacharacters, never a real account secret.
        password = "aB3 !@#_$&*()[]{}\\;:'\"<>,.?/`~$(noexec)"
        self.assertGreaterEqual(len(password), 12)
        context = {'selectedGuest': object()}
        device = FakeDevice()
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertIsNone(enter_password(context, password, device, 'jellyfin'))
        events = captured_events(self, device, context, password)
        self.assertEqual(len(events), len(password))
        self.assertEqual(events[:9], ['KEYCODE_A', 'KEYCODE_SHIFT_LEFT+KEYCODE_B', 'KEYCODE_3',
            'KEYCODE_SPACE', 'KEYCODE_SHIFT_LEFT+KEYCODE_1',
            'KEYCODE_SHIFT_LEFT+KEYCODE_2', 'KEYCODE_SHIFT_LEFT+KEYCODE_3',
            'KEYCODE_SHIFT_LEFT+KEYCODE_MINUS', 'KEYCODE_SHIFT_LEFT+KEYCODE_4'])
        self.assertEqual(events[-1], 'KEYCODE_SHIFT_LEFT+KEYCODE_0')
        self.assertNotIn(password, repr(device.calls))
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(stderr.getvalue(), '')

    def test_exact_printable_ascii_alphabet_and_service_length_boundaries(self):
        alphabet = ''.join(chr(code) for code in range(0x20, 0x7f))
        for service, lengths in (('homeassistant', (8, 512)), ('jellyfin', (12, 256))):
            for size in lengths:
                with self.subTest(service=service, size=size):
                    password = (alphabet * (size // len(alphabet) + 1))[:size]
                    device = FakeDevice()
                    context = object()
                    self.assertIsNone(enter_password(context, password, device, service))
                    self.assertEqual(len(captured_events(self, device, context, password)), size)

    def test_invalid_length_control_nul_non_ascii_and_unknown_service_preflight(self):
        for service, low, high in (('homeassistant', 8, 512), ('jellyfin', 12, 256)):
            seed = secrets.token_hex(16)
            for invalid in ('x' * (low - 1), 'x' * (high + 1),
                            seed + '\x00', seed + '\n', seed + '\r', seed + '\t',
                            seed + '\x7f', seed + '\u00e9', seed + '\u2603'):
                with self.subTest(service=service, size=len(invalid)):
                    device = FakeDevice()
                    with self.assertRaises(ValueError) as refused:
                        enter_password({}, invalid, device, service)
                    self.assertNotIn(invalid, str(refused.exception))
                    self.assertEqual(device.calls, [])
        device = FakeDevice()
        with self.assertRaises(ValueError):
            enter_password({}, 'x' * 16, device, 'other')
        self.assertEqual(device.calls, [])

    def test_uncertain_later_chunk_is_not_retried_or_logged(self):
        password = secrets.token_hex(24)  # more than one 8-event chunk
        context = object()
        device = FakeDevice(fail_at=2, error=RuntimeError(password))
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaisesRegex(ValueError, 'credential entry uncertain; no replay') as refused:
                enter_password(context, password, device, 'jellyfin')
        self.assertEqual(len(device.calls), 2)
        self.assertEqual(len(captured_events(self, device, context, password)), 16)
        self.assertNotIn(password, str(refused.exception))
        self.assertNotIn(password, ''.join(traceback.format_exception(refused.exception)))
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(stderr.getvalue(), '')
        echoed = FakeDevice(fail_at=None, output=password)
        with self.assertRaisesRegex(ValueError, 'credential entry uncertain; no replay') as refused_echo:
            enter_password(context, password, echoed, 'jellyfin')
        self.assertEqual(len(echoed.calls), 1)
        self.assertNotIn(password, str(refused_echo.exception))


if __name__ == '__main__':
    unittest.main()
