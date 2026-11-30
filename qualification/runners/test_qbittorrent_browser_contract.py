"""Synthetic selector and wire controls only; never call execute, QClient or Playwright."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


def adapter(surface):
    spec = importlib.util.spec_from_file_location(surface, Path(__file__).with_name(f'qbittorrent-{surface}.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


browser = adapter('browser')
native = adapter('native')
NAME = 'p0v3-original-private.bin'


class TorrentControls(unittest.TestCase):
    def test_restore_depends_on_pinned_install_predecessor_not_target_observation(self):
        original = dict(infoHash='a'*40, originalTorrentName=NAME, length=131072, addedOn=123,
                        downloadSha256='c'*64, torrentSha256='d'*64)
        raw = json.dumps(original).encode()
        ctx = dict(sourceNativeOracleFile='/synthetic/oracle.json', sourceNativeOracleSha256=browser.a.sha(raw),
                   sourceNativeObservationFile='/synthetic/native-result.json')
        observation = dict(schemaVersion=2, serviceId='qbittorrent', surface='HEADLESS', variant='NATIVE',
                           phase='INSTALL', journey='workflow', generationId='source',
                           artifacts={'oracle.json':ctx['sourceNativeOracleSha256']},
                           assertions=dict.fromkeys(('authorization-denial','private-torrent-transfer',
                                                     'public-swarm-disabled','session-history'),True))
        request = dict(context=ctx, invocation={'binding':{'generationId':'target'}})
        receipt = dict(sourceGeneration='source', targetGeneration='target')
        def check(**delta):
            observed = json.dumps(dict(observation, **delta)).encode()
            ctx['sourceNativeObservationSha256'] = browser.a.sha(observed)
            with patch.object(browser.a, 'protected', side_effect=[raw, observed]):
                return browser.native_original(request, 'RESTORE', receipt)
        self.assertEqual(check(), original)
        for delta in (dict(generationId='target'),dict(phase='RESTORE'),dict(journey='session'),
                      dict(artifacts={'oracle.json':'b'*64})):
            with self.subTest(delta=delta), self.assertRaises(browser.a.Refused):
                check(**delta)

    def test_visible_progress_is_queried_on_original_row_not_whole_page(self):
        page = Mock()
        row = page.get_by_role.return_value.filter.return_value
        browser.select_completed_row(page, NAME)
        page.get_by_text.assert_called_once_with(NAME, exact=True)
        page.get_by_role.assert_called_once_with('row')
        page.get_by_role.return_value.filter.assert_called_once_with(has=page.get_by_text.return_value)
        self.assertEqual(row.get_by_text.call_args_list[0].args, (NAME,))
        percent = row.get_by_text.call_args_list[1].args[0]
        for value in ('100%', '100.0%'):
            self.assertIsNotNone(percent.search(value))
        for value in ('1100.0%', 'not 100.0%', '99.9%'):
            self.assertIsNone(percent.search(value))
        page.locator.assert_called_once_with(':visible')
        row.get_by_text.return_value.and_.assert_called_once_with(page.locator.return_value)
        row.get_by_text.return_value.and_.return_value.first.wait_for.assert_called_once_with(
            state='visible', timeout=15000)

    def test_queued_original_can_have_only_session_bytes_but_no_double_count(self):
        original = dict(infoHash='a'*40, originalTorrentName=NAME, length=131072, addedOn=123)
        row = dict(hash=original['infoHash'], name=NAME, size=131072, progress=1,
                   downloaded=0, downloaded_session=131072, added_on=123)
        prefs = dict.fromkeys(('dht', 'pex', 'lsd', 'upnp'), False)
        check = lambda item: browser.original_webui_torrent(original, 200, [item], prefs)
        self.assertEqual(check(row), original['infoHash'])
        for delta in (dict(downloaded=65536, downloaded_session=65536), dict(added_on=124),
                      dict(progress=True), dict(hash='b'*40)):
            with self.subTest(delta=delta), self.assertRaises(browser.a.Refused):
                check(dict(row, **delta))

    def test_import_admission_reads_absent_then_exact_incomplete_original(self):
        row = dict(hash='a'*40, name=NAME, size=131072, progress=0, downloaded=0, downloaded_session=0)
        def check(rows, before):
            read = Mock(return_value=(200,json.dumps(rows).encode(),()))
            native.imported_original(read, 'synthetic', row['hash'], row['size'], before=before)
            read.assert_called_once_with('GET','/api/v2/torrents/info?hashes='+row['hash'],cookie='synthetic')
        check([], True)
        check([row], False)
        with self.assertRaises(native.a.Refused):
            check([row], True)
        for delta in (dict(hash='b'*40), dict(progress=1), dict(downloaded_session=131072)):
            with self.subTest(delta=delta), self.assertRaises(native.a.Refused):
                check([dict(row, **delta)], False)

    def test_selected_session_wire_not_just_a_success_code(self):
        # Deliberately synthetic; not a captured cookie.
        cookie = 'QBT_SID_8080=' + '+/'*16
        headers = [('Set-Cookie', cookie+'; HttpOnly')]
        self.assertEqual(native.session_cookie(204, b'', headers), cookie)
        for status, body, fields in ((200,b'Ok.',headers), (204,b'',[]), (204,b'',headers*2),
                                     (204,b'Fails.',headers), (204,b'',[('Set-Cookie','SID='+'a'*32)])):
            with self.assertRaises(native.a.Refused):
                native.session_cookie(status, body, fields)

    def test_well_formed_but_wrong_target_file_digest_is_not_an_original(self):
        self.assertEqual(native.original_payload_digest('a'*64, 'a'*64), 'a'*64)
        with self.assertRaises(native.a.Refused):
            native.original_payload_digest('b'*64, 'a'*64)


if __name__ == '__main__':
    unittest.main()
