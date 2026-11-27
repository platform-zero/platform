#!/usr/bin/python3
"""Source-only business journey faults; core owns execution of this suite."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location('bookstack_native', HERE / 'bookstack-native.py')
bookstack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bookstack)
erp_spec = importlib.util.spec_from_file_location('erpnext_native', HERE / 'erpnext-native.py')
erp = importlib.util.module_from_spec(erp_spec)
erp_spec.loader.exec_module(erp)
firefly_spec = importlib.util.spec_from_file_location('firefly_native', HERE / 'firefly-iii-native.py')
firefly = importlib.util.module_from_spec(firefly_spec)
firefly_spec.loader.exec_module(firefly)


class BookstackFaultTest(unittest.TestCase):
    def request(self, root, phase, oracle=None):
        assertions = bookstack.ASSERTIONS | ({'source-oracle-readback', 'restore-isolation',
            'bootstrap-not-replayed'} if phase == 'RESTORE' else set())
        return {'schemaVersion': 1, 'invocation': {'serviceId': 'bookstack', 'surface': 'HEADLESS',
                'variant': 'NATIVE', 'invocationId': 'case-test', 'binding': {'phase': phase},
                'requiredAssertions': sorted(assertions)}, 'context': {'origin': bookstack.ORIGIN},
                'artifactDirectory': str(root), 'sourceOracle': oracle}

    def test_oracle_and_multipart_not_a_metadata_only_attachment(self):
        oracle = {'bookId': 3, 'pageId': 4, 'attachmentId': 5, 'revisionCount': 2,
            'bookName': 'Original book ' + 'a' * 24, 'pageName': 'Original page ' + 'a' * 24,
            'before': 'Original before ' + 'a' * 24, 'after': 'Original after ' + 'a' * 24,
            'fileSha256': 'a' * 64}
        bookstack.oracle_check(oracle)
        for change in ({'pageId': True}, {'revisionCount': 1},
                       {'after': 'Original after ' + 'b' * 24}, {'fileSha256': ''}):
            with self.assertRaises(ValueError): bookstack.oracle_check({**oracle, **change})
        form = bookstack.attachment_form(4, b'original attachment bytes')
        self.assertIn(b'name="file"; filename="original.txt"', form)
        self.assertIn(b'name="uploaded_to"\r\n\r\n4', form)
        self.assertIn(b'original attachment bytes', form)

    def test_restore_never_writes_and_absent_page_fails_closed(self):
        oracle = {'bookId': 3, 'pageId': 4, 'attachmentId': 5, 'revisionCount': 2,
            'bookName': 'Original book ' + 'a' * 24, 'pageName': 'Original page ' + 'a' * 24,
            'before': 'Original before ' + 'a' * 24, 'after': 'Original after ' + 'a' * 24,
            'fileSha256': 'a' * 64}
        class MissingPage:
            calls = []
            def __init__(self, *_): pass
            def request(self, method, path, **kwargs):
                self.calls.append((method, path))
                return {'name': oracle['bookName']} if path == '/api/books/3' else {}
        with tempfile.TemporaryDirectory() as temp:
            backend = MissingPage()
            with self.assertRaises(ValueError):
                bookstack.execute(self.request(Path(temp), 'RESTORE', oracle), lambda *_: backend)
            self.assertEqual(['GET', 'GET'], [call[0] for call in backend.calls])
            self.assertEqual([], list(Path(temp).iterdir()))

    def test_lost_create_ack_retains_original_intent_and_forbids_second_attempt(self):
        class AckLost:
            def __init__(self, *_): pass
            def request(self, *_args, **_kwargs): raise ConnectionError('lost original ACK')
        with tempfile.TemporaryDirectory() as temp:
            request = self.request(Path(temp), 'INSTALL')
            with self.assertRaises(ConnectionError): bookstack.execute(request, AckLost)
            self.assertTrue((Path(temp) / 'bookstack-book-intent.json').is_file())
            with self.assertRaises(FileExistsError): bookstack.execute(request, AckLost)


class FinanceSourceFaultTest(unittest.TestCase):
    def test_manual_import_requires_original_job_csv_and_distinct_first_use_accounts(self):
        nonce = 'a' * 24
        oracle = {'owner': 'owner@localhost.invalid', 'accountId': 7, 'transactionId': 9,
            'accountName': 'Original native wallet ' + nonce,
            'expenseName': 'Original native import ' + nonce,
            'merchantName': 'Original native merchant ' + nonce,
            'amount': '12.34', 'balance': '87.66',
            'importJobUrl': 'https://firefly-importer.datamancy.net/submit-data/' + '1' * 24,
            'sourceCsvSha256': 'b' * 64,
            'firstUseOwnerName': 'Original onboarding owner ' + nonce,
            'firstUseOutsiderName': 'Original onboarding outsider ' + nonce,
            'firstUseOwnerUrl': 'https://firefly.datamancy.net/accounts/show/2',
            'firstUseOutsiderUrl': 'https://firefly.datamancy.net/accounts/show/3'}
        firefly.oracle_check(oracle)
        for change in ({'importJobUrl': 'https://foreign.invalid/submit-data/' + '1' * 24},
                       {'importJobUrl': 'https://firefly-importer.datamancy.net/import/' + '1' * 24},
                       {'sourceCsvSha256': ''}, {'firstUseOutsiderUrl': oracle['firstUseOwnerUrl']},
                       {'merchantName': 'Original native merchant ' + 'c' * 24}):
            with self.assertRaises(ValueError): firefly.oracle_check({**oracle, **change})


class ErpFaultTest(unittest.TestCase):
    def test_gl_source_identity_and_balanced_posting_are_required(self):
        oracle = {'owner': 'operator@example.invalid', 'customer': 'Original ERP customer ' + 'a' * 24,
            'customerId': 'CUST-0001', 'journalId': 'ACC-JV-0001', 'company': 'Original Company',
            'debitAccount': 'Cash - OC', 'creditAccount': 'Payable - OC', 'amount': '12.34',
            'memo': 'Original ERP journal ' + 'a' * 24, 'glNames': ['ACC-GLE-001', 'ACC-GLE-002'],
            'scheduledJobLog': 'SJOB-001'}
        erp.oracle_check(oracle)
        for change in ({'glNames': ['ACC-GLE-001', 'ACC-GLE-001']},
                       {'debitAccount': oracle['creditAccount']},
                       {'memo': 'Original ERP journal ' + 'b' * 24}, {'journalId': '../foreign'}):
            with self.assertRaises(ValueError): erp.oracle_check({**oracle, **change})
        path = erp.resource('Journal Entry', oracle['journalId'])
        self.assertEqual('/api/resource/Journal%20Entry/ACC-JV-0001', path)
        with self.assertRaises(ValueError): erp.resource('User', 'Administrator')
        with self.assertRaises(ValueError): erp.resource('Journal Entry', '../foreign')


if __name__ == '__main__':
    unittest.main()
