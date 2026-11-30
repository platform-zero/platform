"""Offline parser and read-only IMAP controls. No real identity, message or token."""
import base64
from email.message import EmailMessage
import json
import unittest

import guest_owner_mail as m

SUB = '00000000-0000-4000-8000-000000000001'


def url(**override):
    fields = dict(sub=SUB, typ='verify-email', iss=m.ISSUER, eml=m.OWNER)
    fields.update(override)
    middle = base64.urlsafe_b64encode(json.dumps(fields).encode()).decode().rstrip('=')
    return m.ISSUER + '/login-actions/action-token?key=unsigned.' + middle + '.fixture&client_id=account-console'


def message(link, to=m.OWNER, sender=m.SENDER):
    e = EmailMessage(); e['From'] = sender; e['To'] = to
    e.set_content('Verify your account:\n\n' + link + '\n')
    e.add_alternative('<p>HTML is not used.</p>', subtype='html')
    return e.as_bytes()


class Delivery(unittest.TestCase):
    def test_one_same_issuer_subject_and_recipient(self):
        link = url(); self.assertEqual(m.verification_link(message(link), SUB), link)

    def test_reject_foreign_or_ambiguous_before_browser_navigation(self):
        link = url()
        for bad in [link.replace('https:', 'http:'), link.replace('auth.p0.home.arpa', 'other.invalid'),
                    link.replace('auth.p0.home.arpa', 'auth.p0.home.arpa@different.invalid'),
                    link.replace('action-token', 'reset-credentials'), link + '#foo', link + '&client_data=a&client_data=b',
                    link + '&key=1.2.3', link + '&redirect_uri=x', link.replace('account-console', 'admin-cli'),
                    link + '\n' + link, url(sub='other'), url(iss='other'), url(typ='reset-credentials'), url(eml=m.MAILBOX)]:
            with self.assertRaises(ValueError): m.verification_link(message(bad), SUB)
        for data in (message(link, to=m.MAILBOX), message(link, to=m.OWNER + ', ' + m.MAILBOX),
                     message(link, sender=m.OWNER), b'A' * (m.LIMIT + 1)):
            with self.assertRaises(ValueError): m.verification_link(data, SUB)

    def test_disjoint_wiki_recipient_subject_and_client(self):
        people = sorted(m.WIKI_READERS)
        self.assertEqual(len(people), 3)
        for i, reader in enumerate(people):
            subject = SUB[:-1] + str(i + 1)
            link = url(sub=subject, eml=reader).replace('client_id=account-console','client_id=wikijs')
            self.assertEqual(m.verification_link(message(link, to=reader), subject, recipient=reader), link)
            for bad, addr, principal in [(link, people[(i+1) % 3], subject), (link, reader, 'other'),
                                         (link.replace('&client_id=wikijs', ''), reader, subject),
                                         (link.replace('client_id=wikijs','client_id=account-console'), reader, subject)]:
                with self.assertRaises(ValueError): m.verification_link(message(bad, to=addr), principal, recipient=reader)
            with self.assertRaises(ValueError): m.verification_link(message(link, to=reader), subject)

    def test_only_single_bounded_unseen_message_is_peeked(self):
        raw = message(url()); calls = []
        class Reader:
            def uid(self, *args):
                calls.append(args)
                return [('OK', [b'5']), ('OK', [b'1 (UID 5 RFC822.SIZE %d)' % len(raw)]),
                        ('OK', [(b'1 (BODY[]<0>', raw), b')'])][len(calls)-1]
        self.assertEqual(m.await_link(Reader(), SUB), url())
        self.assertEqual(calls, [('search', None, 'ALL'), ('fetch', b'5', '(RFC822.SIZE)'),
                                 ('fetch', b'5', '(BODY.PEEK[]<0.65536>)')])
        class Many:
            def uid(self, *args): return 'OK', [b'5 6']
        with self.assertRaises(ValueError): m.await_link(Many(), SUB)


if __name__ == '__main__': unittest.main()
