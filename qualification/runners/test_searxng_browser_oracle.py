"""Offline predicates of the single-origin adapter, not appliance evidence."""
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

adapter = runpy.run_path(str(Path(__file__).with_name('searxng-browser.py')))
ASTRO = ('Otter astronomy', 'https://example.invalid/fixture/stars')
HABITAT = ('Otter habitat', 'https://example.invalid/fixture/otter')


def page_with(rows):
    articles = []
    for text, href, visible in rows:
        article = Mock()
        title = article.locator.return_value
        link = title.locator.return_value
        title.count.return_value = link.count.return_value = 1
        link.is_visible.return_value = visible
        link.inner_text.return_value = text
        link.evaluate.return_value = href
        articles.append(article)
    page = Mock()
    page.locator.return_value.all.return_value = articles
    page.locator.return_value.count.return_value = len(articles)
    return page


class BrowserOracle(unittest.TestCase):
    def test_exact_rendered_pairs_in_either_order(self):
        rows = adapter['visible_rows'](page_with([(*HABITAT, True), (*ASTRO, True)]))
        self.assertEqual(rows, [list(ASTRO), list(HABITAT)])

    def test_rejects_swapped_links_extra_article_and_hidden_link(self):
        for rows in [[(ASTRO[0], HABITAT[1], True), (HABITAT[0], ASTRO[1], True)],
                     [(*ASTRO, True), (*HABITAT, True), ('Alpine botany', '/other', True)],
                     [(*ASTRO, True), (*HABITAT, False)]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                adapter['visible_rows'](page_with(rows))

    def test_unpaired_restore_oracle_refused_before_client_admission(self):
        request = {'invocation': {'serviceId': 'searxng', 'surface': 'WEB', 'variant': 'BROWSER',
                                  'binding': {'phase': 'RESTORE'}}, 'context': {}, 'url': 'https://search.invalid/',
                   'sourceOracle': {'originalResults': [ASTRO[0], HABITAT[0]], 'originalHosts': [ASTRO[1], HABITAT[1]]}}
        with patch.object(adapter['a'], 'case_host', return_value='search.invalid'), patch.object(adapter['a'], 'startup') as startup:
            with self.assertRaisesRegex(ValueError, 'Missing paired INSTALL oracle'):
                adapter['execute'](request)
            startup.assert_not_called()

    def test_direct_refusal_without_result_data(self):
        url = 'https://search.invalid/search?q=otter&format=csv'
        page = SimpleNamespace(url=url, main_frame=object())
        def refusal(status=403, mime='text/html; charset=utf-8', body=b'Forbidden', redirected=None,
                    actual=None, no_read=False, **headers):
            def read():
                self.assertFalse(no_read, 'Read before transfer bound established'); return body
            request = SimpleNamespace(redirected_from=redirected, method='GET', is_navigation_request=lambda:True,
                                      sizes=lambda:{'responseBodySize':len(body) if actual is None else actual})
            response = SimpleNamespace(status=status, url=url, request=request, frame=page.main_frame, from_service_worker=False,
                                       all_headers=lambda:{'content-type':mime,'content-length':str(len(body)),**headers},
                                       finished=lambda:None, body=read)
            return adapter['csv_refusal'](response, url, page)
        self.assertEqual(refusal(), 403)
        for change in [dict(status=404), dict(status=200), dict(redirected=object()), dict(mime='text/csv'),
                       {'content-disposition': 'attachment'}, dict(body=ASTRO[1].encode()),
                       dict(body=b'<p>Otter habitat</p>'), dict(body=b'unrecognized error'), dict(body=b'x'*4097,no_read=True),
                       dict(actual=200000,no_read=True), {'content-length':'','no_read':True},
                       {'content-encoding':'gzip','no_read':True}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                refusal(**change)


if __name__ == '__main__':
    unittest.main()
