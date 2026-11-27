#!/usr/bin/python3
"""Original BookStack API book/page revision, upload, search and outsider-denial journey.

The automation API grant is generation-local and scoped; the separate outsider grant
must belong to a non-member account. Never enroll a token or replay an uncertain POST.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
from urllib.parse import quote
from a09_business import PrivateHostSession, assert_case, decode, private, require, save

ORIGIN = 'https://bookstack.datamancy.net/'
ASSERTIONS = {'attachment-readback', 'authorization-denial', 'page-history', 'search'}
TOKEN = re.compile(r'p0v3-[a-f0-9]{32}:[a-f0-9]{64}\Z')


def grant(context, key):
    value = decode(private(context[key]))
    require(isinstance(value, dict) and set(value) == {'tokenId', 'secret'} and
            re.fullmatch(r'p0v3-[a-f0-9]{32}', value['tokenId']) and
            re.fullmatch(r'[a-f0-9]{64}', value['secret']), 'invalid private BookStack grant')
    return value['tokenId'] + ':' + value['secret']


def oracle_check(value):
    require(isinstance(value, dict) and set(value) == {'bookId', 'pageId', 'attachmentId',
        'bookName', 'pageName', 'before', 'after', 'fileSha256', 'revisionCount'} and
        all(type(value[k]) is int and value[k] > 0 for k in ('bookId', 'pageId', 'attachmentId')) and
        all(isinstance(value[k], str) and re.fullmatch(r'Original (?:book|page|before|after) [a-f0-9]{24}', value[k])
            for k in ('bookName', 'pageName', 'before', 'after')) and
        len({value[k].rsplit(' ', 1)[-1] for k in ('bookName', 'pageName', 'before', 'after')}) == 1 and
        isinstance(value['fileSha256'], str) and re.fullmatch(r'[a-f0-9]{64}', value['fileSha256']) and
        type(value['revisionCount']) is int and value['revisionCount'] >= 2,
        'foreign original BookStack IDs/content')


class BookStackNative:
    def __init__(self, context, phase):
        self.phase = phase
        self.transport = PrivateHostSession(context, 'bookstack.datamancy.net', phase)
        self.owner = grant(context, 'bookstackApiGrantFile')
        self.outsider = grant(context, 'outsiderBookstackApiGrantFile')
        require(self.owner != self.outsider, 'outsider shares automation API grant')

    def request(self, method, path, *, identity='owner', payload=None, expected=(200,), binary=False):
        require(re.fullmatch(r'/api/(?:books(?:/[1-9]\d*)?|pages(?:/[1-9]\d*)?|attachments(?:/[1-9]\d*)?|search\?query=Original%20page%20[a-f0-9]{24})', path) and
                (self.phase == 'INSTALL' or method == 'GET') and
                identity in ('owner', 'outsider') and (identity == 'owner' or method == 'GET'),
                'unreviewed BookStack effect or restore replay')
        bearer = self.owner if identity == 'owner' else self.outsider
        require(TOKEN.fullmatch(bearer), 'invalid native token')
        headers = {'Authorization': 'Token ' + bearer}
        body = None
        if payload is not None and not binary:
            require(method in ('POST', 'PUT') and isinstance(payload, dict), 'unsafe BookStack payload')
            headers['Content-Type'] = 'application/json'
            body = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()
        # BookStack attachment uploads use a native multipart file, not a fabricated
        # attachment row. The only accepted payload is the immutable fixture body.
        if binary:
            require(method == 'POST' and path == '/api/attachments' and isinstance(payload, bytes) and
                    len(payload) < 65536 and self.phase == 'INSTALL', 'unsafe attachment upload')
            boundary = 'p0v3' + secrets.token_hex(16)
            headers['Content-Type'] = 'multipart/form-data; boundary=' + boundary
            body = payload.replace(b'__P0V3_BOUNDARY__', boundary.encode())
        return self.transport.request(method, path, headers=headers, body=body, expected=expected)


def attachment_form(page_id, content):
    require(type(page_id) is int and page_id > 0 and isinstance(content, bytes) and len(content) < 1024,
            'invalid attachment fixture')
    delimiter = b'--__P0V3_BOUNDARY__\r\n'
    return (delimiter + b'Content-Disposition: form-data; name="name"\r\n\r\nOriginal evidence.txt\r\n' +
            delimiter + b'Content-Disposition: form-data; name="uploaded_to"\r\n\r\n' +
            str(page_id).encode() + b'\r\n' + delimiter +
            b'Content-Disposition: form-data; name="file"; filename="original.txt"\r\n'
            b'Content-Type: text/plain\r\n\r\n' + content + b'\r\n--__P0V3_BOUNDARY__--\r\n')


def execute(request, backend_factory=BookStackNative):
    phase, required = assert_case(request, 'bookstack', 'HEADLESS', {'NATIVE'}, ASSERTIONS)
    require(request['context']['origin'] == ORIGIN, 'foreign BookStack origin')
    root = Path(request['artifactDirectory'])
    if phase == 'INSTALL':
        require(request['sourceOracle'] is None, 'installation inherited source state')
        nonce = secrets.token_hex(12)
        oracle = {'bookName': 'Original book ' + nonce, 'pageName': 'Original page ' + nonce,
                  'before': 'Original before ' + nonce, 'after': 'Original after ' + nonce}
    else:
        oracle = request['sourceOracle']; oracle_check(oracle)
    native = backend_factory(request['context'], phase)
    if phase == 'INSTALL':
        save(root / 'bookstack-book-intent.json', {'name': oracle['bookName']})
        book = native.request('POST', '/api/books', payload={'name': oracle['bookName']}, expected=(200, 201))
        oracle['bookId'] = book['id']
        require(type(oracle['bookId']) is int and oracle['bookId'] > 0 and book['name'] == oracle['bookName'],
                'original BookStack book creation not acknowledged')
        save(root / 'bookstack-page-intent.json', {'bookId': oracle['bookId'], 'name': oracle['pageName']})
        page = native.request('POST', '/api/pages', payload={'book_id': oracle['bookId'],
            'name': oracle['pageName'], 'html': '<p>' + oracle['before'] + '</p>'}, expected=(200, 201))
        oracle['pageId'] = page['id']
        require(type(oracle['pageId']) is int and oracle['pageId'] > 0, 'original page ACK absent')
        save(root / 'bookstack-revision-intent.json', {'pageId': oracle['pageId'], 'after': oracle['after']})
        changed = native.request('PUT', '/api/pages/' + str(oracle['pageId']),
            payload={'name': oracle['pageName'], 'html': '<p>' + oracle['after'] + '</p>'})
        require(changed.get('id') == oracle['pageId'], 'page update ACK absent')
        content = ('Original attachment ' + nonce + '\n').encode()
        save(root / 'bookstack-upload-intent.json', {'pageId': oracle['pageId'],
             'sha256': hashlib.sha256(content).hexdigest()})
        attachment = native.request('POST', '/api/attachments', payload=attachment_form(oracle['pageId'], content),
                                    expected=(200, 201), binary=True)
        oracle['attachmentId'] = attachment['id']
        oracle['fileSha256'] = hashlib.sha256(content).hexdigest()
    book = native.request('GET', '/api/books/' + str(oracle['bookId']))
    page = native.request('GET', '/api/pages/' + str(oracle['pageId']))
    require(book.get('name') == oracle['bookName'] and page.get('name') == oracle['pageName'] and
            page.get('book_id') == oracle['bookId'] and oracle['after'] in page.get('html', '') and
            type(page.get('revision_count')) is int and page['revision_count'] >= 2,
            'source page/book revision history or content changed')
    # v26.09.2 exposes saved revision_count on the page JSON but no revision API
    # route. Never synthesize revision IDs by calling an absent endpoint.
    if phase == 'INSTALL': oracle['revisionCount'] = page['revision_count']
    else: require(page['revision_count'] == oracle['revisionCount'], 'source page revision count changed')
    attachment = native.request('GET', '/api/attachments/' + str(oracle['attachmentId']))
    require(attachment.get('id') == oracle['attachmentId'] and
            attachment.get('uploaded_to') == oracle['pageId'] and
            attachment.get('external') is False and isinstance(attachment.get('content'), str) and
            len(attachment['content']) <= 8192, 'original uploaded file association/content lost')
    downloaded = base64.b64decode(attachment['content'], validate=True)
    require(len(downloaded) in range(1, 4096) and
            hashlib.sha256(downloaded).hexdigest() == oracle['fileSha256'],
            'original uploaded attachment bytes differ from source')
    search = native.request('GET', '/api/search?query=' + quote(oracle['pageName'], safe=''))
    require(any(row.get('id') == oracle['pageId'] and row.get('type') == 'page'
                for row in search.get('data', [])), 'original page absent from native search')
    denied = native.request('GET', '/api/pages/' + str(oracle['pageId']),
                            identity='outsider', expected=(401, 403, 404))
    require(not denied.get('id') and oracle['after'] not in str(denied), 'outsider read original page')
    oracle_check(oracle)
    receipt = save(root / 'bookstack-native-proof.json', {'bookId': oracle['bookId'],
        'pageId': oracle['pageId'], 'attachmentId': oracle['attachmentId'], 'phase': phase})
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
            'oracle': oracle, 'assertions': {name: True for name in sorted(required)},
            'artifacts': {'bookstack-native-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original BookStack effect uncertain; retain intents; no replay') from None


if __name__ == '__main__':
    main()
