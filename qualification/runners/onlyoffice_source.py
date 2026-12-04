"""Read original onlyoffice evidence for the native adapters; no browser is launched."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import io
from pathlib import Path
import re
import secrets
import time
from urllib.parse import quote, urlsplit
import zipfile
import xml.etree.ElementTree as ET


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_seafile = sibling('seafile-native.py')
ORIGIN = 'https://office.datamancy.net/'
FILES = 'https://files.datamancy.net/'
REPO_ID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')


def source_docx():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('[Content_Types].xml',
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>')
        archive.writestr('_rels/.rels',
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>')
        archive.writestr('word/document.xml',
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>Original synthetic private Office document.</w:t></w:r></w:p>'
            '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:body></w:document>')
    return stream.getvalue()


def docx_text(data):
    _a08.require(isinstance(data, bytes) and len(data) <= 10 * 1024 * 1024, 'Native document exceeds budget')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.infolist()
        _a08.require(len(info) in range(1, 500) and sum(item.file_size for item in info) <= 10 * 1024 * 1024 and
                     sum(item.compress_size for item in info) >= 128, 'Office ZIP metadata unsafe')
        parts = [part for part in info if part.filename == 'word/document.xml']
        _a08.require(len(parts) == 1 and parts[0].file_size <= 1024 * 1024, 'Ambiguous or unbounded document XML')
        root = ET.fromstring(archive.read(parts[0]))
        w = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        body = root.find(w + 'body')
        _a08.require(root.tag == w + 'document' and body is not None, 'Missing Word document body')
        # Our fixture is plain keyboard-entered paragraphs. Do not credit metadata,
        # field instructions, deleted text, or a marker spliced across paragraphs.
        return '\n'.join(''.join(t.text or '' for t in p.findall(w + 'r/' + w + 't'))
                         for p in body.findall(w + 'p'))


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'documentId', 'documentName', 'documentSha256',
        'seafileRepositoryId', 'owner', 'editor', 'deniedUser', 'ownerMarker', 'editorMarker'},
        'Foreign ONLYOFFICE original source oracle')
    _a08.require(REPO_ID.fullmatch(oracle['seafileRepositoryId']) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', oracle['documentName']) and
        oracle['documentId'] == oracle['seafileRepositoryId'] + ':/' + oracle['documentName'] and
        re.fullmatch(r'[a-f0-9]{64}', oracle['documentSha256']) and
        re.fullmatch(r'Native owner edit [a-f0-9]{24}', oracle['ownerMarker']) and
        re.fullmatch(r'Native second editor [a-f0-9]{24}', oracle['editorMarker']) and
        len({oracle['owner'], oracle['editor'], oracle['deniedUser']}) == 3 and
        all(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', oracle[key])
            for key in ('owner', 'editor', 'deniedUser')),
        'Original Office native document ID or collaborator identity changed')
