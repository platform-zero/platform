"""Read original huly evidence for the native adapters; no browser is launched."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit

_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_a08)


def validate(oracle):
    _a08.require(isinstance(oracle, dict) and set(oracle) == {'workspaceName', 'workspaceId',
        'workspaceUrl', 'issueTitle', 'issueDescription', 'readerMarker', 'issuePermalink', 'owner', 'reader', 'outsider'},
        'Foreign original Huly workspace/issue oracle')
    _a08.require(re.fullmatch(r'p0v3-[a-f0-9]{24}', oracle['workspaceName']) and
        re.fullmatch(r'Private issue [a-f0-9]{24}', oracle['issueTitle']) and
        re.fullmatch(r'Synthetic native Huly description [a-f0-9]{24}', oracle['issueDescription']) and
        re.fullmatch(r'Reader collaboration [a-f0-9]{24}', oracle['readerMarker']) and
        re.fullmatch(r'[a-zA-Z0-9_-]{2,100}', oracle['workspaceUrl']) and
        re.fullmatch(r'[a-zA-Z0-9_-]{8,128}', oracle['workspaceId']) and
        len({oracle['owner'], oracle['reader'], oracle['outsider']}) == 3 and
        all(re.fullmatch(r'(?:owner|reader|outsider)@localhost\.invalid', oracle[role])
            for role in ('owner', 'reader', 'outsider')), 'Huly native source identity mismatch')
    link = urlsplit(oracle['issuePermalink'])
    _a08.require(link.scheme == 'https' and link.hostname == 'work.datamancy.net' and
        link.port is None and not link.username and not link.password and not link.query and
        not link.fragment and link.path.startswith('/workbench/' + oracle['workspaceUrl'] + '/tracker/'),
        'Original issue URL escaped approved Huly workspace')
