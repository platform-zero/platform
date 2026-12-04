#!/usr/bin/python3
"""Firefly III native API + actual manual-file Data Importer journey.

Only the fresh INSTALL uploads a CSV through the pinned importer web UI. RESTORE
reads the exact original native account/transaction IDs; it never re-uploads,
registers an identity or creates a replacement account. Unknown importer UI fails.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
from pathlib import Path
import re
import secrets
import socket
import ssl
from urllib.parse import urlsplit
from a09_business import (assert_case, browser_args, decode,
                          private, require, save, sealed_account)

ORIGIN = 'https://firefly.datamancy.net/'
IMPORTER = 'https://firefly-importer.datamancy.net/'
ASSERTIONS = {'authorization-denial', 'calculated-balances', 'financial-records', 'synthetic-import'}


def oracle_check(value):
    require(isinstance(value, dict) and set(value) == {'owner', 'accountId', 'transactionId',
        'accountName', 'expenseName', 'merchantName', 'amount', 'balance', 'importJobUrl',
        'sourceCsvSha256', 'firstUseOwnerUrl', 'firstUseOutsiderUrl',
        'firstUseOwnerName', 'firstUseOutsiderName'} and value['owner'] == 'owner@localhost.invalid' and
        all(type(value[key]) is int and value[key] > 0 for key in ('accountId', 'transactionId')) and
        all(re.fullmatch(r'Original (?:native wallet|native import|native merchant) [a-f0-9]{24}',
            value[key]) for key in ('accountName', 'expenseName', 'merchantName')) and
        len({value[key].rsplit(' ', 1)[-1] for key in ('accountName', 'expenseName', 'merchantName')}) == 1 and
        value['amount'] == '12.34' and value['balance'] == '87.66' and
        re.fullmatch(r'Original onboarding owner [a-f0-9]{24}', value['firstUseOwnerName']) and
        re.fullmatch(r'Original onboarding outsider [a-f0-9]{24}', value['firstUseOutsiderName']) and
        value['firstUseOwnerName'].rsplit(' ', 1)[-1] == value['firstUseOutsiderName'].rsplit(' ', 1)[-1] ==
            value['accountName'].rsplit(' ', 1)[-1] and
        all(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', value[key])
            for key in ('firstUseOwnerUrl', 'firstUseOutsiderUrl')) and
        value['firstUseOwnerUrl'] != value['firstUseOutsiderUrl'] and
        re.fullmatch(r'https://firefly-importer\.datamancy\.net/submit-data/[A-Za-z0-9-]{12,100}',
            value['importJobUrl']) and
        re.fullmatch(r'[a-f0-9]{64}', value['sourceCsvSha256']),
        'foreign original Firefly importer oracle')


if __name__ == "__main__":
    raise SystemExit("Browser-dependent qualification adapter retired; no phase executed")
