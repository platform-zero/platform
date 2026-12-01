#!/usr/bin/python3
"""Check-only MAS appliance adapter; never enters the account worker."""
from pathlib import Path
import runpy


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    if (binding['case'], row['adapter'], row['url']) != (
            'matrix-authentication-service--workflow--web--browser', 'runners/guest_mas_case.py',
            'https://matrix-auth.p0.home.arpa/'):
        raise ValueError('Foreign appliance selection')
    if check_only is not True:
        raise ValueError('MAS live admission held')
    execute = runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute']
    return execute(binding, row, paths, verify, save, check_only)
