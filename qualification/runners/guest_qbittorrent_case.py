#!/usr/bin/python3
"""Check-only scoped appliance adapter. No peer, custody, or legacy dispatch."""
from pathlib import Path
import runpy


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    if (binding['case'], row['adapter'], row['url']) != (
            'qbittorrent--workflow--web--browser', 'runners/guest_qbittorrent_case.py',
            'https://qbittorrent.p0.home.arpa/'):
        raise ValueError('Foreign appliance selection')
    if check_only is not True:
        raise ValueError('qBittorrent live admission held')
    execute = runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute']
    return execute(binding, row, paths, verify, save, check_only)
