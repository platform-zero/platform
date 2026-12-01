#!/usr/bin/python3
"""Check-only appliance Grafana adapter, separate from the legacy QClient journey."""
from pathlib import Path
import runpy

CASE = 'grafana--workflow--web--browser'
ORIGIN = 'https://grafana.p0.home.arpa/'


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    if (binding['case'], row['adapter'], row['url']) != (CASE, 'runners/guest_grafana_case.py', ORIGIN):
        raise ValueError('Foreign appliance selection')
    if check_only is not True:
        raise ValueError('Grafana live admission held')
    actors = runpy.run_path(str(Path(__file__).with_name('guest_grafana_policy.py')))['actors']
    execute = runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute']
    return execute(binding, row, paths, verify, save, check_only, grafana_actors=actors)
