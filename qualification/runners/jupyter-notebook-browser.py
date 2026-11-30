#!/usr/bin/python3
"""Official JupyterLab on Hub-owned original Alice server, never duplicate Notebook provider."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
from pathlib import Path
import re


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_hub = sibling('jupyterhub-browser.py')
_a08 = _hub._a08


def appliance_readback_inputs(hub_case, *, phase, site_pin, hub_install_pin, original_pin):
    """Internal v2 handoff from the gate's selected same-site Hub Case. No path/CLI input.

    On recovery the three pins are ORIGINAL off-target custody. The gate supplies
    the separate fresh authenticated actors and owns all writes and phase results.
    """
    need = _a08.require
    hub_key = 'jupyterhub--workflow--web--browser'
    need(hub_case.binding['case'] == hub_key and hub_case.index in (1, 2, 3) and
         hub_case.pending is None and 'stopped.json' not in hub_case.records and
         site_pin == hub_case.original and re.fullmatch('[a-f0-9]{64}', site_pin) and
         hub_install_pin == hub_case.records['install-result.json'] and
         re.fullmatch('[a-f0-9]{64}', hub_install_pin) and
         ((phase == 'install' and original_pin is None) or
          (phase in ('reboot', 'restore') and original_pin == hub_install_pin)),
         'Completed original same-site Hub predecessor required')
    hub_case.unchanged()  # Existing v2 closure and born-only record checks.

    def selected(name, maximum):
        raw = _a08.private(hub_case.root / name, maximum)
        need(_a08.sha(raw) == hub_case.records[name], 'Original Hub record changed')
        return raw, json.loads(raw, object_pairs_hook=_a08.unique)

    install, observed = selected('install-result.json', 16384)
    _, intent = selected('first-use-intent.json', 4096)
    raw, oracle = selected('hub-notebook-oracle.json', 4096)
    need(observed['schemaVersion'] == 1 and observed['case'] == hub_key and observed['phase'] == 'INSTALL' and
         observed['invocationId'] == hub_case.id == intent['invocationId'] and intent['phase'] == 'first-use' and
         observed['siteOracleSha256'] == site_pin and intent['caseIntentSha256'] == hub_case.records['case-intent.json'] and
         observed['phaseIntentSha256'] == hub_case.records['first-use-intent.json'] and
         observed['strictUiWitnessSha256'] in hub_case.witnesses and
         observed['assertions'] == {'browser-workflow': True, 'browser-authorization-denial': True} and
         observed['originalHubNotebookOracleSha256'] == _a08.sha(raw), 'Unlinked original Hub observation')
    _hub.validate(oracle)
    return {'phase': phase, 'gate': {'siteOracleSha256': site_pin, 'hubInstallSha256': hub_install_pin},
            'hubInstall': install, 'oracleBytes': raw, 'originalPin': original_pin}


def execute(request, browser_factory=None):
    invocation = request['invocation']
    _a08.require(invocation['serviceId'] == 'jupyter-notebook' and
                 invocation.get('journey') == 'workflow' and
                 request.get('context', {}).get('managedHub') is True,
                 'Expected the managed Hub Notebook workflow, not a standalone Notebook or guest')
    # Only the legacy Hub-owned readback path. The Notebook case must never
    # select the Hub INSTALL creation branch or acquire a standalone token.
    return _hub.execute(request, browser_factory)


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        value = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(value))
    except Exception:
        raise SystemExit('Original Hub-owned Notebook browser UI denied or uncertain') from None


if __name__ == '__main__':
    main()
