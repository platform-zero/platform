#!/usr/bin/python3
"""Notebook on the single Hub-owned worker. Never provision a server or load a target oracle."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
from functools import cache
from pathlib import Path


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_hub = sibling('jupyterhub-browser.py')
_a08 = _hub._a08


# Internal dependent entry points, called only from the original v2 Hub Case.
# The standalone historical C1 entry below is never used for a guest.
def check_managed_site(case):
    sibling('guest_jupyter_notebook_gate.py').read_at(case.root/'vm', 'site-custody.json', case.original)


def begin_managed_readback(case, phase):
    sibling('guest_jupyter_notebook_gate.py').start(case, phase)


@cache
def managed_transport():
    # Lazily import the guest-only closure, never on a legacy C1 invocation.
    return sibling('guest_https_relay.py'), sibling('guest_keycloak_browser.py')


def observe_managed_readback(case, phase, policy, subjects, endpoints, authorities, driver):
    sibling('guest_jupyter_notebook_gate.py').observe(case, phase, policy, subjects, endpoints, authorities,
                                                     driver, *managed_transport())


def settle_managed_readback(case, phase, identity):
    return sibling('guest_jupyter_notebook_gate.py').settle(case, phase, identity)


def execute(request, browser_factory=None):
    invocation = request['invocation']
    _a08.require(invocation['serviceId'] == 'jupyter-notebook' and
                 invocation.get('journey') == 'workflow' and
                 request.get('context', {}).get('managedHub') is True,
                 'Expected the managed Hub Notebook workflow, not a standalone Notebook or guest')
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
