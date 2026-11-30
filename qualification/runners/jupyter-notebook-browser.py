#!/usr/bin/python3
"""Official JupyterLab on Hub-owned original Alice server, never duplicate Notebook provider."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
from pathlib import Path


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_hub = sibling('jupyterhub-browser.py')
_a08 = _hub._a08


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
