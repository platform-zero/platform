"""Check the RWFS host-source checkpoint without running any of its launchers."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SNAPSHOT = HERE / 'checkpoint'


def verify(data, expected, label):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'checkpoint mismatch: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument('--with-runner', action='store_true',
                            help='require the exact original runner and cold fixture base')
    comparison.add_argument('--with-port', action='store_true',
                            help='check the reviewed source delta, not a runtime result')
    args = parser.parse_args()
    index = json.loads((SNAPSHOT / 'index.json').read_bytes())
    templates = index['templates']
    files = {p.relative_to(SNAPSHOT).as_posix(): p for p in SNAPSHOT.rglob('*') if p.is_file()}
    if set(files) != {name + '.in' for name in templates} | {'index.json', 'cold-fixture.patch'}:
        raise ValueError('unexpected checkpoint inventory')
    for name, row in templates.items():
        path = files[name + '.in']
        data = path.read_bytes()
        verify(data, row['template'], name)
        if name.endswith(('.py', '/chain', '/launcher')):
            # Numeric placeholders stand for the original storage device and inode.
            compile(data.replace(b'@STORE_DEV@', b'0').replace(b'@STORE_INO@', b'0'), name, 'exec')
        else:
            subprocess.run(['bash', '-n'], input=data, check=True)
    print(f'{len(templates)} host source templates: digests and syntax verified')
    if not (args.with_runner or args.with_port):
        return
    manifest = json.loads(subprocess.check_output([
        sys.executable, '-IB', 'qualification/journey_core/plan.py', 'integrated-sso', '--manifest'
    ], cwd=ROOT))
    fixture = ROOT / 'image/tests/assurance-bao.py'
    if args.with_port:
        port = json.loads((HERE / 'port.json').read_bytes())
        if manifest['runnerSha256'] != port['runner']:
            raise ValueError('checkout differs from reviewed source port')
        inputs = manifest['runnerInputs']
        verify(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode(), port['runner'], 'current inputs')
        added = port['addedInputs']
        if added != sorted(set(added)) or not set(added) <= inputs.keys() or set(added) & port['originalInputs'].keys():
            raise ValueError('invalid port additions')
        for name, original in port['originalInputs'].items():
            if inputs[name] == original:
                raise ValueError(f'missing port change: {name}')
        original_inputs = {name: pin for name, pin in inputs.items() if name not in added} | port['originalInputs']
        verify(json.dumps(original_inputs, sort_keys=True, separators=(',', ':')).encode(),
               index['runner'], 'original runner inputs outside reviewed delta')
        verify(fixture.read_bytes(), index['fixture']['source'], 'ported cold fixture')
        print(f"{len(inputs)} inputs, {len(port['originalInputs'])} changed, {len(added)} added; "
              f"{len(original_inputs)} original inputs reconstructed; source port only")
        return
    if manifest['runnerSha256'] != index['runner']:
        raise ValueError('checkout differs from checkpoint runner')
    verify(fixture.read_bytes(), index['fixture']['base'], 'base fixture')
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / 'base.py'
        base.write_bytes(fixture.read_bytes())
        subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', 'base.py'], cwd=tmp,
                       input=files['cold-fixture.patch'].read_bytes(), check=True)
        verify(base.read_bytes(), index['fixture']['source'], 'cold fixture')
        compile(base.read_bytes(), 'cold-fixture.py', 'exec')
    print(f"{len(manifest['runnerInputs'])} runner inputs and development cold fixture verified")


if __name__ == '__main__':
    main()
