"""Direct-only no-NIC TLS bridge; no peer or privileged application action."""
import base64
import ipaddress
import os
from pathlib import Path
import runpy
import select
import subprocess
import sys
import time


def assert_nic_free():
    assert not any((item / 'device').exists() for item in Path('/sys/class/net').iterdir())


def run(p, sso, terminal=False):
    assert_nic_free()
    def address(container, network):
        format_ = '{{(index .NetworkSettings.Networks "p0v3-vm-net-' + network + '").IPAddress}}'
        addr = subprocess.check_output(['podman','inspect','--type','container','--format',format_,'p0v3-vm-' + container], text=True).strip()
        ip = ipaddress.IPv4Address(addr)
        assert ip.is_private and not ip.is_loopback and not ip.is_unspecified
        return addr
    bridge = runpy.run_path(str(Path(os.environ['CREDENTIALS_DIRECTORY']) / 'p0-qbt-bridge'))
    import contextlib
    with contextlib.ExitStack() as stack:
        stack.enter_context(bridge['guest'](4430, (address('caddy', 'transfer-web'), 443)))
        if sso:
            stack.enter_context(bridge['guest'](29930, (address('mail', 'identity-mail'), 2993)))
        for f in sorted(p.iterdir()):
            print('ITEM', f.name, base64.b64encode(f.read_bytes()).decode())
        print('READY', flush=True)
        if terminal:
            with open('/dev/ttyS1', 'rb', buffering=0) as wire:
                assert select.select([wire], [], [], 420)[0]
                assert wire.readline(6) == b'done\n'
            assert_nic_free()
        else:
            time.sleep(180)


if __name__ == '__main__':
    try:
        options=sys.argv[2:]
        assert options in ([], ['sso'], ['sso','terminal'])
        run(Path(sys.argv[1]), bool(options), options==['sso','terminal'])
    except Exception as exc:
        if sys.argv[2:] == ['sso', 'terminal']:
            # The full observer permits only FAILED then FULL-END on refusal.
            # Never write a second diagnostic frame to the shared case wire.
            print('FAILED terminal-transport', flush=True)
        else:
            import traceback
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            print('FAILED line', frame.lineno, flush=True)
            print('TRACE', type(exc).__name__, f'{frame.name}:{frame.lineno}', flush=True)
        sys.exit(1)
