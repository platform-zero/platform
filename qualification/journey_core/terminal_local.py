"""qBittorrent final-case transport in a NIC-free Services VM, no vsock."""
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess

ack = 3


@contextmanager
def guest(port, address):
    unit, target = {4430:('pw-caddy',443),29930:('pw-mail',2993)}[port]
    if (address[1]!=target or os.environ.get('P0_CA_TRANSPORT')!='local' or
            not Path('/run/p0-ca-fresh/claimed').is_file() or Path('/sys/class/net/ca-sfu').exists()):
        raise PermissionError('not an isolated CA terminal case')
    # Set by the local parent only after attaching to the relay. These
    # operations occur before handoff; the final emergency stop stays bounded.
    setup=None if os.environ.get('P0_LINKED_OBSERVER')=='1' else 30
    # The integrated observer already has listeners; standalone sites never do.
    if os.environ.get('P0_CA_QBT_SCOPED')!='1':
        subprocess.run(['systemctl','stop',unit+'.service'],check=True,timeout=setup)
    name = 'p0-ca-terminal-'+str(target)
    subprocess.run(['systemd-run','--quiet','--unit='+name,'/usr/bin/systemd-socket-activate',
                    '-l',f'127.0.0.1:{target}','/usr/lib/systemd/systemd-socket-proxyd',
                    f'{address[0]}:{target}'],check=True,timeout=setup)
    try:
        yield
    finally:
        subprocess.run(['systemctl','stop',name+'.service'],check=True,timeout=30)
