"""Boot-only VM lifecycle and public edge checks. Never dispatch a user journey."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import resource
import socket
import sys

from leaf_link import exchange
from policy import hosts_for
from verify import require

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'qualification/full_stack'))
from shared_vm import fresh
from pair import sha256


@contextmanager
def boot(image, pin, scratch, *, profile='sso'):
    hosts_for(profile)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    image = image.resolve(strict=True)
    scratch = scratch.resolve(strict=True)
    require(os.getuid() != 0 and scratch.is_dir() and scratch.stat().st_uid == os.getuid()
            and not scratch.stat().st_mode & 0o077, 'non-root operator with private scratch required')
    require(not any(c in str(image)+str(scratch) for c in ',\n\r'), 'unsafe QEMU path')
    require(re.fullmatch('[0-9a-f]{64}', pin) and sha256(image) == pin, 'domain image pin mismatch')
    print('Verified domain image', pin, flush=True)
    host, guest = socket.socketpair()
    commissioning = (dict(disjoint=True, files=True, social=True, importer=True, operators=True,
                          board=True, desk=True, chore=True, home=True, media=True, elastic_base_gib=8)
                     if profile == 'sso' else dict(domain_direct=True))
    with host, guest, fresh(image, 1, scratch, {}, domain_link=guest, **commissioning) as vm:
        print(f'{profile.upper()} site ready', vm.site_id, flush=True)
        host.settimeout(120)
        try:
            exchange(host, b'DOMAIN1' if profile == 'sso' else b'DIRECT1')
            yield vm.web, host
        finally:
            # Explicit EOF before ACPI teardown, including on a refused provision.
            host.close()
