"""One-shot certificate fixture, supplied by the isolated launcher, never installed."""
import os
from pathlib import Path
import sys

sys.path.insert(0, '/usr/local/lib/workplace')
from accounts import read_roster, require_home, run, storage


def initialize():
    if os.geteuid() or not os.path.ismount('/work'):
        raise SystemExit('missing work disk or privilege')
    marker = Path('/work/ssh/initial-homes')
    homes = Path('/work/home')
    homes.mkdir(mode=0o755, exist_ok=True)
    rows = read_roster()
    if (marker.is_symlink() or marker.stat().st_uid or marker.read_bytes() != b'disposable-static\n'
            or Path('/work/ssh/policy.json').exists() or homes.is_symlink() or any(homes.iterdir())
            or [row['name'] for row in rows] != ['alice', 'bob', 'excluded']):
        raise SystemExit('invalid first-home claim')
    marker.unlink()
    run('sync', '-f', '/work/ssh')
    for row in rows:
        home, uid = homes/row['name'], row['uid']
        require_home(home, True)
        home.mkdir(mode=0o700)
        storage(home, uid, True)
        os.chown(home, uid, uid)


if __name__ == '__main__':
    initialize()
