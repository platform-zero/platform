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
    expected = ['caowner','capeer','excluded'] if Path('/work/peer/assurance.json').is_file() else ['alice','bob','excluded']
    if (marker.is_symlink() or marker.stat().st_uid or marker.read_bytes() != b'disposable-static\n'
            or Path('/work/ssh/policy.json').exists() or homes.is_symlink() or any(homes.iterdir())
            or [row['name'] for row in rows] != expected):
        raise SystemExit('invalid first-home claim')
    client=Path(os.environ.get('CREDENTIALS_DIRECTORY','/run/credentials/workplace-static.service'))/'workplace-client'
    if client.is_file():
        from accounts import assurance
        pins=read_roster(Path('/work/peer/assurance.json'))
        original=client.with_name('cycle-pins')
        if original.is_file():
            import runpy
            check=runpy.run_path(str(client.with_name('cycle-check')))['issued_owner']
            check(rows,pins,original.read_bytes())
        elif rows[:2]!=[dict(name=name,uid=uid,enabled=True,issuer='https://issuer.invalid/realms/fixture',
                            sub='disposable-'+name) for uid,name in enumerate(('caowner','capeer'),10000)]:
            raise PermissionError('unexpected application subjects')
        if set(assurance(rows,pins))!={'caowner','capeer'}:
            raise PermissionError('unexpected application fixture')
        target=Path('/run/workplace/sibling-client.py')
        with target.open('xb') as out: out.write(client.read_bytes())
        target.chmod(0o444)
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
