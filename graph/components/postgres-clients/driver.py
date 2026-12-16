"""Only the verified native libpq wheel for the pinned interpreter may enter an image."""
import hashlib
import io
from pathlib import PurePosixPath
import zipfile

# CPython ABI, interpreter prefix and psycopg2-binary 2.9.13 wheel SHA-256.
DRIVERS = {
    'jupyterhub': ('314', 'srv/venv', '190c18b97d9ef72f2e88c451b6588af90d6bd7bf54cb94b963280dc86a2c7076'),
    'mastodon-rss-publisher': ('313', 'usr/local', 'f04ada42bcd537adbaf8b7f3140237a204e452a88d0c1831cfce69f7d2e59f4e'),
    'searxng': ('314', 'usr/local/searxng/.venv', '190c18b97d9ef72f2e88c451b6588af90d6bd7bf54cb94b963280dc86a2c7076'),
}


def install(app, source, tar, put):
    abi, root, expected = DRIVERS[app]
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('wrong wheel for ' + app)
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        for name in sorted(wheel.namelist()):
            if name.endswith('/'):
                continue
            if not name.startswith('psycopg2') or '..' in PurePosixPath(name).parts:
                raise ValueError('unsafe wheel member')
            put(tar, f'{root}/lib/python3.{abi[1:]}/site-packages/{name}', wheel.read(name))
