"""Stage the reviewed journey sources for a CA-capable Debian base. No host credentials or caches."""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT/'qualification/journey_core'
sys.path.insert(0,str(CORE))


def stage(dest):
    from plan import digest, procedure_sources, runner_manifest
    manifest = runner_manifest()
    for source in procedure_sources():
        if not source.is_file() or source.is_symlink():
            raise ValueError('unexpected CA input')
        name = str(source.relative_to(ROOT))
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest()!=manifest[name]:
            raise ValueError('CA input changed during copy')
        path = dest/name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as output:
            output.write(data)
        path.chmod(0o644)
    if runner_manifest()!=manifest:
        raise ValueError('CA sources changed during staging')
    with (dest/'runner.sha256').open('x') as output:
        output.write(digest(manifest)+'\n')
    (dest/'runner.sha256').chmod(0o644)


def verify_client_tree(dest):
    # The isolated browser runs as neither the owner nor a member of the
    # assembler's group. Never use access(2) as root to validate this.
    playwright = dest/'qualification/node_modules/playwright-core/index.js'
    if not playwright.is_file() or playwright.is_symlink():
        raise ValueError('missing pinned browser runtime')
    for path in [dest,*dest.rglob('*')]:
        if path.is_symlink():
            if not path.resolve(strict=True).is_relative_to(dest.resolve(strict=True)):
                raise ValueError('external client runtime link')
            continue
        modes = (0o755,) if path.is_dir() else (0o644,0o755)
        if path.stat().st_mode & 0o7777 not in modes:
            raise ValueError('unsafe public client mode: '+str(path.relative_to(dest)))


if __name__=='__main__':
    if sys.argv[1:2]==['--verify']:
        verify_client_tree(Path(sys.argv[2]))
    else:
        stage(Path(sys.argv[1]))
