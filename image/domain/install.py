"""Image assembler hook. Only static, non-secret inputs may enter the squashfs."""
from pathlib import Path
import shutil
import sys

from policy import CADDY_ID, LINK, ZONE, verify

HERE = Path(__file__).resolve().parent


def install(bundle, root, helpers):
    mode = verify(bundle)
    if not (root/'usr/bin/python3').is_file() or not (root/'usr/bin/systemd-socket-activate').is_file():
        raise ValueError('domain guest requires Python and socket activation')
    quadlet = HERE/'p0-domain-edge.container'
    lines = quadlet.read_text().splitlines()
    if [line for line in lines if line.startswith('Network=')] != ['Network='+LINK+'.network']:
        raise ValueError('domain edge network mismatch')
    if 'Image='+CADDY_ID not in lines or 'caddy.oci\t'+CADDY_ID not in (bundle/'images.tsv').read_text().splitlines():
        raise ValueError('domain edge image mismatch')
    unit = 'p0-domain-link.service'
    for src, dest in [(bundle/'domain.json', 'usr/share/p0/domain.json'),
                      (bundle/'domain-edge.json', 'usr/share/p0/domain-edge.json'),
                      (HERE/'guest.py', 'usr/libexec/p0/domain-link'),
                      (quadlet, 'etc/containers/systemd/'+quadlet.name),
                      (HERE/unit, 'etc/systemd/system/'+unit)]:
        target = root/dest
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        target.chmod(0o444)
    link = root/'etc/systemd/system/multi-user.target.wants'/unit
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to('../'+unit)
    helpers.mkdir()
    if mode == 'direct':
        ca = root/'usr/libexec/p0/rtc-edge-ca'
        shutil.copyfile(HERE.parent/'guest/rtc-edge-ca.py', ca)
        ca.chmod(0o755)
        return
    for name in ('guard-decisions.go', 'kopia-verify.go'):
        text = (HERE.parent/'guest'/name).read_text()
        if text.count('.p0.home.arpa') != 1:
            raise ValueError('unexpected private helper authority')
        (helpers/name).write_text(text.replace('.p0.home.arpa', '.'+ZONE))


if __name__ == '__main__':
    install(*map(Path, sys.argv[1:]))
