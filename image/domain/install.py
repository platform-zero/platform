"""Image assembler hook. Only static, non-secret inputs may enter the OS template."""
from pathlib import Path
import shutil
import sys

from fixtures import stage as stage_fixtures
from owner_package import MEMBERS, bundle_digest, present, release_pins
from owner_release import check_bundle as check_owner_bundle
from policy import CADDY_ID, LINK, ZONE, verify

HERE = Path(__file__).resolve().parent
# Reviewed (whole bundle SHA-256, final qcow2 SHA-256) pairs only. No
# template-only, command-line, environment or self-declared admission.
OPERATOR_RELEASE_LOCK = frozenset()


def check_image(bundle, image):
    if not present(bundle) or release_pins(bundle, image) not in OPERATOR_RELEASE_LOCK:
        raise ValueError('operator image does not match its reviewed package')


def install(bundle, root, helpers):
    mode = verify(bundle)
    has_operator = present(bundle)
    if has_operator:
        if mode != 'sso': raise ValueError('operator SSO projection cannot be installed in a direct image')
        check_owner_bundle(bundle)
        if not OPERATOR_RELEASE_LOCK or bundle_digest(bundle) not in {pin for pin, _ in OPERATOR_RELEASE_LOCK}:
            raise ValueError('operator package has not been admitted to an image lock')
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
    if has_operator:
        payload = root/'usr/share/p0'
        stage_fixtures(bundle, payload)
        templates = payload/MEMBERS[0]
        templates.mkdir(mode=0o755)
        for source in (bundle/MEMBERS[0]).iterdir():
            target = templates/source.name
            shutil.copyfile(source, target)
            target.chmod(0o444)
        for name in MEMBERS[1:]:
            shutil.copyfile(bundle/name, payload/name)
            (payload/name).chmod(0o444)
        helper=root/'usr/libexec/p0/check-operator-profile'
        shutil.copyfile(HERE/'owner_release.py',helper)
        helper.chmod(0o555)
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
    if sys.argv[1:2] == ['--check-image']:
        check_image(*map(Path, sys.argv[2:]))
    else:
        install(*map(Path, sys.argv[1:]))
