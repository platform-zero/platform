#!/usr/bin/python3
"""Check the compile-only LiveKit/Element boundary, not runtime ICE or admission."""
import hashlib
from pathlib import Path
import re
import sys

PREFIX = 'p0v3-vm-'
NETWORKS = {
    'livekit': {'rtc-data', 'rtc-turn', 'qualification-web'},
    'rtc-authorizer': {'rtc-data', 'synapse-web'},
    'rtc-web': {'rtc-data', 'rtc-web'},
}
# Reviewed config IDs from release/upstream-refresh-2026-12-11.json.
CONFIG_IDS = {
    'element': 'db2bc5911addcb8a23575e7f6a4556423abde1aaec347346a952185a4d5edd3a',
    'livekit': 'c172614f81839a5edd5e9aa94d7c826fa0a9f46e301f931c98a0c6f557ea32c1',
    'matrix-rtc-authorizer': 'f188987fcfc88d9060607d475da248fc96c152d6d1873f253840b6e54d43af16',
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def check(bundle):
    # Input is a compiler bundle, never a site, running container or image file.
    evidence = {}
    def text(path):
        entry = bundle / path
        need(entry.is_file() and entry.resolve() == entry and entry.stat().st_size <= 1024**2,
             'missing or unsafe compiled input: ' + path)
        raw = entry.read_bytes()
        evidence[path] = hashlib.sha256(raw).hexdigest()
        return raw.decode('utf-8')

    need(text('site-policy.list').splitlines() == ['owner-email','owner-login','element-roster'],
         'expected chat-only ELEMENT1 policy marker')
    images = text('images.tsv').splitlines()
    for name, pin in CONFIG_IDS.items():
        need([r for r in images if r.startswith(name+'.oci\t')] == [f'{name}.oci\t{pin}'],
             'unexpected compiled OCI config: ' + name)
    for name in sorted(set.union(*NETWORKS.values())):
        lines = text(f'units/{PREFIX}net-{name}.network').splitlines()
        need([v for v in lines if v.startswith('Internal=')] == ['Internal=true'], 'noninternal network: '+name)
    for name, networks in NETWORKS.items():
        unit = text(f'units/{PREFIX}{name}.container')
        selected = re.findall(r'^Network=(.+)$',unit,re.M)
        expected = {f'{PREFIX}net-{n}.network' for n in networks}
        if name == 'livekit':
            peer = PREFIX + 'net-qualification-web.network'
            expected.remove(peer)
            expected.add(peer + ':interface_name=rtcice0')
        need(len(selected)==len(networks) and set(selected)==expected,
             'unexpected network attachments: '+name)
        need(not re.search(r'^(?:PublishPort|ExposeHostPort)\s*=|^PodmanArgs=.*(?:--publish|-p\s)',unit,re.M),
             'unexpected published media port: '+name)
        if name=='livekit':
            need(re.findall(r'^Exec=(.+)$',unit,re.M)==['"--config" "/run/secrets/livekit.yaml"'] and
                 'Volume=/var/lib/p0/inputs/livekit.yaml:/run/secrets/livekit.yaml:ro,rprivate\n' in unit,
                 'unexpected active SFU config')
    active = text('site-templates/livekit.yaml')
    turn = re.findall(r'^turn:\n  enabled: (.+)$',active,re.M)
    need('rtc:\n  interfaces:\n    includes: [rtcice0]\n' in active and
         turn==['false'] and '  use_external_ip: false\n' in active and '  turn_servers: []\n' in active and
         '  stun_servers: []\n' in active and 'room:\n  auto_create: false\n' in active,
         'active media policy changed')
    edge = text('release-inputs/rtc-nginx.conf')
    need('proxy_pass http://livekit:7880/;' in edge and 'proxy_set_header Upgrade $http_upgrade;' in edge,
         'selected SFU signaling proxy changed')
    return hashlib.sha256(''.join(f'{evidence[n]}  {n}\n' for n in sorted(evidence)).encode()).hexdigest()


if __name__=='__main__':
    if len(sys.argv)!=2:
        raise SystemExit('usage: check-livekit-bundle.py COMPILED_BUNDLE')
    try:
        digest=check(Path(sys.argv[1]).resolve(strict=True))
    except (ValueError,OSError):
        raise SystemExit('LiveKit compiled boundary refused; no runtime claim') from None
    print(f'LiveKit compiled boundary SHA-256 {digest}; not ICE, call or restore evidence')
