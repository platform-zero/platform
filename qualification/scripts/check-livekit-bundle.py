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
CONFIG_IDS = {
    'element': 'c1bbbfe33653e37530c2bfdae0d9c10f4c99441c310131106e7c2882f849915d',
    'livekit': '0e20c255a2c17000c52d0631b79737a4216c06bc51df13878768df01261c8dfd',
    'matrix-rtc-authorizer': 'c3d6c7b8d255b625f7320a5ebdb693ff68d8ed46c6def5e78eee83a911e8c3ad',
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
        need(len(selected)==len(networks) and set(selected)=={f'{PREFIX}net-{n}.network' for n in networks},
             'unexpected network attachments: '+name)
        need(not re.search(r'^(?:PublishPort|ExposeHostPort)\s*=|^PodmanArgs=.*(?:--publish|-p\s)',unit,re.M),
             'unexpected published media port: '+name)
        if name=='livekit':
            need(re.findall(r'^Exec=(.+)$',unit,re.M)==['"--config" "/run/secrets/livekit.yaml"'] and
                 'Volume=/var/lib/p0/inputs/livekit.yaml:/run/secrets/livekit.yaml:ro,rprivate\n' in unit,
                 'unexpected active SFU config')
    active = text('site-templates/livekit.yaml')
    turn = re.findall(r'^turn:\n  enabled: (.+)$',active,re.M)
    need(turn==['false'] and '  use_external_ip: false\n' in active and '  turn_servers: []\n' in active and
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
