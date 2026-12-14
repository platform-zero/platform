"""Reviewed fixture names only. Public TLS/CRL admission stays in image/domain."""
import json
import os
from pathlib import Path
import re
import sys

SITES = json.loads(Path(__file__).with_name('sites.json').read_bytes())
ENDPOINTS = json.loads(Path(__file__).with_name('endpoints.json').read_bytes())
SUFFIX = {label:zone for zone,labels in ENDPOINTS.items() for label in labels}
if len(SUFFIX)!=sum(map(len,ENDPOINTS.values())):
    raise ValueError('duplicate endpoint')
DEVICE = {
    'seafile': ('files', 'files-native'), 'seafile-direct': ('files',), 'seafile-sso': ('files','auth'),
    'jellyfin': ('jellyfin',), 'mastodon-direct': ('social',), 'mastodon-sso': ('social','auth'),
    'homeassistant': ('home-native',), 'homeassistant-sso': ('home','auth'),
    'donetick': ('donetick-native',), 'ntfy': ('ntfy-native',),
    'element-direct': ('matrix','matrix-auth'), 'element': ('matrix','matrix-auth','auth'),
    'livekit': ('matrix','matrix-auth','auth','matrix-rtc','chat'),
}


def host(label, site=None):
    key = os.environ.get('PW_JOURNEY_SITE','disposable') if site is None else site
    if key not in SITES or label not in SUFFIX:
        raise ValueError('unknown site or endpoint')
    suffix = SITES[key][SUFFIX[label]]
    if not re.fullmatch('[a-z][a-z0-9-]*', label) or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', suffix):
        raise ValueError('invalid journey authority')
    return f'{label}.{suffix}'


def origin(label):
    return 'https://' + host(label)


if __name__ == '__main__':
    # No additional resolver, wildcard suffix, or caller-supplied host.
    print(' '.join(f'--host-record={host(label)},10.0.2.2' for label in DEVICE[sys.argv[1]]))
