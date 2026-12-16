#!/usr/bin/env python3
"""Project a *new* datamancy.net bundle from the locked, already composed private SSO graph."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import tempfile

from adapters import BASES, digest, require
from policy import BINDING, CADDY_ID, EDGE, ISSUER, LINK, NETWORK, PRIVATE, ZONE, edge_config, manifest, verify

ADAPTERS = {
    'sogo-session': '9728ddf8336c96311fa4bfb6e7a5a5ce6317185b7b289623196e70957255c748',
    'qbittorrent-session': '9abd4e507137d7cd820ac73f53c8ccd581002047d8d17a672a776921e2d20522',
    'donetick': '54165d4d46ab5e9358e1dd8c1cd0b9d76cf77113e82d1999ebc745b3d1f9e323',
    'jellyfin': 'c7abe9c3a9f9dac52eb4dd465988cd614398d377eb39157754f8bcff6e96c7eb',
}
LOCK = {
    'auth-plan.json': 'bc2030fc63bfb5e2138147d8d59e3146d87318f564ee4f64e352c68aabf7d3ca',
    # FULLSSO13: separate web/phone media actors and two terminal actors.
    'site-full-sso-templates/identity-realm.json': '31ff0b7d492875488f056e94ef7ba20c48cfd70cbef2b972c33d2fc108d5644c',
    'site-erp-templates/caddy.json': '72db6f2ed1e04b07e347a61ff5a483eedb3eee45e6a20b26adb4f0e9b32251be',
}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def descriptor(data):
    return dict(size=len(data), digest='sha256:'+sha(data))


def put(tar, path, data, mode=0o644):
    entry = tarfile.TarInfo(path)
    entry.size, entry.mode = len(data), mode
    tar.addfile(entry, io.BytesIO(data))


def derive(original, output, name, payload):
    """Append just one source-built file. Bind the corresponding new image ID in every consumer."""
    require(sha(payload) == ADAPTERS[name], 'unreviewed domain adapter: '+name)
    require(digest(original) == BASES[name], 'unreviewed base: '+name)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:', format=tarfile.USTAR_FORMAT) as t:
        if name == 'jellyfin':
            put(t, 'opt/p0/jellyfin/P0Media_1.0.0.0/P0.Media.Sso.dll', payload)
        else:
            put(t, name, payload, 0o555)
    raw = buf.getvalue()
    packed = gzip.compress(raw, mtime=0)
    with tarfile.open(original, 'r:') as t, tarfile.open(output, 'x:', format=tarfile.USTAR_FORMAT) as out:
        def blob(d):
            return 'blobs/'+d['digest'].replace(':','/')
        for dirname in ('blobs', 'blobs/sha256'):
            directory = tarfile.TarInfo(dirname)
            directory.type, directory.mode = tarfile.DIRTYPE, 0o700
            out.addfile(directory)
        index = json.load(t.extractfile('index.json'))
        entry, = index['manifests']
        mf = json.load(t.extractfile(blob(entry)))
        old_id = mf['config']['digest'][7:]
        cfg = json.load(t.extractfile(blob(mf['config'])))
        if 'history' in cfg:
            cfg['history'].append({'created_by': 'P0 datamancy.net SSO '+name})
        cfg['rootfs']['diff_ids'].append('sha256:'+sha(raw))
        labels = cfg['config'].setdefault('Labels', {})
        labels['net.datamancy.oidc.issuer'] = ISSUER
        if name == 'donetick':
            labels['net.datamancy.donetick.backend.sha256'] = sha(payload)
        config = encode(cfg)
        mf['config'].update(descriptor(config))
        for d in mf['layers']:
            data = t.extractfile(blob(d)).read()
            require(descriptor(data)['digest'] == d['digest'], 'invalid OCI layer')
            put(out, blob(d), data)
        mf['layers'].append({'mediaType': mf['layers'][-1]['mediaType'], **descriptor(packed)})
        doc = encode(mf)
        entry.update(descriptor(doc))
        for data in (packed, config, doc):
            put(out, 'blobs/sha256/'+sha(data), data)
        put(out, 'index.json', encode(index))
        put(out, 'oci-layout', t.extractfile('oci-layout').read())
    return old_id, sha(config)


# Deliberately leave mail, usernames, subject identifiers and the local-only
# private mail service alone. Rebase DNS names, never arbitrary template values.
NAME = re.compile(r'([a-z][a-z0-9.-]*)\.p0\.home\.arpa(?![\w.-])')


def origins(text):
    def replace(match):
        name = match[1]
        if name == 'mail':
            return match[0]
        require(name in EDGE | PRIVATE | {'search', 'files-native', 'qbittorrent-native'}, 'unknown application host: '+name)
        return name+'.'+ZONE
    # The ledger callback includes a percent-encoded https:// prefix. SOGo
    # and the RTC registration use literal-dot regexes, not plain URLs.
    text = text.replace('%2Ffirefly.p0.home.arpa', '%2Ffirefly.'+ZONE)
    for host in ('groupware', 'matrix'):
        text = text.replace(host+'[.]p0[.]home[.]arpa', host+'[.]datamancy[.]net')
    text = NAME.sub(replace, text)
    require('[.]p0[.]home[.]arpa' not in text and '.p0.home.arpa' not in text.replace('mail.p0.home.arpa', ''),
            'unresolved private route in the domain profile')
    return text


def gateway(text):
    allowed = ['decisions', 'donetick', 'erp', 'kopia', 'prometheus', 'websearch']
    for name, target in [('COOKIE_DOMAINS', '.'+ZONE),
                         ('WHITELIST_DOMAINS', ','.join(host+'.'+ZONE for host in allowed))]:
        key = 'OAUTH2_PROXY_'+name+'='
        old = key+'p0.home.arpa,.p0.home.arpa\n'
        require(text.count(old) == 1, 'wrong gateway domain policy')
        text = text.replace(old, key+target+'\n')
    return text


def check_realm(text):
    realm = json.loads(text)
    require(realm['realm'] == 'p0v3' and realm['sslRequired'] == 'all', 'realm TLS policy mismatch')
    clients = [c for c in realm['clients'] if c['clientId'] not in ('account', 'account-console')]
    require(len(clients) == len({c['clientId'] for c in clients}) == 17, 'wrong client inventory')
    for client in clients:
        origin, = client['webOrigins']
        callback, = client['redirectUris']
        require(origin in {'https://'+h+'.'+ZONE for h in EDGE | PRIVATE} and callback.startswith(origin+'/')
                and '*' not in callback and not client['publicClient'] and not client['directAccessGrantsEnabled'],
                'invalid application client')


def project(base, adapters, output):
    require(not os.path.lexists(output) and not output.resolve().is_relative_to(base.resolve()),
            'new output directory outside the private bundle required')
    require(not base.is_symlink() and not any(p.is_symlink() for p in base.rglob('*')), 'symlink in bundle')
    for file, expected in LOCK.items():
        require(digest(base/file) == expected, 'not the reviewed full SSO graph: '+file)
    require('full-stack-sso-roster' in (base/'site-policy.list').read_text().splitlines(), 'not a full site')
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        b = Path(directory)/'bundle'
        shutil.copytree(base, b, ignore=lambda path, names: ['images'] if Path(path) == base else [])
        (b/'images').mkdir()
        inventory = (b/'images.tsv').read_text()
        require('caddy.oci\t'+CADDY_ID+'\n' in inventory, 'wrong Caddy build')
        for image in (base/'images').iterdir():
            name = image.stem
            if name not in ADAPTERS:
                shutil.copyfile(image, b/'images'/image.name)
                continue
            old, new = derive(image, b/'images'/image.name, name, (adapters/name).read_bytes())
            require(inventory.count(image.name+'\t'+old+'\n') == 1, 'image inventory mismatch')
            inventory = inventory.replace(old, new)
            consumers = 0
            for file in (b/'units').glob('*.container'):
                text = file.read_text()
                if 'Image='+old+'\n' in text:
                    file.write_text(text.replace('Image='+old+'\n', 'Image='+new+'\n'))
                    consumers += 1
            require(consumers == (2 if name in ('jellyfin', 'donetick') else 1), 'adapter consumer mismatch')
        require(all((b/'images'/(name+'.oci')).is_file() for name in ADAPTERS), 'missing adapter')
        (b/'images.tsv').write_text(inventory)
        files = [b/'site-pki.tsv', *b.glob('site-*templates/*'), *(b/'units').glob('*.container'), *(b/'release-inputs').iterdir()]
        for file in files:
            original = file.read_text()
            text = origins(gateway(original) if file.name == 'auth-gateway.env' else original)
            if text != original:
                file.write_text(text)
        check_realm((b/'site-full-sso-templates/identity-realm.json').read_text())
        routes = json.loads((b/'site-erp-templates/caddy.json').read_text())['apps']['http']['servers']['srv0']['routes']
        names = [host for row in routes for match in row.get('match', []) for host in match.get('host', [])]
        require(sorted(names) == sorted(h+'.'+ZONE for h in EDGE | PRIVATE), 'route inventory mismatch')
        # ingress-control is shared by several apps. Give the public frontend
        # its own internal network with the existing Caddy as the sole peer.
        with (b/'units'/(LINK+'.network')).open('x') as network:
            network.write(NETWORK)
        caddy = b/'units/p0v3-vm-caddy.container'
        marker = 'Network=p0v3-vm-net-ingress-control.network:alias=caddy\n'
        config = caddy.read_text()
        require(config.count(marker) == 1, 'unrecognized private ingress topology')
        caddy.write_text(config.replace(marker, marker+BINDING+'\n'))
        (b/'domain.json').write_bytes(encode(manifest())+b'\n')
        (b/'domain-edge.json').write_bytes(encode(edge_config())+b'\n')
        verify(b)
        b.rename(output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('base', 'adapters', 'output'):
        parser.add_argument(arg, type=Path)
    os.umask(0o077)
    project(**vars(parser.parse_args()))
