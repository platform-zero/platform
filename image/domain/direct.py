#!/usr/bin/env python3
"""Project only the reviewed native DoneTick bundle; no issuer or public signup."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile

from adapters import digest, require
from policy import BINDING, DIRECT_HOST, DIRECT_UNITS, LINK, NETWORK, edge_config, manifest, verify

PRIVATE_HOST = 'donetick-native.p0.home.arpa'
LOCK = {
    'auth-plan.json': '18c396b9e3dc9b295e88a34979724c6624d6363572bab598f165458987e720cf',
    'images.tsv': '39d42ec413eba27195cad809b14ff12845c8cf5fa78062cfd9714716d90ed211',
    'images/caddy.oci': '72ca2422baa91dd64f1fd2aa060d29a616cbaa2b8d3967c76273718bb01dc23b',
    'images/donetick.oci': '92e1dba58e7fb439918f725c1015a74b5eafde947c1909866f2a128bdf806cdc',
    'images/postgres-timescale.oci': '73431224f20e75c4ec2727fdb7668edb05fe17504829494e3a26439ea2044fca',
    'site-templates/donetick-db-setup.sql': '78dcfe16f96f3099bb719a8363d3efbbfa33b059e8cbd614c7248e901bed952f',
    'site-templates/postgres-hba.conf': '17243643c28329f3177e00dff8695f5ec771d65a0b06397160b985f5f3858da9',
    'site-templates/caddy.json': 'd275392ef8652784938fdf5438c20494d6351c4cc9a392d18a308804a3ce833e',
    'site-templates/donetick-selfhosted.yaml': '555f88b93d28fbba4e6bfe5fee6fab22706125d6adbe621a408646e291e68478',
    'site-templates/donetick-actor-enroll.yaml': 'a54c08ed30c8d56355965453b6cacd7da71c624a31f901aa529837f0c0f4b18f',
}


def project(base, output):
    require(not os.path.lexists(output) and not output.resolve().is_relative_to(base.resolve()),
            'new output directory outside the native bundle required')
    require(not base.is_symlink() and not any(p.is_symlink() for p in base.rglob('*')), 'symlink in native bundle')
    for file, expected in LOCK.items():
        require(digest(base/file)==expected, 'not the reviewed DoneTick direct inputs: '+file)
    require({p.name for p in (base/'units').glob('*.container')} == DIRECT_UNITS and
            {p.name for p in (base/'images').iterdir()} == {'caddy.oci','donetick.oci','postgres-timescale.oci'} and
            set((base/'site-policy.list').read_text().splitlines()) == {'owner-email','owner-login','chore-native-roster'},
            'not an isolated DoneTick closure')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        bundle = Path(tmp)/'bundle'
        shutil.copytree(base, bundle)
        for fn, count in [('caddy.json',2),('donetick-selfhosted.yaml',3),('donetick-actor-enroll.yaml',3)]:
            file = bundle/'site-templates'/fn
            text = file.read_text()
            require(text.count(PRIVATE_HOST)==count, 'unexpected DoneTick authority')
            file.write_text(text.replace(PRIVATE_HOST, DIRECT_HOST))
        units = bundle/'units'
        (units/(LINK+'.network')).write_text(NETWORK)
        caddy = units/'p0v3-vm-caddy.container'
        text = caddy.read_text()
        anchor = 'Network=p0v3-vm-net-ingress-control.network\n'
        require(text.count(anchor)==1, 'unknown native Caddy topology')
        caddy.write_text(text.replace(anchor, anchor+BINDING+'\n'))
        (bundle/'domain.json').write_text(json.dumps(manifest('direct'))+'\n')
        (bundle/'domain-edge.json').write_text(json.dumps(edge_config('direct'))+'\n')
        verify(bundle)
        bundle.rename(output)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path)
    parser.add_argument('output', type=Path)
    project(**vars(parser.parse_args()))
