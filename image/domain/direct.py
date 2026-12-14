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
    'auth-plan.json': '856b21c7a4eadbf982dc37e159a3f40756a8f99aa5b4b3dcfac72206e2ba0c1f',
    'images.tsv': '2763ac09958ae96f105e06d23fbafcbdac25007a4c99305afd78854f9c3d15a4',
    'images/caddy.oci': '72ca2422baa91dd64f1fd2aa060d29a616cbaa2b8d3967c76273718bb01dc23b',
    'images/donetick.oci': 'c9a4655e6a6e55228b60b9d60837a2343fa31b7ac214ef39fe21889ae7630f97',
    'site-templates/caddy.json': 'd275392ef8652784938fdf5438c20494d6351c4cc9a392d18a308804a3ce833e',
    'site-templates/donetick-selfhosted.yaml': 'd212dbf1987b3266b7e2203e625c863e729b36f4847e714c121270ec41f4ab34',
    'site-templates/donetick-actor-enroll.yaml': 'a37655b9cd891d1f16b79d865d317a92610ae25f565ff4e864eef6d32d645319',
}


def project(base, output):
    require(not os.path.lexists(output) and not output.resolve().is_relative_to(base.resolve()),
            'new output directory outside the native bundle required')
    require(not base.is_symlink() and not any(p.is_symlink() for p in base.rglob('*')), 'symlink in native bundle')
    for file, expected in LOCK.items():
        require(digest(base/file)==expected, 'not the reviewed DoneTick direct inputs: '+file)
    require({p.name for p in (base/'units').glob('*.container')} == DIRECT_UNITS and
            {p.name for p in (base/'images').iterdir()} == {'caddy.oci','donetick.oci'} and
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
