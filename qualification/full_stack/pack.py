"""Finalize one compiler-produced full-stack qualification bundle; no site state."""
import argparse
import os
from pathlib import Path
import tempfile

from compose import compose, need, obj, SHARED

PROFILES = ('wiki','hub','prometheus','sogo-sso','seafile-oidc','element','forgejo-sso',
            'home-sso','media-sso','social-sso','board-sso','grafana-sso','erp','finance','chore','search','transfer-sso')
# Keep per-app recipes under their original producer for the guest renderer's
# marker custody checks. No roster may replace another app's setting or ingress.
APP_INPUTS = {
    'caddy.json':'erp', 'erp-site-bootstrap.env':'erp',
    'donetick-actor-enroll.env':'chore', 'donetick-app-nonmember-signup.json':'chore',
    'donetick-outsider-signup.json':'chore','homeassistant-oidc-subjects.json':'home-sso',
    'jellyfin-oidc-subjects.json':'media-sso','jupyterhub-hub-settings.json':'hub',
    'mas.yaml':'element','mastodon-oidc-subjects.json':'social-sso','planka-oidc-subjects.json':'board-sso',
    'seafile-oidc.json':'seafile-oidc','seafile-users.json':'seafile-oidc',
    'sogo-setup.sql':'sogo-sso','sogo.conf':'sogo-sso',
}


def pack(bundle):
    bundle=Path(bundle)
    required=set((bundle/'site-policy.list').read_text().splitlines())
    need({'full-stack-sso-roster','element-roster','qbt-legal','planka-terms','sogo-sso-roster'} <= required
         and required.isdisjoint({'qbt-private-peer','sogo-local-sso-roster'}), 'wrong commissioning policy')
    need(obj((bundle/'auth-plan.json').read_text())['mode']=='sso', 'wrong stack mode')
    combined=compose(bundle,PROFILES)
    need(combined.keys()==SHARED | APP_INPUTS.keys(),'changed full-stack template coverage')
    for name,profile in APP_INPUTS.items():
        need(combined[name]==(bundle/f'site-{profile}-templates'/name).read_text(), 'unexpected application template writer')
    target=bundle/'site-full-sso-templates'
    need(not os.path.lexists(target),'refusing to replace combined templates')
    with tempfile.TemporaryDirectory(dir=bundle,prefix='.compose-') as work:
        stage=Path(work)/'templates'; stage.mkdir(mode=0o700)
        for name in sorted(SHARED):
            (stage/name).write_text(combined[name])
        stage.rename(target)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('bundle',type=Path);pack(p.parse_args().bundle)
