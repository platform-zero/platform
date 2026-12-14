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
    bao=required & {'openbao-human-roster','openbao-parity-roster'}
    need(len(bao)<=1,'ambiguous Bao profile')
    combined=compose(bundle,PROFILES + (('openbao',) if bao else ()))
    need(combined.keys()==SHARED | APP_INPUTS.keys(),'changed full-stack template coverage')
    for name,profile in APP_INPUTS.items():
        need(combined[name]==(bundle/f'site-{profile}-templates'/name).read_text(), 'unexpected application template writer')
    publish(bundle,combined,'site-full-sso-templates')


def pack_review(bundle):
    """Separate fixed roster. This must not opt into full-stack qualification."""
    bundle=Path(bundle)
    expected=['element-roster','forgejo-sso-roster','lane-review-roster','owner-email','owner-login']
    need(sorted((bundle/'site-policy.list').read_text().splitlines())==expected,'wrong review policy')
    need(obj((bundle/'auth-plan.json').read_text())['mode']=='sso','review requires SSO')
    combined=compose(bundle,('element','forgejo-sso'))
    need(combined.keys()==SHARED|{'mas.yaml'},'changed review template coverage')
    need(combined['mas.yaml']==(bundle/'site-element-templates/mas.yaml').read_text(),'unexpected MAS writer')
    publish(bundle,combined,'site-lane-review-templates')


def publish(bundle,combined,name):
    target=bundle/name
    need(not os.path.lexists(target),'refusing to replace combined templates')
    with tempfile.TemporaryDirectory(dir=bundle,prefix='.compose-') as work:
        stage=Path(work)/'templates'; stage.mkdir(mode=0o700)
        for name in sorted(SHARED):
            (stage/name).write_text(combined[name])
        stage.rename(target)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('bundle',type=Path)
    p.add_argument('--lane-review',action='store_true')
    args=p.parse_args()
    (pack_review if args.lane_review else pack)(args.bundle)
