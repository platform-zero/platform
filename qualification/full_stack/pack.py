"""Finalize one compiler-produced full-stack qualification bundle; no site state."""
import argparse
import json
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


def pack_workplace(bundle):
    """Merge disposable SSO rosters and distinct local SMTP/IMAP principals."""
    bundle=Path(bundle)
    expected=('board-sso-roster chore-native-roster element-roster finance-native-roster forgejo-sso-roster '
              'grafana-native-roster home-sso-roster hub-sso-roster media-sso-roster owner-email owner-login '
              'planka-terms social-sso-roster sogo-local-roster wiki-bound-roster workplace-roster').split()
    need(sorted((bundle/'site-policy.list').read_text().splitlines())==expected,'wrong workplace policy')
    plan=obj((bundle/'auth-plan.json').read_text())
    need(plan['mode']=='sso' and all(plan['routeLabels'].get(key)=='native' for key in
        ('sogo','donetick-native','grafana','firefly')), 'wrong native endpoints')
    profiles=('wiki','hub','seafile-oidc','element','forgejo-sso','home-sso','media-sso','social-sso','board-sso','search')
    combined=compose(bundle,profiles,workplace=True)
    need(combined.keys()==SHARED|{key for key,owner in APP_INPUTS.items() if owner in profiles},
         'changed workplace template coverage')
    seed=obj(combined['mail-seed.json']); users=obj(combined['mail-users.json'])
    local=bundle/'site-localmail-templates'
    native=obj((local/'mail-seed.json').read_text()); passwords=obj((local/'mail-users.json').read_text())
    need(native[:-1]==obj((bundle/'site-templates/mail-seed.json').read_text()) and native[-1]['method']=='x:Account/set',
         'changed local mail bootstrap')
    create=native[-1]['arguments']['create']
    need(create.keys()==passwords.keys()=={'alice','bob','outsider'} and users.keys().isdisjoint(create),
         'local delivery principals overlap issuer mail')
    need(passwords=={key:'{{p0:hex:localmail-'+key+'}}' for key in create},'wrong mail credential slot')
    need({key:entry['name'] for key,entry in create.items()}==
         {'alice':'postwriter','bob':'postreader','outsider':'postvisitor'},'local mail overlaps Hub logins')
    users.update(passwords); seed[-1]['arguments']['create'].update(create)
    names=[entry['name'] for entry in seed[-1]['arguments']['create'].values()]
    need(len(set(names))==len(names),'shared mail login')
    need(len(set(users.values()))==len(users),'shared native password slot')
    for key,value in [('mail-seed.json',seed),('mail-users.json',users)]:
        combined[key]=json.dumps(value,sort_keys=True,separators=(',',':'))
    publish(bundle,combined,'site-workplace-templates')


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
    group=p.add_mutually_exclusive_group()
    group.add_argument('--lane-review',action='store_true')
    group.add_argument('--workplace',action='store_true')
    args=p.parse_args()
    (pack_workplace if args.workplace else pack_review if args.lane_review else pack)(args.bundle)
