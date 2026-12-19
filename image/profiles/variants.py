"""Reviewed compiler template variants. The guest independently gates enrollment and custody."""
from pathlib import Path
import sys

SHARED = {'identity-realm.json', 'identity-runtime.env', 'mail-seed.json', 'mail-users.json'}
FULL = ('wiki','hub','prometheus','sogo-sso','seafile-oidc','element','forgejo-sso',
        'home-sso','media-sso','social-sso','board-sso','grafana-sso','erp','finance','chore','search','transfer-sso')
WORKPLACE = ('wiki','hub','seafile-oidc','element','forgejo-sso','home-sso','media-sso','social-sso','board-sso','search')
REVIEW = ('element', 'forgejo-sso')
CHORE = {'donetick-actor-enroll.env', 'donetick-outsider-signup.json', 'donetick-app-nonmember-signup.json'}
SOGO = {'sogo-setup.sql', 'sogo.conf'}
# Extra files copied unchanged (Hub Caddy) are not writers in the combined roster.
WRITERS = {
    'erp': {'caddy.json', 'erp-site-bootstrap.env'}, 'chore': CHORE,
    'home-sso': {'homeassistant-oidc-subjects.json'}, 'media-sso': {'jellyfin-oidc-subjects.json'},
    'hub': {'jupyterhub-hub-settings.json'}, 'element': {'mas.yaml'},
    'social-sso': {'mastodon-oidc-subjects.json'}, 'board-sso': {'planka-oidc-subjects.json'},
    'seafile-oidc': {'seafile-oidc.json', 'seafile-users.json'}, 'sogo-sso': SOGO,
}


def writers(profiles):
    owners = {}
    for profile in profiles:
        for name in sorted(WRITERS.get(profile, ())):
            if name in owners or name in SHARED:
                raise ValueError('conflicting roster writer: '+name)
            owners[name] = profile
    return owners


FILES = {key: SHARED | WRITERS.get(key, set()) for key in FULL + (
    'mail', 'openbao', 'workplace', 'lane-review', 'full-sso', 'alertmanager')}
FILES.update({
    'hub': FILES['hub'] | {'caddy.json'}, 'mas': SHARED | {'mas.yaml'},
    'grafana': SHARED | {'caddy.json'}, 'ntfy': SHARED | {'caddy.json', 'ntfy-config.yml'},
    'seafile': SHARED | {'caddy.json', 'seafile-users.json'}, 'seafile-native': {'seafile-users.json'},
    'finance-native': {'firefly-onboarding.env'}, 'erp-native': {'erp-site-bootstrap.env'},
    'chore-native': CHORE, 'forgejo': {'forgejo-migration.env'},
    'sogo': SOGO | {'mail-seed.json', 'mail-users.json'}, 'localmail': SOGO | {'mail-seed.json', 'mail-users.json'},
})


def install(bundle, payload):
    """Only non-operator projections. Copy reviewed names, never arbitrary directory contents."""
    known = {'site-'+key+'-templates': files for key, files in FILES.items()}
    for folder in bundle.glob('site-*-templates'):
        if folder.name not in known or folder.is_symlink() or not folder.is_dir():
            raise ValueError('unapproved roster directory: '+folder.name)
    for folder, files in known.items():
        source = bundle/folder
        if not source.exists():
            continue
        if {p.name for p in source.iterdir()} != files:
            raise ValueError('unexpected roster inputs: '+folder)
        destination = payload/folder
        destination.mkdir()
        for name in sorted(files):
            base, variant = payload/'site-templates'/name, source/name
            if any(p.is_symlink() or not p.is_file() for p in (base, variant)):
                raise ValueError('unbound or linked roster input: '+name)
            target = destination/name
            target.write_bytes(variant.read_bytes())
            target.chmod(0o444)


if __name__ == '__main__':
    install(Path(sys.argv[1]), Path(sys.argv[2]))
