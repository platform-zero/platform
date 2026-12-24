#!/usr/bin/python3 -IB
"""Private Workplace development inventory. Never mutates the Services scorecard."""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
WORKPLACE=ROOT/'workplace'

CYCLE_INPUTS = ('qualification/integrity/restore_device.py','qualification/integrity/completion.py',
                'workplace/actor.py','workplace/oidc.py','workplace/principals.py','workplace/guest/admission.py',
                'workplace/guest/accounts.py','workplace/guest/provider.py','workplace/guest/network.py','workplace/guest/sshd_config',
                'workplace/guest/peer','workplace/guest/enroll.py','workplace/worklane',
                *(f'workplace/tests/{name}' for name in (
                    'diagnostic.py','terminal.py','issuer.py','issuer.cjs','bound_ssh.py','static_homes.py','sibling_suspend.py','sibling_agent.py','sibling_client.py',
                    'admission_link.py','limits_probe.py','workplace_plan.py','paired_board.py',
                    'board_link.py','board-link.cjs','native-cases.sh','native.cjs','planka.cjs','native.py','matrix_signing.py',
                    'forgejo.cjs','homeassistant.cjs','jellyfin.cjs','wikijs.cjs','matrix.cjs','jupyterhub.cjs',
                    'seafile.cjs','mastodon.cjs','client-link.cjs','oauth-return.cjs','dashboard_grants.py',
                    'donetick.cjs','grafana.cjs','firefly-iii.cjs','stalwart.cjs','sogo.cjs',
                    'delivery.py','paired_native.py','paired_search.py','search_grants.py','search-lane.cjs')),
                *(f'workplace/clients/{name}' for name in ('p0','p0-model','services.py','documents.py','repository.py',
                    'lane.py','files.py','media.py','messaging.py','notebook.py','organizer.py','submission.py','workplace.ts')))

PROCESS={
    'access':['first-login','issuer-subject','mfa','nonmember','session-revocation','new-login-denied'],
    'lifecycle':['create','open','stop','start','delete'],
    'isolation':['other-user','same-owner-other-lane','immutable-root','network','account-limits'],
    'persistence':['disconnect','reboot','replacement','stopped-stays-stopped','device-state'],
    'agent-operation':['stock-pi','account-provider','no-durable-provider-key','background-work','multiple-models'],
}
NATIVE={
    'planka':'move-comment','matrix':'encrypted-reply','forgejo':'issue-review','wikijs':'publish-revision',
    'seafile':'share-draft','stalwart':'mail-delivery','sogo':'schedule-contact','donetick':'complete-task',
    'searxng':'real-search','grafana':'author-dashboard','jupyterhub':'execute-notebook',
    'firefly-iii':'record-expense','homeassistant':'virtual-control','jellyfin':'play-resume','mastodon':'private-mention',
}
SCOPED={'planka':'planka-sso','matrix':'element-sso','forgejo':'forgejo-sso','stalwart':'localmail-sso','seafile':'seafile-sso',
        'homeassistant':'homeassistant-sso','jupyterhub':'jupyterhub-sso','sogo':'sogo','mastodon':'mastodon-sso','jellyfin':'jellyfin-sso','wikijs':'wikijs','grafana':'grafana-direct','searxng':'searxng',
        'firefly-iii':'firefly-direct','donetick':'donetick-direct'}


# Scoped disposable SSO handoffs. The fixture supplies actors, never native credit.
LANE_FIXTURES = {
    'search': ('searxng','workplace.searxng.real-search'),
    'board': ('planka','planka.move-card'),
    'forgejo': ('forgejo','forgejo.collaborate'),
    'homeassistant': ('homeassistant','homeassistant.toggle-virtual'),
    'jellyfin': ('jellyfin','jellyfin.play-resume'),
    'wikijs': ('wikijs','wikijs.publish-revision'),
    'matrix': ('matrix','element.encrypted-reply'),
    'jupyterhub': ('jupyterhub','jupyterhub.isolate-workspace'),
    'seafile': ('seafile','seafile.share-revoke'),
    'mastodon': ('mastodon','mastodon.private-mention'),
    'tasks': ('donetick','donetick.complete-task'),
    'dashboard': ('grafana','grafana.save-dashboard'),
    'ledger': ('firefly-iii','firefly-iii.record-expense'),
    'delivery': ('stalwart','mailserver.local-delivery'),
    'organizer': ('sogo','mailserver.local-delivery'),
}
# Disposable sibling rehearsals only. Pin the exact reviewed commissioning
# bytes independently of the site, grant and browser-supplied application.
SIBLING_POLICIES = {
    'donetick': '8a1247bcb61ce054a83664e47212c4427806c1ad1baff2c8d3f1e8adfeb0b8b9',
    'homeassistant': '7c6c4b0a84ec930e31fc513559deb9c899abd61a517ed0cb8f8edda10661b957',
    'jellyfin': 'efeaca73635a6e6242e93e9781aedc96b9519ca18aa94676d3b02683a831d470',
    'wikijs': '6f52f2beff4c04e2d314b57b628f4e2dea26db182bbb543d9d35aba38e9b48ac',
    'jupyterhub': 'e032b3d9b4c5bec1741356a8f774e5f366f963f90f06761617b3b3dc55d2863e',
    'seafile': '9a9eca422e08b57ad496c04048e705f5197ddf97d2698050ab1eac4f322b3dba',
    'forgejo': '198ba05c243ae3b895ae666c2055dac16293f18aba75cf59ecccc5a91a18a4ed',
    'mastodon': 'd7187907eb6809fa038f70222ceb51646e675559d05e0b6c7c2f38529b2ad851',
    'firefly-iii': 'ba012dc4ba840874f5eb13683b42b3f8eecdadf953d756c3ff0d9e9e38fcc6cb',
    'grafana': 'f360a3fa281c2227b8ff98854e1f348c6d26543ba74a02effe67a203acf52dee',
    'planka': 'cb52acb37ec557533ba0c9da3a0e616e041f7e4e93f7215b94a7c300160972c6',
    'sogo': '401228919fd20348b81406013780a6fab2af158e739d03e5ab33a805566b483a',
    'stalwart': '401228919fd20348b81406013780a6fab2af158e739d03e5ab33a805566b483a',
    'matrix': '9adf517a7c1e83525bfeb89c41a99df834499305216d3b06886102257ef29995',
}


# The mixed native pass has separate, explicit authority. It excludes
# upstream search and does not supply any of the lifecycle witnesses.
INSPECTION=('installed-enroll','installed-observe')
MATRIX_REBOOT='matrix-reboot'
MATRIX_RESTORE='matrix-restore'
MATRIX_CUTS={MATRIX_REBOOT:'device-reboot',MATRIX_RESTORE:'device-restore'}
SEARCH='searxng'
SEARCH_JOURNEY=b'workplace.searxng.real-search'
SEARCH_POLICY='887554a328e1ada7a86f1e491d2b27df45fa555fc5a6d13a14d9c73f60cf60fc'
PRIVATE_NATIVE='private-native'
PRIVATE_CYCLE='private-cycle'
INTEGRATED_CYCLE='integrated-cycle'
PRIVATE_POLICY='08efb03bfcfa10e0153ddcf724750de802f98377dd3a613bd701f3ada024b0b8'


def sibling_suite(app):
    if app not in SIBLING_POLICIES and app!=SEARCH:
        raise PermissionError('unapproved sibling client')
    return 'localmail-direct' if app in ('sogo','stalwart') else SCOPED[app]


def sibling_authority(app):
    # Shared site policy is not shared permission to send a message.
    if app in INSPECTION:return ('workplace.read-lane:'+app+'-once').encode('ascii')
    if app in MATRIX_CUTS:return ('workplace.matrix:'+MATRIX_CUTS[app]+'-once').encode('ascii')
    if app==SEARCH:return SEARCH_JOURNEY+b':paired-once'
    if app==PRIVATE_NATIVE:return b'workplace.private:native-only-once'
    if app==PRIVATE_CYCLE:return b'workplace.private:issued-three-boots-once'
    if app==INTEGRATED_CYCLE:return b'workplace.integrated:issued-three-boots-once'
    return (app+':'+sibling_suite(app)+'-once').encode('ascii')


RW_MATRIX='returning-matrix-restore'
RW_POLICY='1984777c280b75665f8063d5d7f7675de87ef3450b25105e07d0087f55d4593c'


def sibling_site(app,credentials):
    if app==RW_MATRIX:
        return (set(credentials)=={'p0-ca-sibling','p0-ca-disruptive','p0-commission-v1'} and
                credentials['p0-ca-sibling']==b'workplace.matrix:returning-device-restore-once' and
                credentials['p0-ca-disruptive']==b'workplace.matrix.returning-device-restore' and
                hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==RW_POLICY)
    if app==SEARCH:
        return (set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1','p0-ca-journey','p0-ca-disruptive','p0-ca-search'}
                and credentials['p0-ca-journey']==credentials['p0-ca-disruptive']==SEARCH_JOURNEY
                and credentials['p0-ca-search']==SEARCH_JOURNEY+b' upstream-web-v2'
                and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
                and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==SEARCH_POLICY)
    if app==INSPECTION[1]:return credentials=={'p0-ca-sibling':sibling_authority(app)}
    if app==INSPECTION[0]:
        return (set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1','p0-ca-disruptive'}
                and credentials['p0-ca-disruptive']==b'workplace.read-lane.setup'
                and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
                and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==PRIVATE_POLICY)
    if app in MATRIX_CUTS:
        return (set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1','p0-ca-disruptive'}
                and credentials['p0-ca-disruptive']==('workplace.matrix.'+MATRIX_CUTS[app]).encode('ascii')
                and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
                and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==SIBLING_POLICIES['matrix'])
    if app==INTEGRATED_CYCLE:
        return (set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1','p0-ca-journey','p0-ca-disruptive','p0-ca-search'}
                and credentials['p0-ca-journey']==credentials['p0-ca-disruptive']==b'workplace.integrated'
                and credentials['p0-ca-search']==SEARCH_JOURNEY+b' upstream-web-v2'
                and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
                and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==PRIVATE_POLICY)
    if app in (PRIVATE_NATIVE,PRIVATE_CYCLE):
        return (set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1','p0-ca-journey','p0-ca-disruptive'}
                and credentials['p0-ca-journey']==credentials['p0-ca-disruptive']==b'workplace.private'
                and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
                and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==PRIVATE_POLICY)
    return (app in SIBLING_POLICIES and set(credentials)=={'p0-ca-disposable','p0-ca-sibling','p0-commission-v1'}
            and credentials['p0-ca-disposable']==b'fresh-v1' and credentials['p0-ca-sibling']==sibling_authority(app)
            and hashlib.sha256(credentials['p0-commission-v1']).hexdigest()==SIBLING_POLICIES[app])


# These direct applications need the mixed Workplace site for the real issuer.
MIXED_MODES = frozenset(('tasks','dashboard','ledger','delivery','organizer'))
LANE_MODES = {'workplace.'+app+'.'+NATIVE[app]:mode for mode,(app,_) in LANE_FIXTURES.items()}

# One install, one set of bindings. Stalwart and SOGo share the same handoff.
GROUPS = ('private','integrated')
HANDOFFS = ('planka','forgejo','matrix','wikijs','seafile','stalwart','donetick','grafana',
            'jupyterhub','firefly-iii','homeassistant','jellyfin','mastodon')
# Cold profile imports run under their own issued authority, before any
# application grant. They are not an extra application or search witness.
LANE_SETUP='lane-setup'
INTEGRATED_HANDOFFS=(LANE_SETUP,SEARCH,*HANDOFFS)


def native_order(group):
    if group not in GROUPS:
        raise ValueError('unknown native group')
    apps = [app for name in HANDOFFS for app in (('stalwart','sogo') if name=='stalwart' else (name,))]
    if len(apps)!=14 or set(apps)!=set(NATIVE)-{'searxng'}:
        raise ValueError('incomplete shared native handoffs')
    return (['searxng'] if group=='integrated' else [])+apps


def _runner_paths():
    for path in (ROOT/'qualification/journey_core',WORKPLACE/'clients'):
        if str(path) not in sys.path:sys.path.insert(0,str(path))


def source_digest():
    _runner_paths()
    from plan import digest, runner_digest
    files={}
    for directory in (WORKPLACE, WORKPLACE/'guest',WORKPLACE/'tests',WORKPLACE/'clients'):
        for p in directory.iterdir():
            if p.name.startswith('.') or p.suffix=='.md' or p.is_dir(): continue
            if not p.is_file() or p.is_symlink(): raise ValueError('unsafe runner input')
            files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (ROOT/'image/virtio_mem.py',ROOT/'image/search_link.py',ROOT/'image/make-uefi-qcow2.sh',
              ROOT/'image/boot-media.sh',ROOT/'image/guest/grub.cfg',
              ROOT/'image/cold-site.py',ROOT/'qualification/integrity/generation.py',ROOT/'qualification/integrity/chat.py'):
        files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    return digest({'workplace':files,'services':runner_digest()})


def inventory():
    if set(SCOPED)!=set(NATIVE) or len(NATIVE)!=15:raise ValueError('unexpected client inventory')
    rows=[]
    for name,action in NATIVE.items():
        controls=['native.py '+name+(' IMAGE --real-search' if name=='searxng' else '')]
        if name=='searxng':
            controls.extend(['native.py searxng SEARCH_LANES_IMAGE --real-search --workload-accounts',
                             'paired.py SEARCH_LANES_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME --real-search'])
        elif name=='planka':
            controls.append('paired.py PLANKA_SSO_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME')
        rows.append(dict(id=name+'.'+action,group='native',diagnostics=controls,
                         requires=['own-account',action,'independent-witness','authorization']))
    if len({r['id'] for r in rows})!=len(NATIVE): raise ValueError('duplicate journey')
    return rows


def contract(runner):
    """Pure public plan, also checked when sealing or inspecting a stopped pair."""
    return dict(schema=2,planOnly=True,production=False,releaseCredit=False,profile='workplace-development',
                deployment='single-services-workplace-pair',sharedChecks=PROCESS,
                selected=inventory(),scopedControls=SCOPED,runnerSha256=runner)


def manifest():
    _runner_paths()
    from plan import digest
    from services import READS
    if set(NATIVE)!=set(READS)|{'stalwart','sogo','searxng'}:raise ValueError('unexpected client inventory')
    if any(not (WORKPLACE/'tests'/(name+'.cjs')).is_file() for name in NATIVE):
        raise ValueError('missing client driver')
    result=contract(source_digest())
    return {**result,'planSha256':digest(result)}


if __name__=='__main__':
    print(json.dumps(manifest(),indent=2))
