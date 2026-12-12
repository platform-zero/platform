"""Required cases are the generated SSO suite, not every executable in journeys/."""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JOURNEYS = ROOT / 'qualification/journeys'


def selection():
    """Use the maintained full inventory, not a second copy of its fragment pins."""
    inventory = json.loads((ROOT / 'release/p0-canonical-full.json').read_text())
    return dict(schemaVersion=2, authMode='sso', fullStack=True, fragments=inventory['fragments'])


# Keys are fixed case identities, not an arbitrary login or subject override.
def case_roster(case, disjoint, files=False, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False):
    if media:
        if not (disjoint and files and social and importer and operators and board and desk and chore and home and terminal):
            raise ValueError('separate media requires cumulative site profile')
        if case[0]=='jellyfin': return {'web':'media-web','stock-android':'media-phone'}[case[1]]
    if terminal:
        if not (disjoint and files and social and importer and operators and board and desk and chore and home):
            raise ValueError('terminal transport requires cumulative site profile')
        if case == ('qbittorrent','web'): return 'qbt-terminal'
    if home:
        if not (disjoint and files and social and importer and operators and board and desk and chore):
            raise ValueError('Home Assistant casts require cumulative site profile')
        if case[0] == 'homeassistant': return {'web':'home-web','stock-android':'home-phone'}[case[1]]
        if case == ('jupyter-notebook','web'): return 'hub-notebook'
    if chore:
        if not (disjoint and files and social and importer and operators and board and desk):
            raise ValueError('circle lead requires cumulative site profile')
        if case == ('donetick','web'): return 'chore-circle-lead'
    if desk:
        if not (disjoint and files and social and importer and operators and board): raise ValueError('Customer writer requires cumulative site profile')
        if case == ('erpnext','web'): return 'desk-customer-writer'
    if board:
        if not (disjoint and files and social and importer and operators): raise ValueError('board lead requires cumulative site profile')
        if case == ('planka','web'): return 'board-project-lead'
    if operators:
        if not (disjoint and files and social and importer): raise ValueError('operator casts require cumulative site profile')
        cast = {('prometheus','web'):'op-metrics', ('node-exporter','web'):'op-exporter',
                ('keycloak','web'):'op-identity', ('kopia','web'):'op-backup', ('crowdsec','web'):'op-guard'}.get(case)
        if cast is not None: return cast
    if importer and not (disjoint and files and social): raise ValueError('importer cast requires cumulative site profile')
    if importer and case == ('firefly-iii','web-importer'): return 'finance-importer'
    if social and not (files and disjoint): raise ValueError('social casts require the cumulative site profile')
    if social and case[0] == 'mastodon':
        return {'web':'social-web','stock-android':'social-phone'}[case[1]]
    if files and not disjoint: raise ValueError('Files casts require the disjoint site profile')
    if files:
        cast = {('seafile','web'):'files-web', ('seafile','stock-android'):'files-phone',
                ('onlyoffice','web'):'office-files'}.get(case)
        if cast is not None: return cast
    if not disjoint: return 'original'
    return {('element','stock-android'):'chat-phone', ('livekit','web'):'call-web',
            ('livekit','stock-android'):'call-phone', ('grafana','web'):'dash-excluded'}.get(case,'original')


def required_cases(terminal=False):
    # The tracker defines client coverage; it does not provide results for this tier.
    with (ROOT / 'qualification/docs/journey-auth-completion.csv').open(newline='') as f:
        rows = list(csv.DictReader(f))
    catalog = json.loads((ROOT / 'graph/resources/fragments/guest-auth-catalog.json').read_text())
    expected = {ref.split('/')[1] for ref, module in catalog.items() if 'sso' in module}
    services = [r['service'] for r in rows]
    if set(services) != expected or len(services) != len(expected):
        raise ValueError('SSO catalog and tracked journeys differ')
    cases = []
    for row in rows:
        name = row['service']
        cases.append((name, 'web'))
        if name == 'firefly-iii':
            cases.append((name, 'web-importer'))
        # A failed or pending receipt must never remove a required client from a future run.
        if row['android_scope'] == 'stock' and row['android_sso_status'] != 'no_route':
            cases.append((name, 'stock-android'))
        elif row['android_scope'] == 'via_client' and name == 'livekit':
            cases.append((name, 'stock-android'))
    if terminal:
        qbt=('qbittorrent','web'); cases.remove(qbt); cases.append(qbt)
    return tuple(cases)
