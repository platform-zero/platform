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


def required_cases():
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
    return tuple(cases)
