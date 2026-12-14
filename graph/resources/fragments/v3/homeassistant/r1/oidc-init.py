"""Fresh HA Core volume: commission identities, never sessions.

The provider is packaged read-only in the SSO OCI. Match its v1.4.0 subject key;
no login name or email is used for linking. Never run against an existing site.
"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import uuid

ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
PACKAGE = Path('/opt/p0/homeassistant/auth_oidc')
CONFIG = Path('/config')
INPUTS = Path('/run/secrets')
CASES = ('web', 'phone')
BASE_ROLES = [('owner', 'House owner', 'system-admin'), ('resident', 'House resident', 'system-users')]
CASE_ROLES = [(f'{case}-{role}', f'House {case} {role}', 'system-users')
              for case in CASES for role in ('resident', 'observer')]
FULL = {'owner', *(r for r, _, _ in CASE_ROLES)}
PROXY_IP = '172.30.250.6'
PROXY_YAML = f'http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - {PROXY_IP}'.encode('ascii')


def separate_http(yaml):
    # A new appliance ships exactly this HTTP policy. Reject wider or duplicate
    # proxy settings rather than translating arbitrary administrator YAML.
    blocks = list(re.finditer(rb'(?m)^http:[^\n]*(?:\n[ \t]+[^\n]*)*', yaml))
    if len(blocks) != 1 or blocks[0].group() != PROXY_YAML or yaml[blocks[0].end():][:1] != b'\n':
        raise ValueError('unreviewed Home Assistant HTTP settings')
    block = blocks[0]
    return yaml[:block.start()] + yaml[block.end()+1:]


async def commission_http(hass, directory):
    from homeassistant.components.http.config import HTTPConfigStore, STORAGE_KEY

    if STORAGE_KEY != 'http' or os.path.lexists(directory / '.storage' / STORAGE_KEY):
        raise RuntimeError('expected fresh Home Assistant HTTP store')
    store = HTTPConfigStore(hass)
    await store.async_migrate_yaml({'use_x_forwarded_for': True, 'trusted_proxies': [PROXY_IP]})
    # Core treats a YAML migration as a five-minute pending trial. The appliance
    # already declares the policy and pins that one Caddy IP in Quadlet. Make it
    # stable once on an empty volume; never modify either slot on a restart/disk
    # restore. Keep Core's native persistence, validation and later trial flow.
    await store.async_promote_pending()
    disk = HTTPConfigStore(hass)
    await disk.async_load()
    if (not disk.yaml_migration_done or disk.pending is not None or disk.stable.get('server_port') != 8123
            or disk.stable.get('use_x_forwarded_for') is not True
            or disk.stable.get('trusted_proxies') != [PROXY_IP + '/32']):
        raise RuntimeError('Home Assistant did not persist the fixed HTTP policy')


def identities(roster):
    if type(roster) is not dict or set(roster) not in ({'owner'}, {'owner', 'resident'}, FULL):
        raise ValueError('unexpected Home Assistant enrollment')
    if len(set(roster.values())) != len(roster):
        raise ValueError('roles must have distinct issuer subjects')
    for role, name, group in BASE_ROLES + CASE_ROLES:
        if role not in roster:
            continue
        sub = roster[role]
        if type(sub) is not str or str(uuid.UUID(sub)) != sub or uuid.UUID(sub).version != 4:
            raise ValueError('expected canonical site UUID')
        yield role, name, group, hashlib.sha256(f'{ISSUER}.{sub}'.encode('ascii')).hexdigest()


def fixture_documents():
    automations, dashboards = [], {}
    for case in CASES:
        hall = f'input_boolean.{case}_hall_switch'
        lamp = f'input_boolean.{case}_porch_lamp'
        automations.append({'id': f'{case}_porch_rule', 'alias': f'{case.title()} porch lamp rule',
                            'triggers': [{'trigger': 'state', 'entity_id': hall, 'from': 'off', 'to': 'on'}],
                            'actions': [{
                                'action': 'input_boolean.turn_on',
                                'target': {'entity_id': lamp},
                            }],
                            'mode': 'single'})
        dashboards[f'{case}-controls.json'] = {'views': [{'title': 'Hall', 'path': 'hall', 'cards': [
            {'type': 'entities', 'title': 'House controls', 'show_header_toggle': False, 'entities': [hall, lamp]}]}]}
    return {'automations.yaml': automations, **dashboards}


async def commission(directory, people, full=False):
    from homeassistant.auth import auth_manager_from_config, models
    from homeassistant.config_entries import ConfigEntries
    from homeassistant.core import HomeAssistant
    from homeassistant.helpers import device_registry as dr, entity_registry as er

    # Match the pinned Core auth CLI's registry and persistence lifecycle, but
    # start no HTTP listener, register no local provider and request no tokens.
    hass = HomeAssistant(str(directory))
    hass.config_entries = ConfigEntries(hass, {})
    await hass.config_entries.async_initialize()
    dr.async_setup(hass)
    await asyncio.gather(dr.async_load(hass), er.async_load(hass))
    hass.auth = await auth_manager_from_config(hass, [], [])
    if await hass.auth.async_get_users() or hass.auth.auth_providers:
        raise RuntimeError('expected fresh empty authentication store')
    # Core ignores async_stop on a manager which never started. Run its event
    # lifecycle (no network integrations are loaded) so final-write persists auth.
    await hass.async_start()
    await commission_http(hass, directory)
    for role, name, group, key in people:
        user = await hass.auth.async_create_user(name, group_ids=[group])
        owner = role == 'owner'
        if (user.is_owner != owner or user.is_admin != owner or user.system_generated
                or [g.id for g in user.groups] != [group] or user.credentials or user.refresh_tokens):
            raise RuntimeError('unexpected Home Assistant role')
        cred = models.Credentials(auth_provider_type='auth_oidc', auth_provider_id='default', data={'sub': key})
        await hass.auth.async_link_user(user, cred)
        if user.credentials != [cred] or cred.is_new or user.refresh_tokens:
            raise RuntimeError('subject credential was not linked')
    if full:
        # Appliance-only commissioning, not the client-side scored switch or
        # a login. The Core setup has a fixed local configuration and no demo
        # integrations, analytics consent, account sessions, or recorder rows.
        from homeassistant.components.onboarding import OnboardingStorage, STORAGE_KEY, STORAGE_VERSION
        from homeassistant.components.onboarding.const import STEPS
        if STORAGE_VERSION != 4 or set(STEPS) != {'user', 'core_config', 'analytics', 'integration'}:
            raise RuntimeError('unreviewed Home Assistant onboarding schema')
        store = OnboardingStorage(hass, STORAGE_VERSION, STORAGE_KEY, private=True)
        if await store.async_load() is not None:
            raise RuntimeError('existing onboarding store retained')
        await store.async_save({'done': list(STEPS)})
    await hass.async_stop()


def main():
    import importlib.metadata
    os.umask(0o077)
    if importlib.metadata.version('homeassistant') not in {'2026.10.4', '2026.12.2'}:
        raise RuntimeError('unreviewed Core version')
    if json.loads((PACKAGE / 'manifest.json').read_bytes())['version'] != '1.4.0':
        raise RuntimeError('unreviewed OIDC provider version')
    if CONFIG.is_symlink() or any(CONFIG.iterdir()):
        raise RuntimeError('Home Assistant OIDC commissioning requires a new empty volume')
    roster = json.loads((INPUTS / 'subjects.json').read_bytes())
    people = tuple(identities(roster))
    full = set(roster) == FULL
    yaml = (INPUTS / 'configuration.yaml').read_bytes()
    if full != (b'\n    phone-controls:\n' in yaml and b'\n    web-controls:\n' in yaml):
        raise RuntimeError('Home Assistant case roster and baseline differ')
    yaml = separate_http(yaml)  # No stale YAML migration or ignored-policy warning.
    # Exclusive creation also consumes this one-shot intent on partial failure.
    components = CONFIG / 'custom_components'
    components.mkdir(mode=0o700)
    (components / 'auth_oidc').symlink_to(PACKAGE, target_is_directory=True)
    from homeassistant import runner
    asyncio.run(commission(CONFIG, people, full), loop_factory=runner.create_event_loop)
    if not (CONFIG / '.storage' / 'auth').is_file():
        raise RuntimeError('Home Assistant did not persist the commissioned auth store')
    for name, document in (fixture_documents() if full else {'automations.yaml': []}).items():
        with (CONFIG / name).open('x', encoding='utf-8') as f:
            json.dump(document, f)
            f.write('\n')
    with (CONFIG / 'configuration.yaml').open('xb') as f:
        f.write(yaml)


if __name__ == '__main__':
    main()
