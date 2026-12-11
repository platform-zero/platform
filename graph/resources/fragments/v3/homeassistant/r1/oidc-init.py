"""Fresh HA Core volume: commission identities, never sessions.

The provider is packaged read-only in the SSO OCI. Match its v1.4.0 subject key;
no login name or email is used for linking. Never run against an existing site.
"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import uuid

ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
PACKAGE = Path('/opt/p0/homeassistant/auth_oidc')
CONFIG = Path('/config')
INPUTS = Path('/run/secrets')


def identities(roster):
    if type(roster) is not dict or set(roster) not in ({'owner'}, {'owner', 'resident'}):
        raise ValueError('unexpected Home Assistant enrollment')
    if len(set(roster.values())) != len(roster):
        raise ValueError('roles must have distinct issuer subjects')
    for role, name, group in [('owner', 'House owner', 'system-admin'),
                              ('resident', 'House resident', 'system-users')]:
        if role not in roster:
            continue
        sub = roster[role]
        if type(sub) is not str or str(uuid.UUID(sub)) != sub or uuid.UUID(sub).version != 4:
            raise ValueError('expected canonical site UUID')
        yield role, name, group, hashlib.sha256(f'{ISSUER}.{sub}'.encode('ascii')).hexdigest()


async def commission(directory, people):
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
    people = tuple(identities(json.loads((INPUTS / 'subjects.json').read_bytes())))
    # Exclusive creation also consumes this one-shot intent on partial failure.
    components = CONFIG / 'custom_components'
    components.mkdir(mode=0o700)
    (components / 'auth_oidc').symlink_to(PACKAGE, target_is_directory=True)
    from homeassistant import runner
    asyncio.run(commission(CONFIG, people), loop_factory=runner.create_event_loop)
    if not (CONFIG / '.storage' / 'auth').is_file():
        raise RuntimeError('Home Assistant did not persist the commissioned auth store')
    with (CONFIG / 'automations.yaml').open('xb') as f:
        f.write(b'[]\n')
    with (CONFIG / 'configuration.yaml').open('xb') as f:
        f.write((INPUTS / 'configuration.yaml').read_bytes())


if __name__ == '__main__':
    main()
