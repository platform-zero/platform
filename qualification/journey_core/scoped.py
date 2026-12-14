"""Scoped compatibility adapter. Fixture ownership remains with the caller."""
import subprocess
from disposable_vm import fixture
from journey_registry import JOURNEYS, binding


def auth_mode(args):
    return 'direct' if args.direct else 'sso' if args.sso else 'historical'


def suite_for(here, mode, historical=None, *, client='web'):
    if here != JOURNEYS/here.name:
        raise ValueError('unregistered journey directory')
    if mode=='historical' and historical:
        return historical
    return binding((here.name,client),mode,integrated=False).suite


def run_web(here, args, mode='sso', *, historical=None, old_settings=None, expected=None, legacy_wiki=False):
    """Resolve the client and fixture before provisioning. Old ungenerated images
    can only use an explicitly declared legacy entry; no automatic fallback."""
    importer = getattr(args,'importer',False)
    suite = suite_for(here,mode,historical,client='web-importer' if importer else 'web')
    if legacy_wiki and here.name!='wikijs': raise ValueError('unexpected driver version')
    if expected is not None and here.name!='node-exporter': raise ValueError('unexpected build inputs')
    with fixture(args.image.resolve(strict=True),args.scratch.resolve(strict=True),suite,
                 board_trace=getattr(args,'trace',False)) as env:
        if mode=='historical': env.update(old_settings or {})
        web(here,env,mode,importer=importer,expected=expected,legacy_wiki=legacy_wiki)


def web(here, env, mode='sso', *, importer=False, expected=None, legacy_wiki=False):
    app = here.name
    if here != JOURNEYS/app or mode not in ('direct','sso','historical'):
        raise ValueError('unknown scoped client')
    case = (app,'web-importer' if importer else 'web')
    legacy = mode=='historical'
    spec = binding(case, 'sso' if legacy else mode, integrated=False)
    script, seconds = spec.script, spec.seconds
    args = () if legacy else spec.args
    settings = {} if legacy else dict(spec.settings)
    if legacy:
        # The original ungenerated scripts are diagnostics, not generated SSO.
        if app in ('homeassistant','jellyfin'):
            direct = binding(case, 'direct', integrated=False)
            script, seconds = direct.script, direct.seconds
        if app=='forgejo': seconds = 300
    if legacy_wiki:
        if app!='wikijs': raise ValueError('not a Wiki driver')
        script, seconds = 'web.cjs',360
    if expected is not None:
        if app!='node-exporter': raise ValueError('unexpected build inputs')
        args = tuple(expected)
    if not script.endswith('.cjs') or 'PW_SITE' not in env or 'PW_WEB_PORT' not in env:
        raise ValueError('disposable Web handoff required')
    for key, value in settings.items():
        if key in env and env[key]!=value:
            raise ValueError('scoped mode conflicts with fixture')
    subprocess.run(['node',here/script,*args],env={**env,**settings},check=True,timeout=seconds)
