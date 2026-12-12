"""Case bindings for the shared SSO site. Never invoke a VM-owning wrapper."""
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys

from catalog import JOURNEYS, case_roster, required_cases
from pair import CaseFailure, FixtureConflict
from failure_steps import client_step, step_case


@dataclass(frozen=True)
class Web:
    suite: str
    script: str = 'web.cjs'
    seconds: int = 420
    args: tuple = ()
    settings: tuple = ()


WEB = {
    'crowdsec': Web('crowdsec', 'sso.cjs', 360),
    'donetick': Web('donetick-sso', args=('--sso',)),
    'element': Web('element-sso', seconds=600, args=('--sso',)),
    'erpnext': Web('erpnext-sso', seconds=480, settings=(('ERP_SUITE','erpnext-sso'),)),
    'firefly-iii': Web('firefly-sso', settings=(('PW_FINANCE_MODE','sso'),('PW_FINANCE_CONTROLS','1'))),
    'forgejo': Web('forgejo-sso', seconds=560, settings=(('PW_FORGEJO_MODE','sso'),)),
    'grafana': Web('grafana-sso', seconds=300, settings=(('PW_GRAFANA_MODE','sso'),)),
    'homeassistant': Web('homeassistant-sso', 'sso.cjs', 480, settings=(('PW_HA_MODE','sso'),)),
    'jellyfin': Web('jellyfin-sso', 'sso.cjs', 530, settings=(('PW_JELLYFIN_MODE','sso'),)),
    'jupyter-notebook': Web('jupyterhub-sso', seconds=600, settings=(('PW_HUB_MODE','sso'),)),
    'jupyterhub': Web('jupyterhub-sso', seconds=600, settings=(('PW_HUB_MODE','sso'),)),
    'keycloak': Web('prometheus', seconds=340, settings=(('PW_ISSUER_GENERATED','1'),)),
    'kopia': Web('kopia-sso', 'sso.cjs', 360),
    'mailserver': Web('localmail-sso', settings=(('PW_SOGO_MODE','sso'),('PW_SOGO_DELIVERY','shared'))),
    'mastodon': Web('mastodon-sso', seconds=300, settings=(('PW_SOCIAL_MODE','sso'),)),
    'onlyoffice': Web('onlyoffice-sso', seconds=360, settings=(('PW_FILES_MODE','sso'),)),
    'planka': Web('planka-sso', settings=(('PW_BOARD_MODE','sso'),)),
    'prometheus': Web('prometheus', seconds=300),
    'seafile': Web('seafile-sso','journey.cjs',300,settings=(('PW_FILES_MODE','sso'),)),
    'searxng': Web('searxng', seconds=300),
    'sogo': Web('sogo-sso', seconds=300, settings=(('PW_SOGO_MODE','sso'),)),
    'wikijs': Web('wikijs','web-v3.cjs'),
    'node-exporter': Web('node-exporter-sso',seconds=300,args=('1.13.1','0192dd896337e6eeb5935024cd5d8aec431caf3a')),
    'livekit': Web('element', seconds=440, settings=(('PW_LIVEKIT_MODE','sso'),)),
}
BLOCKED = {'qbittorrent':'private-transport'}
APKS = {
    'element':'element-hq_element-x-android-v26.10.0-app-fdroid-x86_64-release-signed.apk',
    'homeassistant':'home-assistant_android-2026.10.1-app-minimal-release.apk',
    'jellyfin':'jellyfin_jellyfin-android-v2.7.3-jellyfin-android-v2.7.3-libre-release.apk',
    'mastodon':'mastodon_mastodon-android-v2.13.5-mastodon-githubRelease.apk',
    'seafile':'haiwen_seadroid-v4.0.14-seafile_4.0.14.apk',
}
APKS['livekit'] = APKS['element']


def check_stock_inputs(apk_dir):
    # Separate interpreters keep product-local modules named 'android' isolated.
    # Check input pins before spending a full-site slot, then recheck at dispatch.
    for name in sorted(APKS):
        subprocess.run([sys.executable,'-B',Path(__file__).with_name('bound_client.py'),
                        '--check-apk',name,apk_dir],check=True,timeout=60,stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def suites(terminal=False):
    cases = required_cases(terminal)
    if {j for j,c in cases if c=='stock-android'} != set(APKS) or {j for j,c in cases if c=='web'} != set(WEB) | set(BLOCKED):
        raise RuntimeError('case bindings and catalog differ')
    selected = {case:WEB[case[0]].suite for case in cases if case[0] in WEB}
    if terminal: selected[('qbittorrent','web')]='qbt-terminal'
    return selected


def case_suite(case, suite, independent, media=False):
    if media and case[0]=='jellyfin': return 'jellyfin-case-sso'
    return 'jupyter-notebook-sso' if independent and case==('jupyter-notebook','web') else suite


def action(site, case, scratch, apk_dir):
    journey, client = case
    index = required_cases(site.terminal).index(case)
    qbt = site.terminal and case==('qbittorrent','web')
    reason = None if qbt else BLOCKED.get(journey)
    if journey == 'livekit' and not site.rtc:
        reason = 'private-transport'
    if reason:
        site.advance(index,False)
        raise FixtureConflict(reason)
    spec = Web('qbt-terminal','sso.cjs',350) if qbt else WEB[journey]
    phase = 'fixture-handoff'
    try:
        with (site.terminal_transport() if qbt else nullcontext()), site.handoff(index,case_suite(case,spec.suite,site.home,site.media)) as env:
            phase = 'client-start'
            try:
                env.update(spec.settings)
                if site.desk and case in {('sogo','web'), ('seafile','web')}:
                    env['PW_SHARED_ISSUER_LOGOUT'] = '1'
                if step_case(case): env['PW_FULL_FAILURE_STEP'] = journey
                env['PW_CASE_ROSTER'] = case_roster(case,site.disjoint,site.files,site.social,site.importer,site.operators,site.board,site.desk,site.chore,site.home,site.terminal,site.media)
                if client=='stock-android' or journey=='livekit':
                    cmd = [sys.executable,'-B',Path(__file__).with_name('bound_client.py'),journey,client,str(scratch),str(apk_dir)]
                    timeout = 1500
                else:
                    script, timeout = ('importer.cjs',600) if client=='web-importer' else (spec.script,spec.seconds)
                    cmd = ['node', JOURNEYS/journey/script, *spec.args]
                subprocess.run(cmd,env=env,check=True,timeout=timeout,stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise CaseFailure('client-timeout') from None
            except subprocess.CalledProcessError as err:
                step = client_step(case, err.returncode)
                if step is not None: raise CaseFailure('client-exit', step) from None
                raise CaseFailure('client-exit') from None
            except Exception:
                raise CaseFailure('client-start') from None
            finally:
                phase = 'handoff-close'
    except (CaseFailure, FixtureConflict):
        raise
    except Exception:
        raise CaseFailure(phase) from None
