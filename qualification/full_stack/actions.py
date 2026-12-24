"""Run registered clients on the shared disposable SSO site; never call a VM-owning wrapper."""
from contextlib import nullcontext
import os
from pathlib import Path
import stat
import subprocess
import sys

from catalog import JOURNEYS, case_roster, required_cases
from journey_registry import TERMINAL, apk_names, binding, inventory
from pair import CaseFailure, FixtureConflict
from failure_steps import client_step, known_step, step_case

APKS = apk_names()
BOUND = Path(__file__).with_name('bound_client.py')


def check_stock_inputs(apk_dir, selected=None):
    # Separate processes isolate the several product-local modules named android.
    for name in sorted(APKS if selected is None else selected):
        if name not in APKS:
            raise ValueError('unregistered phone')
        subprocess.run([sys.executable, '-B', BOUND, '--check-apk', name, apk_dir],
                       check=True, timeout=60, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def suites(terminal=False):
    return {case:binding(case).suite for case in required_cases(terminal) if terminal or case != TERMINAL}


def case_suite(case, suite, independent, media=False):
    if suite == '-':
        return suite  # Never disclose an unselected actor to a diagnostic.
    if media or (independent and case[0]=='jupyter-notebook'):
        return inventory()[1][case[0]].get('independentFixture', suite)
    return suite


def client_label(env,name):
    try:
        with os.fdopen(os.open(Path(env['PW_SITE'])/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as handle:
            info=os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 0<info.st_size<64:return None
            raw=handle.read(64)
        if len(raw)!=info.st_size or not raw.endswith(b'\n') or b'\n' in raw[:-1]:return None
        return raw[:-1].decode('ascii')
    except (KeyError,OSError,UnicodeError):return None


def timed_out_step(env,case):
    step=client_label(env,'client-phase')
    return step if known_step(case,step) else None


def exit_step(env,case,code):
    if type(code) is int and code==1 and case[1]=='stock-android':
        return timed_out_step(env,case)
    return client_step(case,code)


def command(case, spec, scratch, apk_dir):
    journey, client = case
    if client=='stock-android' or journey=='livekit':
        return [sys.executable, '-B', BOUND, journey, client, str(scratch), str(apk_dir)]
    return ['node', JOURNEYS/journey/spec.script, *spec.args]


def run_client(site, index, case, spec, env, scratch, apk_dir):
    journey, client = case
    env.update(spec.settings)
    env.pop('PW_REVIEW_KIND',None)
    review = getattr(site,'review_dir',None) is not None
    if review:
        env['PW_REVIEW_KIND']='android' if client=='stock-android' else 'web'
    env['PW_JOURNEY_SITE'] = getattr(site,'origin_profile','disposable')
    if 'desk' in site.actors and case in {('sogo','web'), ('seafile','web')}:
        env['PW_SHARED_ISSUER_LOGOUT'] = '1'
    if step_case(case): env['PW_FULL_FAILURE_STEP'] = journey
    env['PW_CASE_ROSTER'] = case_roster(case,**site.actors)
    cmd = command(case, spec, scratch, apk_dir)
    timeline = getattr(site,'timeline',None)
    if timeline is not None: timeline.event('client-started',case=index,journey=journey,client=client)
    try:
        execute = getattr(site, 'execute_client', subprocess.run)
        execute(cmd,env=env,check=True,timeout=spec.seconds,stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    finally:
        if timeline is not None: timeline.event('client-ended',case=index,journey=journey,client=client)
        if review:
            from review import collect
            collect(site,case,index,env['PW_SITE'])


def action(site, case, scratch, apk_dir, *, idle_login=False):
    index = required_cases(site.terminal).index(case)
    qbt = case == TERMINAL
    if (qbt and not site.terminal) or (case[0]=='livekit' and not site.rtc):
        site.advance(index,False)
        raise FixtureConflict('private-transport')
    if idle_login and case!=('keycloak','web'):
        raise ValueError('idle login only applies to the issuer')
    spec = binding((case[0],'idle') if idle_login else case)
    phase = 'fixture-handoff'
    try:
        with (site.terminal_transport() if qbt else nullcontext()), site.handoff(index,case_suite(case,spec.suite,'home' in site.actors,'media' in site.actors)) as env:
            phase = 'client-start'
            try:
                run_client(site,index,case,spec,env,scratch,apk_dir)
            except subprocess.TimeoutExpired:
                step=timed_out_step(env,case)
                if step is not None: raise CaseFailure('client-timeout',step) from None
                raise CaseFailure('client-timeout') from None
            except subprocess.CalledProcessError as err:
                step = exit_step(env,case,err.returncode)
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
