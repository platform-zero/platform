"""Run one shipped phone/media driver against an already commissioned site."""
from importlib import import_module
import os
from pathlib import Path
import pwd
import subprocess as sp
import sys

from actions import APKS, timed_out_step
from catalog import JOURNEYS
from failure_steps import known_step, step_case, step_exit


def failure_label(env,case,last):
    # A child may refine its enclosing stage, never a later, unrelated action.
    if case[1]!='stock-android':return last
    prefix={'share-fixture':'share-','issuer-enrollment':'enroll-',
            'device-confirmation':'device-','revoke-grant':'withdraw-','browser-digest':'withdraw-'}.get(last)
    if not prefix:return last
    peer=timed_out_step(env,case)
    return peer if peer and peer.startswith(prefix) else last


def load_paths(name):
    # 'android' and 'run' are scoped module names. Execute each check/driver
    # in its own process, never cache them across products. LiveKit uses Element X.
    driver = 'element' if name=='livekit' else name
    sys.path[:0] = [str(JOURNEYS/name), str(JOURNEYS/driver), str(JOURNEYS/'seafile')]


def admitted_apk(name, apk_dir):
    if name not in APKS: raise ValueError('unknown Android case')
    apk = (Path(apk_dir)/APKS[name]).resolve(strict=True)
    if name=='seafile':
        from android_vm import check_apk
        check_apk(apk,Path(os.environ['ANDROID_HOME']))
    elif name in ('element','livekit'):
        from android import preflight
        preflight(apk)
    else:
        from android import check_apk
        check_apk(apk)
    return apk


def livekit_web(env, mark):
    # Only read the last case-local marker. A child exit code, stderr or URL
    # cannot supply a stage, and a lost call receipt never triggers another run.
    mark('launch')
    try:
        # Only the restricted client has the independent progress supervisor.
        timeout=440
        if os.environ.get('P0_CA_SUPERVISED')=='1':
            from progress import bound
            timeout=bound(timeout)
        sp.run(['node',JOURNEYS/'livekit/web.cjs'],env=env,check=True,timeout=timeout)
    except (sp.CalledProcessError, sp.TimeoutExpired):
        mark(timed_out_step(env, ('livekit','web')))
        raise


def main(name, client, scratch, apk_dir, *, mark=lambda _:None, local_auth=None):
    if name not in APKS or not (client=='stock-android' or (name,client)==('livekit','web')):
        raise ValueError('unknown bound client')
    env = os.environ.copy()
    # Child browsers need the case-local NSS, but the emulator lock must use
    # the real operator HOME, shared with the scoped runners.
    direct = local_auth=='direct'
    if local_auth is None:
        os.environ['HOME'] = pwd.getpwuid(os.getuid()).pw_dir
    elif (local_auth not in ('direct','sso') or Path(env['HOME'])!=Path(env['PW_SITE'])
          or Path(env['HOME']).parent!=Path('/dev/shm')):
        raise ValueError('expected private CA home')
    # Scoped run.py normally provides the shared device helpers on sys.path.
    # Import the product-specific driver first, then its Seafile fixture helpers.
    load_paths(name)
    scratch = Path(scratch).resolve(strict=True)
    if name=='livekit':
        mark('media-inputs')
        from run import sources
        sources(Path(env['PW_SITE']))
        if client=='web':
            return livekit_web(env, mark)
    if name=='jellyfin': mark('media-inputs')
    mark('apk-admission')
    apk = admitted_apk(name,apk_dir)
    module={'seafile':'android_vm','livekit':'phone'}.get(name,'android')
    if os.environ.get('P0_DEV_DRIVER'):
        if local_auth is None or client!='stock-android':raise PermissionError('not a CA development clone')
        module='p0_dev_driver'
    driver=import_module(module)
    if name in ('seafile','mastodon'):
        driver.paired(env,scratch,apk,name+('-direct' if direct else '-sso'),mark=mark)
    elif name=='livekit':
        driver.run(env,scratch,apk,mark=mark)
    elif name=='element':
        driver.run(env,scratch,apk,direct=direct,verify_device=True,mark=mark)
    else:
        driver.paired(env,scratch,apk,mark=mark)


if __name__=='__main__':
    local_auth=None
    if len(sys.argv)==6 and sys.argv[1] in ('--ca-direct','--ca-sso'):
        local_auth=sys.argv.pop(1).removeprefix('--ca-')
    if len(sys.argv)==4 and sys.argv[1]=='--check-apk':
        name=sys.argv[2]
        if name not in APKS: raise ValueError('unknown Android case')
        load_paths(name); admitted_apk(name,sys.argv[3])
    elif (sys.argv[2:3]==['stock-android'] or sys.argv[1:3]==['livekit','web']) and step_case(tuple(sys.argv[1:3])):
        steps=[]; case=tuple(sys.argv[1:3])
        def mark(stage):
            steps.append(stage)
            if os.environ.get('PW_FULL_FAILURE_STEP')==case[0] and known_step(case,stage):
                target=Path(os.environ['PW_SITE'])/'client-phase'
                fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'w',encoding='ascii') as out:out.write(stage+'\n')
        try:
            main(*sys.argv[1:],mark=mark,local_auth=local_auth)
        except Exception:
            # No private subprocess text, handoff, response, or exception object.
            last=steps[-1] if steps else None
            raise SystemExit(step_exit(case,failure_label(os.environ,case,last))) from None
    else:
        main(*sys.argv[1:],local_auth=local_auth)
