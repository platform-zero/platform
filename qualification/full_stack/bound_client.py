"""Run one shipped phone/media driver against an already commissioned site."""
import os
from pathlib import Path
import pwd
import subprocess as sp
import sys

from actions import APKS
from catalog import JOURNEYS
from failure_steps import step_exit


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


def main(name, client, scratch, apk_dir, *, mark=lambda _:None):
    if name not in APKS or not (client=='stock-android' or (name,client)==('livekit','web')):
        raise ValueError('unknown bound client')
    env = os.environ.copy()
    # Child browsers need the case-local NSS, but the emulator lock must use
    # the real operator HOME, shared with the scoped runners.
    os.environ['HOME'] = pwd.getpwuid(os.getuid()).pw_dir
    # Scoped run.py normally provides the shared device helpers on sys.path.
    # Import the product-specific driver first, then its Seafile fixture helpers.
    load_paths(name)
    scratch = Path(scratch).resolve(strict=True)
    if name=='livekit':
        mark('media-inputs')
        from run import sources
        sources(Path(env['PW_SITE']))
        if client=='web':
            sp.run(['node',JOURNEYS/'livekit/web.cjs'],env=env,check=True,timeout=440)
            return
    apk = admitted_apk(name,apk_dir)
    if name=='seafile':
        from android_vm import paired
        paired(env,scratch,apk,'seafile-sso')
    elif name=='livekit':
        from phone import run
        run(env,scratch,apk,mark=mark)
    elif name=='element':
        from android import run
        run(env,scratch,apk,direct=False,verify_device=True)
    else:
        from android import paired
        if name=='mastodon':
            paired(env,scratch,apk,'mastodon-sso')
        else:
            paired(env,scratch,apk)


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--check-apk':
        name=sys.argv[2]
        if name not in APKS: raise ValueError('unknown Android case')
        load_paths(name); admitted_apk(name,sys.argv[3])
    elif sys.argv[1:3] == ['livekit','stock-android']:
        steps=[]
        try:
            main(*sys.argv[1:],mark=steps.append)
        except Exception:
            # No private subprocess text, handoff, response, or exception object.
            raise SystemExit(step_exit(('livekit','stock-android'),steps[-1] if steps else None)) from None
    else:
        main(*sys.argv[1:])
