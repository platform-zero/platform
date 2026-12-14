"""Stock Element X answers Alice's call. Observe both endpoints without reading app state."""
import json
from pathlib import Path
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'element'))
from android import device, home, inviter, labels, PKG, stage, HOST
from phone_media import buses, stop
from phone_check import red_fraction


def answer(d):
    # Wait for a stable accessibility tree after the incoming-call activity transition.
    end=time.monotonic()+55
    while True:
        try:
            d.find('Join',timeout=2)
            break
        except RuntimeError as e:
            if str(e) not in ('Android accessibility tree unavailable','Missing UI control: Join') or time.monotonic()>=end:raise
    d.tap('Join')  # room's live call banner
    permissions=set(); end=time.monotonic()+75
    while time.monotonic()<end:
        tree=d.nodes(); texts=labels(tree,'com.google.android.permissioncontroller')
        if 'While using the app' in texts:
            msg=' '.join(texts).lower()
            if 'record audio' in msg: permission='microphone'
            elif 'pictures' in msg and 'video' in msg: permission='camera'
            else: raise RuntimeError('unexpected Android permission request')
            permissions.add(permission);d.tap('While using the app')
        elif 'Join call' in labels(tree,PKG):
            if permissions!={'microphone','camera'}:raise RuntimeError('missing fresh in-call media permission flow')
            d.tap('Join call');d.find('End call',timeout=45);return
        time.sleep(.3)
    raise RuntimeError('phone did not reach call lobby')


def run(env,scratch,apk,*,mark=lambda _:None):
    mark('issuer-enrollment')
    start=time.monotonic(); direct=env.get('PW_LIVEKIT_MODE')=='direct'; alice=inviter(env)
    if not direct: sp.run(['node',HERE.parent/'element/issuer-enroll.cjs'],env=env,check=True,timeout=200)
    mark('emulator-media-start')
    with buses(Path(env['PW_SITE'])) as (sound,connect_audio), device(env,scratch,apk,'livekit',sound) as d:
        mark('phone-signin')
        home(d,env,direct=direct,mark=lambda step:mark('phone-'+step))
        mark('room-invite')
        p=sp.Popen(['node',HERE/'phone-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        def signal(msg):p.stdin.write((msg+'\n').encode());p.stdin.flush()
        try:
            inv=stage(p,'invited',180);d.find(inv['name'],timeout=45)
            if not {inv['name'],f'{alice} (@{alice}:{HOST}) invited you','Accept'}<=labels(d.nodes(),PKG):raise RuntimeError('unexpected mobile invitation')
            d.tap('Accept');d.find('Add attachment');d.find(inv['name']);signal('joined')
            if stage(p,'calling',90)['room']!=inv['room']:raise RuntimeError('wrong call room')
            mark('call-lobby')
            answer(d)
            mark('bidirectional-media')
            # Set the ongoing call's playback volume with normal volume keys, not a
            # gain multiplier on captured samples. Only this disposable AVD hears it.
            for _ in range(12):d.shell('input','keyevent','KEYCODE_VOLUME_UP')
            with connect_audio() as sample:
                signal('answered'); received=stage(p,'decoded',70)['received']
                print('Browser decoded phone:',json.dumps(received),flush=True)
                end=time.monotonic()+35; good=0; measurements=[]
                while time.monotonic()<end:
                    red=red_fraction(d);rms,power=sample()
                    measurements.append((round(red,3),round(rms,5),round(power,3)))
                    if red>.16 and rms>.002 and power>.25:good+=1
                    else: good=0
                    if good>=2:break
                else:
                    print('Phone readback (red fraction, RMS, 440 Hz power):',measurements[-5:],flush=True)
                    raise RuntimeError('no red image and 440 Hz speaker output at Element X')
            d.review(PKG)
            mark('remote-hangup')
            d.tap('End call');signal('hung-up')
            if stage(p,'ended',45)['room']!=inv['room']: raise RuntimeError('wrong ended call')
            p.stdin.close();d.find('Add attachment',timeout=30)
            if p.wait(timeout=20):raise RuntimeError('browser peer failed to exit cleanly')
            mark('client-close')
        finally:
            p.stdin.close();stop(p);p.stdout.close()
    print(json.dumps({'journey':'livekit-element-x','room':inv['room'],'webReceived':received,'phoneRedFraction':round(red,3),'phone440HzEnergyFraction':round(power,3),'phoneSpeakerRMS':round(rms,4),'remoteLeave':True,'seconds':round(time.monotonic()-start,1)}),flush=True)
