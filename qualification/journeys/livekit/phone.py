"""Stock Element X answers Alice's call. Observe both endpoints without reading app state."""
import json
from pathlib import Path
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'element'))
from android import commission_phone, device, home, inviter, labels, PKG, stage, HOST
from android_ui import control_bounds, node_bounds
from phone_media import buses, stop
from phone_check import red_fraction


def signin_stage(step):
    if step in ('return-chats','return-other','return-no-tree'):return 'phone-issuer-return'
    return 'phone-'+step


def banner_target(tree,room,caller):
    # In Element X 26.12 both CallMenuItem and ActiveCallTimelineItemView
    # can render Join. Bind the toolbar action to the current room title.
    # Never pick one of two indistinguishable buttons or start a new call.
    title=control_bounds(tree,PKG,room)
    joins=[node_bounds(n) for n in tree if n.get('package')==PKG and
           'Join' in (n.get('text'),n.get('content-desc'))]
    if len(joins)==1:return joins[0]
    if len(joins)!=2:raise RuntimeError('ambiguous room call controls')
    header,card=sorted(joins,key=lambda bounds:bounds[1])
    group=control_bounds(tree,PKG,'Group call in progress')
    actor=control_bounds(tree,PKG,caller+' started a call')
    if not (header[0]>=title[2] and header[1]<title[3] and header[3]>title[1] and
            min(group[1],actor[1],card[1])>max(title[3],header[3]) and
            group[1]<actor[1] and card[1]<actor[3] and card[3]>group[1] and
            card[0]>=max(group[2],actor[2])):
        raise RuntimeError('unbound room call controls')
    return header


def answer(d,room,caller,*,mark=lambda _:None):
    controller='com.google.android.permissioncontroller'
    def tap(tree,package,label):
        x,y,r,b=control_bounds(tree,package,label)
        d.shell('input','tap',(x+r)//2,(y+b)//2)
    # A tap on the room banner, each permission and the lobby admission
    # are distinct actions. A stale permission dialog is not another grant.
    end=time.monotonic()+55
    while time.monotonic()<end:
        try:tree=d.nodes()
        except RuntimeError as e:
            if str(e)!='Android accessibility tree unavailable':raise
            continue
        if 'Join' in labels(tree,PKG):
            target=banner_target(tree,room,caller)
            if banner_target(d.nodes(),room,caller)!=target:
                raise RuntimeError('unsettled room call control')
            x,y,r,b=target
            d.shell('input','tap',(x+r)//2,(y+b)//2)
            break
        time.sleep(.3)
    else:raise RuntimeError('missing room call banner')
    mark('call-permissions')
    permissions=set(); end=time.monotonic()+75
    while time.monotonic()<end:
        tree=d.nodes(); texts=labels(tree,controller)
        if 'While using the app' in texts:
            # Bind the requester and operation in the same system message.
            # Do not combine an unrelated app label with a different request.
            messages=[' '.join(text.casefold().split()) for text in texts]
            requests=[msg for msg in messages if 'record audio' in msg or ('pictures' in msg and 'video' in msg)]
            if len(requests)!=1:raise RuntimeError('ambiguous Android permission request')
            msg=requests[0].replace('\u2068','').replace('\u2069','')
            audio='record audio' in msg
            camera='pictures' in msg and 'video' in msg
            if not msg.startswith('allow element x to ') or audio==camera:raise RuntimeError('unexpected Android permission request')
            permission='microphone' if audio else 'camera'
            if permission not in permissions:
                permissions.add(permission)
                tap(tree,controller,'While using the app')
        elif not texts and 'Join call' in labels(tree,PKG):
            if permissions!={'microphone','camera'}:raise RuntimeError('missing fresh in-call media permission flow')
            mark('call-join')
            tap(tree,PKG,'Join call')
            mark('call-connected');d.find('End call',timeout=45);return
        time.sleep(.3)
    raise RuntimeError('phone did not reach call lobby')


def run(env,scratch,apk,*,mark=lambda _:None):
    mark('issuer-enrollment')
    start=time.monotonic(); direct=env.get('PW_LIVEKIT_MODE')=='direct'; alice=inviter(env)
    # The full SSO phone has a dedicated, unused Matrix member. As in the
    # chat case, commission it before sign-in. Do not dismiss a trust prompt
    # or re-enroll an account after an uncertain browser return.
    key=commission_phone(env,direct=direct,verify_device=not direct and env.get('PW_CASE_ROSTER')=='call-phone')
    mark('emulator-media-start')
    with buses(Path(env['PW_SITE'])) as (sound,connect_audio), device(env,scratch,apk,'livekit',sound) as d:
        mark('phone-signin')
        home(d,env,direct=direct,device_key=key,mark=lambda step:mark(signin_stage(step)))
        del key
        mark('room-invite')
        p=sp.Popen(['node',HERE/'phone-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        def signal(msg):p.stdin.write((msg+'\n').encode());p.stdin.flush()
        try:
            inv=stage(p,'invited',180)
            mark('phone-invitation')
            d.find(inv['name'],timeout=45)
            if not {inv['name'],f'{alice} (@{alice}:{HOST}) invited you','Accept'}<=labels(d.nodes(),PKG):raise RuntimeError('unexpected mobile invitation')
            mark('phone-accept')
            d.tap('Accept');d.find('Add attachment');d.find(inv['name'])
            mark('peer-lobby');signal('joined')
            if stage(p,'lobby',70)['room']!=inv['room']:raise RuntimeError('wrong lobby room')
            mark('peer-admission')
            if stage(p,'calling',25)['room']!=inv['room']:raise RuntimeError('wrong call room')
            mark('call-lobby')
            answer(d,inv['name'],alice,mark=mark)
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
            if env.get('PW_REVIEW_KIND')=='android':
                # The volume panel can cover the local preview without taking
                # focus. Observe its dismissal; don't tap it or retry a capture.
                deadline=time.monotonic()+6
                try:
                    while time.monotonic()<deadline:
                        visible=d.shell('sh','-c','dumpsys window visible | grep -i VolumeDialog || :')
                        if not visible.strip():
                            d.review(PKG)
                            break
                        time.sleep(.25)
                except (OSError,RuntimeError,sp.TimeoutExpired):
                    pass  # Host records missing visual coverage independently.
            mark('remote-hangup')
            d.tap('End call');signal('hung-up')
            if stage(p,'ended',45)['room']!=inv['room']: raise RuntimeError('wrong ended call')
            p.stdin.close();d.find('Add attachment',timeout=30)
            if p.wait(timeout=20):raise RuntimeError('browser peer failed to exit cleanly')
            mark('client-close')
        finally:
            p.stdin.close();stop(p);p.stdout.close()
    print(json.dumps({'journey':'livekit-element-x','room':inv['room'],'webReceived':received,'phoneRedFraction':round(red,3),'phone440HzEnergyFraction':round(power,3),'phoneSpeakerRMS':round(rms,4),'remoteLeave':True,'seconds':round(time.monotonic()-start,1)}),flush=True)
