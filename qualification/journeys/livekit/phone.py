"""Stock Element X answers Alice's call. Observe both endpoints without reading app state."""
import json
from pathlib import Path
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'element'))
from android import accept_invitation, commission_phone, device, home, inviter, labels, PKG, stage
import progress
from android_ui import control_bounds, deny_permission, node_bounds, tap_node
from signed_android import PERMISSIONS
from phone_media import buses, stop
from phone_check import red_fraction


def signin_stage(step):
    if step.startswith(('chrome-','tls-')):return step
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


# Bind the operation and requester in one system message. Bluetooth and
# notifications are not needed for the emulated camera/microphone pair.
REQUESTS={
    'allow element x to record audio?':'microphone',
    'allow element x to take pictures and record video?':'camera',
    'allow element x to send you notifications?':'notifications',
    'allow element x to find, connect to, and determine the relative position of nearby devices?':'nearby',
}


def call_permission(d,tree,texts,handled,mark):
    messages=[' '.join(s.casefold().replace('\u2068','').replace('\u2069','').split()) for s in texts]
    requests=[s for s in messages if s.startswith('allow ') and ' to ' in s]
    if len(requests)!=1:
        mark('call-request');raise RuntimeError('ambiguous Android permission request')
    permission=REQUESTS.get(requests[0])
    if not permission:
        mark('call-requester');raise RuntimeError('unexpected Android permission request')
    if permission in handled:return
    if permission in ('notifications','nearby'):
        mark('call-dialog')
        if not deny_permission(d,tree):raise RuntimeError('missing permission denial')
    else:
        mark('call-request')
        foreground=[n for n in tree if n.get('package')==PERMISSIONS and
                    n.get('resource-id')==PERMISSIONS+':id/permission_allow_foreground_only_button' and
                    n.get('text','').casefold()=='while using the app']
        if len(foreground)!=1:raise RuntimeError('ambiguous foreground permission')
        tap_node(d,foreground[0],PERMISSIONS)
    handled.add(permission)


def end_control(tree):
    # Element Call renders both accessible buttons and a separate tooltip
    # portal. Target the actual call toolbar, never a matching text node.
    owned=[n for n in tree if n.get('package')==PKG and 'End call' in (n.get('text'),n.get('content-desc'))]
    buttons=[n for n in owned if n.get('clickable')=='true']
    if len(buttons)!=1:return None,'call-end-ambiguous'
    button=buttons[0]
    if button.get('class')!='android.widget.Button':return None,'call-end-unusable'
    # Element Call uses role=switch and aria-checked for the two media
    # controls. AOSP WebView 113 maps kSwitch to android.widget.ToggleButton
    # (ui/accessibility/ax_assistant_structure.cc), not widget.Switch.
    actions=[button]
    for name in ('Mute microphone','Stop video'):
        hits=[n for n in tree if n.get('package')==PKG and n.get('clickable')=='true'
              and name in (n.get('text'),n.get('content-desc'))]
        if len(hits)!=1:return None,'call-end-ambiguous'
        switch=hits[0]
        if switch.get('class')!='android.widget.ToggleButton' or switch.get('checked')!='true':return None,'call-end-unusable'
        actions.append(switch)
    views=(n for n in tree if n.get('package')==PKG and n.get('class')=='android.webkit.WebView')
    if not any(all(n in view.iter('node') for n in (*actions,*owned)) for view in views):return None,'call-end-peer'
    try:
        boxes=sorted(map(node_bounds,actions))
        if (max(t for _,t,_,_ in boxes)>=min(b for _,_,_,b in boxes) or
                any(a[2]>b[0] for a,b in zip(boxes,boxes[1:]))):return None,'call-end-overlay'
        x,y,r,b=node_bounds(button)
        for label in owned:
            if label is button:continue
            left,top,right,bottom=node_bounds(label)
            if label.get('clickable')!='false':return None,'call-end-ambiguous'
            if label in button.iter('node') and x<=left<right<=r and y<=top<bottom<=b:continue
            # Unrelated text must be inert and outside the action, not a
            # second button, an overlapping sibling or an unknown affordance.
            if not (r<=left or right<=x or b<=top or bottom<=y):return None,'call-end-overlay'
            if label.get('class')!='android.widget.TextView' or label.get('focusable')!='false' or len(label):
                return None,'call-end-peer'
            for n in tree:
                if n.get('clickable')!='true' or label not in n.iter('node') or button in n.iter('node'):continue
                if (n.get('class')!='android.view.View' or n.get('focusable')!='false' or
                        any(a in n.iter('node') for a in actions)):return None,'call-end-peer'
    except RuntimeError:return None,'call-end-unusable'
    return (x,y,r,b),None


def connected(d,mark,*,hangup=False):
    end=progress.horizon(16 if hangup else 45);previous=None;issue='call-no-tree'
    while time.monotonic()<end:
        try:tree=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            previous=None;issue='call-no-tree';continue
        target,issue=end_control(tree)
        if time.monotonic()>=end:break
        if target and not hangup:return
        if target and target==previous:
            x,y,r,b=target
            d.shell('input','tap',(x+r)//2,(y+b)//2)
            return
        previous=target
    mark(issue or 'call-end-unusable')
    raise RuntimeError('missing stable Element X end control')


def answer(d,room,caller,*,mark=lambda _:None):
    # A tap on the room banner, each permission and the lobby admission
    # are distinct actions. A stale permission dialog is not another grant.
    end=progress.horizon(55)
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
    handled=set(); permissions=set(); end=progress.horizon(75)
    issue='call-no-tree';joined=False;pending=None
    while time.monotonic()<end:
        previous,pending=pending,None
        try:tree=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            issue='call-no-tree';continue
        texts=labels(tree,PERMISSIONS)
        issue='call-dialog' if texts else 'call-waiting'
        if texts:
            call_permission(d,tree,texts,handled,mark)
            permissions=handled & {'microphone','camera'}
        else:
            app=labels(tree,PKG)
            if not joined and 'Join call' in app:
                if len(permissions)==1:
                    # Do not interrupt a partially completed system flow.
                    time.sleep(.3);continue
                # Some lobbies defer both requests until Join. Bind the tap
                # to the observed geometry; never resolve it after acting.
                mark('call-lobby-controls')
                pending=control_bounds(tree,PKG,'Join call')
                if not permissions and previous!=pending:
                    time.sleep(.3);continue
                mark('call-join');joined=True
                x,y,r,b=pending
                d.shell('input','tap',(x+r)//2,(y+b)//2)
            if joined and permissions=={'microphone','camera'}:
                mark('call-connected');connected(d,mark);return
            if joined:issue='call-lobby-controls'
        time.sleep(.3)
    if permissions=={'microphone'}:issue='call-mic-only'
    if permissions=={'camera'}:issue='call-camera-only'
    if len(permissions)==2 and issue=='call-waiting':issue='call-after-grants'
    mark(issue)
    raise RuntimeError('phone did not reach call lobby')


def run(env,scratch,apk,*,mark=lambda _:None):
    mark('issuer-enrollment')
    start=time.monotonic(); direct=env.get('PW_LIVEKIT_MODE')=='direct'; alice=inviter(env)
    # The full SSO phone has a dedicated, unused Matrix member. As in the
    # chat case, commission it before sign-in. Do not dismiss a trust prompt
    # or re-enroll an account after an uncertain browser return.
    key=commission_phone(env,direct=direct,verify_device=not direct and env.get('PW_CASE_ROSTER')=='call-phone')
    mark('emulator-media-start')
    with buses(Path(env['PW_SITE'])) as (sound,connect_audio), device(env,scratch,apk,'livekit',sound,mark=mark) as d:
        mark('phone-signin')
        steps=progress.Journey('livekit.phone-call')
        steps.once('login',home,d,env,direct=direct,device_key=key,mark=lambda step:mark(signin_stage(step)))
        progress.verified('phone','server')
        del key
        mark('room-invite')
        p=sp.Popen(['node',HERE/'phone-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        def signal(msg):p.stdin.write((msg+'\n').encode());p.stdin.flush()
        try:
            inv=stage(p,'invited',300)
            mark('phone-invitation')
            if inv.get('denial')!=403:raise RuntimeError('missing nonmember room denial')
            mark('phone-accept')
            steps.once('accept',accept_invitation,d,inv['name'],alice)
            progress.verified('phone','paired')
            mark('peer-lobby');signal('joined')
            if stage(p,'lobby',70)['room']!=inv['room']:raise RuntimeError('wrong lobby room')
            mark('peer-admission')
            if stage(p,'calling',25)['room']!=inv['room']:raise RuntimeError('wrong call room')
            mark('call-lobby')
            steps.once('answer',answer,d,inv['name'],alice,mark=mark)
            mark('bidirectional-media')
            # Set the ongoing call's playback volume with normal volume keys, not a
            # gain multiplier on captured samples. Only this disposable AVD hears it.
            for _ in range(12):d.shell('input','keyevent','KEYCODE_VOLUME_UP')
            with connect_audio() as sample:
                signal('answered'); received=stage(p,'decoded',70)['received']
                print('Browser decoded phone:',json.dumps(received),flush=True)
                end=progress.horizon(35); good=0; measurements=[]
                while time.monotonic()<end:
                    red=red_fraction(d);rms,power=sample()
                    measurements.append((round(red,3),round(rms,5),round(power,3)))
                    if red>.16 and rms>.002 and power>.25:good+=1
                    else: good=0
                    if good>=2:
                        progress.verified('phone','content')
                        break
                else:
                    print('Phone readback (red fraction, RMS, 440 Hz power):',measurements[-5:],flush=True)
                    raise RuntimeError('no red image and 440 Hz speaker output at Element X')
            if env.get('PW_REVIEW_KIND')=='android':
                # The volume panel can cover the local preview without taking
                # focus. Observe its dismissal; don't tap it or retry a capture.
                deadline=progress.horizon(6)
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
            connected(d,mark,hangup=True);signal('hung-up')
            if stage(p,'ended',45)['room']!=inv['room']: raise RuntimeError('wrong ended call')
            p.stdin.close();d.find('Add attachment',timeout=30,package=PKG)
            with steps.step('peer-exit'):
                if p.wait(timeout=progress.bound(20)):raise RuntimeError('browser peer failed to exit cleanly')
            steps.finish()
            mark('client-close')
            if 'PW_CA_RETURN_PHONE' in env:
                from android import retire
                retire(env,'livekit.phone-call',inv['room'],mark)
        finally:
            p.stdin.close();stop(p);p.stdout.close()
    print(json.dumps({'journey':'livekit-element-x','room':inv['room'],'webReceived':received,'phoneRedFraction':round(red,3),'phone440HzEnergyFraction':round(power,3),'phoneSpeakerRMS':round(rms,4),'remoteLeave':True,'seconds':round(time.monotonic()-start,1)}),flush=True)
