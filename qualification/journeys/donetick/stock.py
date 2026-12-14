"""Stock 1.2.0 UI only. No CA installation, device session reads, or endpoint override."""
import re
import time

from inspect_transport import PKG, bounds, server_settings, tap


def cutover_host(record):
    # The fresh guest observer reads this from the actual serving config, not
    # from a caller-supplied URL. The isolated DNS bridge serves only this name.
    m = re.fullmatch(r'https://(donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\n', record)
    if not m or len(m[1]) > 253 or m[1].endswith(('.arpa','.invalid','.test','.example','.localhost','.local','.internal','.onion')):
        raise ValueError('stock Android requires a real-domain DoneTick direct image with an Android-trusted certificate')
    return m[1]


def hide_keyboard(d):
    # The stock settings field autofocuses even on the second visit. Save can
    # appear in the accessibility tree while its bounds lie behind the IME.
    if d.shell('sh','-c',"dumpsys input_method | grep -q 'mInputShown=true' && echo shown || :").strip() == b'shown':
        d.shell('input','keyevent',4)


def save(d):
    hide_keyboard(d)
    tap(d,visible(d.nodes(),'Save'))
    d.find('email',timeout=40)


def select(d, host):
    url='https://'+host
    field=server_settings(d,'stock')
    if field.get('text')==url: raise RuntimeError('stock client was not fresh')
    tap(d,field); d.shell('input','keycombination','KEYCODE_CTRL_LEFT','KEYCODE_A'); d.type(url)
    if d.find('serverURL').get('text')!=url: raise RuntimeError('stock server field did not match')
    save(d)
    d.shell('am','force-stop',PKG)
    if server_settings(d,'stock').get('text')!=url: raise RuntimeError('stock app did not retain the site after restart')
    # Save (not Cancel and Reset) returns to the stock login form. This alone is not TLS or sign-in evidence.
    save(d)


def visible(nodes, label):
    def matches(n):
        if (n.get('package')!=PKG or n.get('enabled')!='true' or
                label not in (n.get('text'),n.get('content-desc'))):
            return False
        area=bounds(n)
        if len(area)!=4: return False
        x,y,r,b=area
        return 0<=x<r<=720 and 0<=y<b<=1280
    matches_=[n for n in nodes if matches(n)]
    if len(matches_)==1: return matches_[0]
    if len(matches_)>1 and len(set(matches_))==len(matches_):
        # A WebView button can expose both its accessible name and a child
        # TextView of the same name. Accept exactly one enabled clickable
        # match only if all other matches belong to that button's subtree.
        actions=[n for n in matches_ if n.get('clickable')=='true']
        if len(actions)==1 and set(matches_)<=set(actions[0].iter('node')):
            return actions[0]
    raise RuntimeError('stock app lacks a unique visible task control')


def open_assigned_card(d, title, *, timeout=40):
    # The optional notifications dialog can replace the dashboard's accessible
    # tree just after the task renders. Decide on the dialog and task using the
    # same fresh snapshot; don't tap through a modal or guess among duplicate rows.
    end=time.monotonic()+timeout
    decline_attempts=0
    decline_at=0
    shape=None
    while time.monotonic()<end:
        nodes=d.nodes()
        app=[n for n in nodes if n.get('package')==PKG]
        prompt=any('No, Keep it Disabled' in (n.get('text'),n.get('content-desc')) for n in app)
        title_views=[n for n in app if title in (n.get('text'),n.get('content-desc'))]
        current=(prompt,any(n.get('resource-id','').endswith('/password') or n.get('resource-id')=='password' for n in app),
                 tuple((n.get('enabled')=='true',n.get('clickable')=='true',bounds(n)) for n in title_views[:8]))
        if current!=shape:
            print('DoneTick UI witness:',{'notificationPrompt':current[0], 'loginForm':current[1],
                  'exactTaskControls':current[2]},flush=True)
            shape=current
        if prompt:
            # Pinned stock UI renders this prompt in a bottom Snackbar (not a
            # modal). If the exact task is visibly above the entire notification
            # content, open that task directly. Never tap an overlapped control.
            try:
                task=visible(nodes,title)
                header=visible(nodes,'Need Notification?')
                decline=visible(nodes,'No, Keep it Disabled')
            except RuntimeError: pass
            else:
                if bounds(task)[3]+24 <= min(bounds(header)[1],bounds(decline)[1]):
                    tap(d,task)
                    return
            # In a compact layout, the prompt can still be animating or obscured by the keyboard.
            # Recheck the same explicit optional control after a pause; never
            # retry the task completion itself.
            if decline_attempts<3 and time.monotonic()>=decline_at:
                hide_keyboard(d)
                nodes=d.nodes()
                if not any(n.get('package')==PKG and 'No, Keep it Disabled' in
                           (n.get('text'),n.get('content-desc')) for n in nodes):
                    continue
                try: dismiss=visible(nodes,'No, Keep it Disabled')
                except RuntimeError:
                    views=[n for n in nodes if n.get('package')==PKG and
                           'No, Keep it Disabled' in (n.get('text'),n.get('content-desc'))]
                    # Fixed categories only; never emit the app UI tree or content.
                    print('DoneTick notification control shape:',[(n.get('enabled')=='true',
                          n.get('clickable')=='true',bounds(n)) for n in views[:8]],flush=True)
                    raise
                tap(d,dismiss)
                decline_attempts+=1
                decline_at=time.monotonic()+3
        else:
            try: task=visible(nodes,title)
            except RuntimeError: pass
            else:
                tap(d,task)
                return
        time.sleep(.3)
    raise RuntimeError('stock assigned task row was not uniquely visible after sign-in')


def complete_card(d, title):
    # Pinned publisher 1.2.0: the task row opens details, where the
    # named “Mark as done” action calls DoneTick. Never use the local APK's
    # anonymous checkmark geometry or a browser to complete the task.
    open_assigned_card(d,title); d.find('Mark as done',timeout=30)
    nodes=d.nodes(); visible(nodes,title); action=visible(nodes,'Mark as done')
    if any(n.get('package')==PKG and 'No, Keep it Disabled' in (n.get('text'),n.get('content-desc')) for n in nodes):
        header=visible(nodes,'Need Notification?'); decline=visible(nodes,'No, Keep it Disabled')
        if bounds(action)[3]+24>min(bounds(header)[1],bounds(decline)[1]):
            raise RuntimeError('stock completion control overlaps the notification prompt')
    tap(d,action)  # One write only. Browser history and date are the proof.
