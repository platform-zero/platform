"""Stock ntfy Android: from background delivery via the notification shade to the exact topic and message."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'seafile'))
from android_vm import device, IMAGE
from publisher import TOPIC, HOST

PKG='io.heckel.ntfy'
APK_SHA='8a1075c0963caa1e0dc404996531bc641cb2b982f92a4bc692d4999f9eb53f39'
SIGNER='6e145d7ae685eff75468e5067e03a6c3645453343e4e181dac8b6b17ff67489d'


def preflight(apk):
    sdk=Path(os.environ['ANDROID_HOME']); tools=sdk/'build-tools/36.0.0'
    if hashlib.sha256(apk.read_bytes()).hexdigest()!=APK_SHA: raise ValueError('not the upstream F-Droid flavor release')
    sig=sp.check_output([tools/'apksigner','verify','--print-certs',apk],text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$',sig,re.M)!=[SIGNER]: raise ValueError('unexpected ntfy signature')
    if not (sdk/IMAGE/'system.img').is_file(): raise ValueError('missing compatible system image')


def has(d,key):
    return any(key in (n.get('text'),n.get('content-desc'),n.get('resource-id','').split('/')[-1]) for n in d.nodes())


def settings_item(d,label):
    for _ in range(12):
        if has(d,label):
            d.tap(label); return
        d.shell('input','swipe',360,1030,360,550,420)
    raise RuntimeError('missing ntfy preference: '+label)


def wait_stream(d):
    # Observe only this stock app's stream lifecycle. Never print or persist raw logcat.
    # onOpen is readiness, not delivery: a pass still requires a later OS notification.
    pid=d.shell('pidof',PKG).decode().strip()
    if not re.fullmatch(r'[1-9][0-9]*',pid): raise RuntimeError('ntfy process unavailable')
    end=time.monotonic()+60
    while time.monotonic()<end:
        lines=d.cmd('logcat','-d','--pid='+pid,'-s','NtfyWsConnection:D').decode(errors='replace').splitlines()
        lifecycle=[s for s in lines if HOST+'/'+TOPIC+' (gid=' in s and any(mark in s for mark in (': Opened connection',': Closed connection',': Connection failed'))]
        if lifecycle and lifecycle[-1].endswith(': Opened connection'): return
        time.sleep(.5)
    raise RuntimeError('no open stock ntfy connection to the private topic; did not publish')


def form(d,control,value):
    d.tap(control); d.type(value)


def subscribe(d,site):
    grant=re.fullmatch(r'issuer-login=ntfyreader\nnative-login=ntfy-subscriber\npersonal-token=(tk_[A-Za-z0-9]{29})\n',(site/'subscriber-token').read_text())
    if not grant: raise ValueError('invalid personal credential')
    d.shell('am','start','-n',PKG+'/.ui.MainActivity')
    d.tap('permission_allow_button');d.tap('More options');d.tap('Settings')
    settings_item(d,'Connection protocol');d.tap('WebSockets')
    settings_item(d,'Custom headers');d.tap('Add a header for a server')
    form(d,'custom_header_dialog_base_url','https://'+HOST);form(d,'custom_header_dialog_name','Authorization');form(d,'custom_header_dialog_value','Bearer '+grant[1]);d.tap('custom_header_dialog_action_save')
    d.find('Add a header for a server');d.shell('input','keyevent',4);d.shell('input','keyevent',4)
    d.tap('fab');form(d,'add_dialog_subscribe_topic_text',TOPIC);d.tap('add_dialog_subscribe_use_another_server_checkbox');form(d,'add_dialog_subscribe_base_url_text','https://'+HOST);d.tap('add_dialog_action_button')
    # Stock ntfy opens the new topic's DetailActivity, not the subscriptions list.
    d.find(HOST+'/'+TOPIC);d.shell('input','keyevent','KEYCODE_BACK');d.find('fab')
    wait_stream(d);d.shell('input','keyevent','KEYCODE_HOME')
    current=d.shell('dumpsys','activity','activities').decode(errors='replace')
    if not re.search(r'(?:topResumedActivity|mResumedActivity)[^\n]*(?:launcher3|nexuslauncher)',current): raise RuntimeError('app not backgrounded to launcher')


def matching_record(dump,event):
    # Only active NotificationRecords, not historical notifications, app logs or a foreground-service status icon.
    active=dump.partition('Notification List:')[2].split('mRankingConfig',1)[0].split('Snoozed notifications:',1)[0]
    for record in re.split(r'(?m)^\s*NotificationRecord\(',active)[1:]:
        if not re.search(r'\bpkg=io\.heckel\.ntfy\b',record.splitlines()[0]): continue
        if all(re.search(r'(?m)^\s*android\.'+key+r'=String \('+re.escape(event[field])+r'\)\s*$',record) for key,field in [('title','title'),('text','message')]): return True
    return False


def delivered(d,event):
    end=time.monotonic()+75
    while time.monotonic()<end:
        if matching_record(d.shell('dumpsys','notification','--noredact').decode(errors='replace'),event): break
        time.sleep(1)
    else: raise RuntimeError('no matching active Android notification while backgrounded')
    d.shell('cmd','statusbar','expand-notifications');node=d.find(event['title'])
    if node.get('package')!='com.android.systemui': raise RuntimeError('not the notification shade')
    d.tap(event['title']);d.find(event['message']);nodes=d.nodes();texts={n.get('text') for n in nodes if n.get('package')==PKG}
    if not ({event['message'],event['title']}<=texts and any(s and (s==TOPIC or s.endswith('/'+TOPIC)) for s in texts)): raise RuntimeError('notification did not open the matching topic/message in ntfy')


def run(env,scratch,apk):
    site=Path(env['PW_SITE']);started=time.monotonic()
    with device(env,scratch,apk,'ntfy') as d:
        subscribe(d,site)
        event=json.loads(sp.check_output([sys.executable,HERE/'publisher.py'],env=env,text=True,timeout=20));sent=time.monotonic();delivered(d,event)
        delay=time.monotonic()-sent
    (site/'android-event.json').write_text(json.dumps(event))
    sp.run(['node',HERE/'browser.cjs','history'],env=env,check=True,timeout=240)
    print(json.dumps(dict(journey='ntfy-android',result='pass',id=event['id'],topic=TOPIC,notificationAndTapSeconds=round(delay,1),seconds=round(time.monotonic()-started,1))),flush=True)
