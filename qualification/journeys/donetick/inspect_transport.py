#!/usr/bin/env python3
"""Check a pinned DoneTick client's server selection without an account. Never a scored journey."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from android_vm import IMAGE, device
from vm import fixture

PKG = 'com.donetick.app'
HOST = 'donetick-native.p0.home.arpa'
# These are distinct artifacts, not interchangeable signers for the same release.
PINS = {
    'stock': ('05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920',
              'ef452740a2d211e427ab9a7ac6e13bcad4de6a0ac3810558d889f1fa4ecb44f3'),
    'local': ('86c7ff64607d4309fc50a52af020b5d2822aeba32104b7a54f44d935612a9a88',
              'ae98135ca352fc54d98c49bb12a0e080063874bfd7a22efa2ebcdfebc26b5b6e'),
}


def verify(apk, client='stock'):
    digest, signer = PINS[client]
    sdk = Path(os.environ['ANDROID_HOME'])
    if hashlib.sha256(apk.read_bytes()).hexdigest() != digest:
        raise ValueError('unexpected DoneTick APK digest')
    certs = sp.check_output([sdk/'build-tools/36.0.0/apksigner','verify','--print-certs',apk],text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$',certs,re.M) != [signer]:
        raise ValueError('unexpected DoneTick signer')
    if not (sdk/IMAGE/'system.img').is_file(): raise ValueError('missing stock AVD image')


def resource(env, origin=None, stock_host=None):
    host = stock_host or HOST
    ctx = ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt' if stock_host else str(Path(env['PW_SITE'])/'edge-ca.pem'))
    with socket.create_connection(('127.0.0.1',int(env['PW_WEB_PORT'])),timeout=10) as raw, ctx.wrap_socket(raw,server_hostname=host) as conn:
        header = f'Origin: {origin}\r\n' if origin else ''
        conn.sendall(f'GET /api/v1/resource HTTP/1.1\r\nHost: {host}\r\n{header}Connection: close\r\n\r\n'.encode())
        resp = http.client.HTTPResponse(conn); resp.begin()
        return resp.status, resp.getheader('Access-Control-Allow-Origin'), resp.read(16384)


def control(env, origin=None, stock_host=None):
    status, allowed, body = resource(env, origin, stock_host)
    if status != 200 or json.loads(body).get('is_user_creation_disabled') is not True:
        raise RuntimeError(f'expected self-hosted resource on the verified native origin, got HTTP {status}')
    if origin and allowed != origin:
        raise RuntimeError('resource did not explicitly allow the Android WebView origin')
    print('Control: hostname and certificate chain verified; self-hosted resource returned 200',flush=True)


def check_android_origin(env, stock_host=None):
    control(env, 'https://localhost', stock_host)
    status, allowed, _ = resource(env, 'https://unrelated.invalid', stock_host)
    if (status, allowed) != (403, None):
        raise RuntimeError('unexpected response to an unlisted browser origin')
    print('CORS control: exact Android origin allowed; unrelated origin refused (403)', flush=True)


def bounds(n):
    return tuple(map(int,re.findall(r'-?\d+',n.get('bounds',''))))


def tap(d,n):
    x,y,r,b = bounds(n); d.shell('input','tap',(x+r)//2,(y+b)//2)


def server_settings(d, client):
    d.shell('am','start','-W','-n',PKG+'/.MainActivity'); end=time.monotonic()+160
    prior=None
    while time.monotonic()<end:
        ns=d.nodes(); app=[n for n in ns if n.get('package')==PKG]
        fields={n.get('resource-id','').split('/')[-1]:n for n in app if n.get('class')=='android.widget.EditText'}
        if 'serverURL' in fields:
            return fields['serverURL']
        deny=next((n for n in ns if n.get('resource-id','').endswith('/permission_deny_button')),None)
        start=next((n for n in app if n.get('text','').strip().casefold() in {'login','go to login','get started'}),None)
        # UI Automator can expose a link's text in a non-clickable child; tap its
        # visible bounds. Do not press Sign In or infer TLS success from navigation.
        gear=[n for n in app if n.get('class')=='android.widget.Button' and
              not (n.get('text','')+n.get('content-desc','')).strip() and bounds(n)[2]>bounds(n)[0]]
        labels = {n.get('text') or n.get('content-desc') for n in app}
        logout = next((n for n in app if n.get('class') == 'android.widget.Button' and n.get('text') == 'Logout'), None)
        if deny is not None: state='permission'; target=deny
        # With the cloud unreachable this fresh build can start on the offline
        # task screen, not Welcome. Use the real drawer to return to Login.
        elif client == 'local' and {'Retry Connection', 'Open sync and network status'} <= labels and len(gear) == 1:
            state='offline menu'; target=gear[0]
        elif client == 'local' and {'All Tasks', 'Settings'} <= labels and logout is not None:
            state='return to login'; target=logout
        elif 'password' in fields and gear: state='login form'; target=min(gear,key=lambda n:(bounds(n)[1],-bounds(n)[0]))
        elif start is not None: state='login link'; target=start
        else: state='loading'; target=None
        if state!=prior: print('DoneTick UI: '+state,flush=True)
        if target is not None and state!=prior: tap(d,target)
        prior=state; time.sleep(.8)
    raise RuntimeError('server settings not reached; last screen: '+str(prior))


def inspect(d, client='stock'):
    field = server_settings(d, client)
    if field.get('text') == 'https://'+HOST: raise RuntimeError('expected a fresh client')
    tap(d,field); d.shell('input','keycombination','KEYCODE_CTRL_LEFT','KEYCODE_A'); d.type('https://'+HOST)
    if d.find('serverURL').get('text')!='https://'+HOST: raise RuntimeError('server URL field did not match')
    d.shell('input','keyevent',4)
    if client == 'local':
        # This build persists the new URL only after its own cross-origin HTTPS
        # resource fetch resolves (status < 500). Don't infer success from silence.
        d.tap('Save & Connect')
        end = time.monotonic()+40
        while time.monotonic() < end:
            nodes = [n for n in d.nodes() if n.get('package') == PKG]
            if any(n.get('resource-id','').split('/')[-1] == 'email' for n in nodes): break
            text = ' '.join(n.get('text','') for n in nodes)
            for marker in ('(CORS)', 'timed out', 'Connection refused', 'Unable to reach', 'Hostname could not be resolved'):
                if marker in text: raise RuntimeError('local Save & Connect failed: '+marker)
        else: raise RuntimeError('local Save & Connect did not return to login')
        d.shell('am','force-stop',PKG)
        if server_settings(d, client).get('text') != 'https://'+HOST:
            raise RuntimeError('local app did not retain the verified private server')
        print('Local APK: Save & Connect accepted the private HTTPS server and retained it after restart; transport only, no sign-in',flush=True)
        return
    d.find('Save')
    d.tap('Save'); d.find('email')  # Wait for the committed setting to return us to login.
    # Relaunch with the saved server, not the cloud URL from process startup.
    # Never clear the app data or change its trust settings. This AVD has no credentials.
    d.shell('am','force-stop',PKG); d.cmd('logcat','-c'); d.shell('am','start','-W','-n',PKG+'/.MainActivity')
    pid=d.shell('pidof',PKG).decode().strip()
    if not re.fullmatch('[0-9]+',pid): raise RuntimeError('no stock app process')
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        events=d.cmd('logcat','-d','--pid='+pid).decode(errors='replace')
        if ('net_error -202' in events or 'ERR_CERT_AUTHORITY_INVALID' in events) and 'Trust anchor for certification path not found' in events:
            print('Stock client: certificate authority rejected after saving private HTTPS URL; no sign-in attempted',flush=True)
            raise RuntimeError('stock client rejected TLS trust')
        time.sleep(1)
    raise RuntimeError('stock client resource outcome unconfirmed (no account submitted)')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('scratch',type=Path);p.add_argument('apk',type=Path)
    p.add_argument('--client', choices=PINS, default='stock', help='expected artifact (default: publisher-signed stock)')
    a=p.parse_args()
    verify(a.apk, a.client)
    with fixture(a.image.resolve(strict=True),a.scratch.resolve(strict=True),'donetick') as env:
        control(env)
        with device(env,a.scratch.resolve(),a.apk.resolve(strict=True),'donetick', boot_timeout=300) as phone:
            inspect(phone, a.client)
        if a.client == 'local': check_android_origin(env)
