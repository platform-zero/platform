"""Offline APK admission shared by the scoped and integrated phone drivers."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

# Android 14 AOSP emulator layout. The caller pins the external read-only
# medium; package names or emulator properties alone never establish trust.
IMAGE = 'system-images/android-34/default/x86_64/'
BROWSER = 'org.chromium.chrome'
# Chromium AndroidDesktop_x64 snapshot 1778685, ChromePublic 162.0.8230.0.
# Snapshot signing keys are not publisher identities. Require exact bytes too.
BROWSER_APK = 'browser/ChromePublic.apk'
BROWSER_SHA256 = '70245d7b5b9f905e3dc62691a8889cfbf7ed1b384d41411744f7fa3b15027e81'
BROWSER_SIGNER = '32a2fc74d731105859e5a85df16d95f102d85b22099b8064c5d8915c61dad1e0'
WEBVIEW = 'com.android.webview'
PERMISSIONS = 'com.android.permissioncontroller'
LAUNCHER = 'com.android.launcher3'
DOCUMENTS = 'com.android.documentsui'

# The media assembler and the in-client preflight require the same bytes.
# Publisher signer checks remain mandatory in the registered product drivers.
APK_DIGESTS = {
    'element':'e5108e9a64f5746eedab1192f24258daf02cf812c43982bad06c768221babdae',
    'homeassistant':'0e8b7adc7430d3ff414b711d5ad25881c94df442fbce5952b70e580c7f208783',
    'jellyfin':'f9f4b3ab46cc9434df811194c2d4351417f4db83a4c1a0facd0a662d69533f7f',
    'mastodon':'8105d55ed5710b56b8ffb8cabbb7530806656be13ee65e28f4dee14126989b95',
    'seafile':'fe3964b19ea4b5539bb82af04f3d763a971c5c6f1f3eeb676d11aecb9999d63c',
}


def verify_runtime(device,*,before_browser=False):
    # Perform these checks before transferring a CA, APK or account. Resolve
    # an intent locally; do not open a page, start a browser or send a query.
    def read(*args):
        return device.shell(*args).decode('utf-8',errors='strict').strip()
    properties={'ro.build.version.sdk':'34','ro.product.cpu.abi':'x86_64','ro.kernel.qemu':'1'}
    if any(read('getprop',key)!=value for key,value in properties.items()):
        raise RuntimeError('wrong AOSP emulator target')
    packages=set(read('pm','list','packages','--user','0').splitlines())
    required={WEBVIEW,PERMISSIONS,LAUNCHER,DOCUMENTS,'com.android.settings'}
    excluded={'com.google.android.gms','com.google.android.gsf','com.android.vending','com.android.chrome',
              'com.google.android.webview','com.google.android.permissioncontroller',
              'com.google.android.apps.nexuslauncher','com.google.android.documentsui'}
    (excluded if before_browser else required).add(BROWSER)
    if not {'package:'+name for name in required}<=packages or packages & {'package:'+name for name in excluded}:
        raise RuntimeError('wrong AOSP package selection')
    status=read('dumpsys','webviewupdate')
    current=re.findall(r'(?m)^\s*Current WebView package \(name, version\): \(([^,]+), [0-9.]+\)\s*$',status)
    if current!=[WEBVIEW]:
        raise RuntimeError('standalone AOSP WebView not active')
    if before_browser:return
    handler=read('cmd','package','resolve-activity','--brief','--user','0','-a','android.intent.action.VIEW',
                 '-c','android.intent.category.BROWSABLE','-d','https://example.invalid/')
    if not handler.splitlines() or not handler.splitlines()[-1].startswith(BROWSER+'/'):
        raise RuntimeError('unverified default browser')


def install_browser(device,sdk,*,mark=lambda _:None):
    verify_runtime(device,before_browser=True)
    mark('browser-signature')
    apk=sdk/BROWSER_APK
    verify_apk(apk,BROWSER_SHA256,BROWSER_SIGNER,sdk)
    mark('browser-install')
    result=device.cmd('install',str(apk),timeout=150)
    if result.strip().splitlines()[-1:]!=[b'Success']:
        raise RuntimeError('Chromium installation failed')
    mark('browser-role')
    device.shell('cmd','role','add-role-holder','--user','0','android.app.role.BROWSER',BROWSER)
    mark('browser-resolution')
    verify_runtime(device)


def verify_apk(apk, digest, signer, sdk=None):
    # Match a particular publisher artifact AND its one signer. No fallback to
    # a different build signed by the same organization or a development key.
    if not all(re.fullmatch('[0-9a-f]{64}', pin) for pin in (digest,signer)):
        raise ValueError('invalid Android pin')
    with apk.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest()!=digest:
            raise ValueError('unexpected APK digest')
    sdk = sdk if sdk is not None else Path(os.environ['ANDROID_HOME'])
    tool = sdk/'build-tools/36.0.0/apksigner'
    certs = subprocess.check_output([tool,'verify','--print-certs',apk], text=True, timeout=45)
    signatures = re.findall(r'^Signer #\d+ certificate SHA-256 digest: (.*)$',certs,re.M)
    if signatures != [signer]:
        raise ValueError('unexpected APK signer')
    if not (sdk/IMAGE/'system.img').is_file():
        raise ValueError('missing compatible Android image')
