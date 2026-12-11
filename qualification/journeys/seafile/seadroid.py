"""Drive SeaDroid and the stock Android certificate/document pickers (English Google APIs image)."""
import hashlib
import re
import secrets
import time
from pathlib import Path

PKG = 'com.seafile.seadroid2'
SERVER = 'files-native.p0.home.arpa'


def install_ca(d, site, pin, name):
    filename = name+'-ca.crt'
    local=site/(name+'-ca.pem'); target='/sdcard/Download/'+filename
    if not local.is_file(): raise RuntimeError('site CA missing')
    for attempt in range(15):
        # Boot completion can precede emulated external storage and the Downloads directory.
        try:
            d.shell('mkdir','-p','/sdcard/Download')
            d.cmd('push',str(local),target)
            # DocumentsUI's Downloads view can lag an adb push, especially on second CA import.
            d.shell('am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+target)
            break
        except RuntimeError:
            if attempt==14: raise
            time.sleep(1)
    d.shell('am','force-stop','com.android.settings')
    d.shell('am','start','-n','com.android.settings/com.google.android.settings.security.SecurityAdvancedSettingsActivity')
    for control in ('Encryption & credentials','Install a certificate','CA certificate','INSTALL ANYWAY','lockPassword'):
        d.tap(control)
    d.type(pin); d.shell('input','keyevent',66)
    d.find('Show roots')
    if not any(n.get('text') == filename for n in d.nodes()):
        d.tap('Show roots'); d.tap('Downloads')
    d.tap(filename); d.find('CA certificate')
    d.shell('rm','/sdcard/Download/'+filename)


def login(d, site, role, server=SERVER):
    if role not in ('owner','reader','outsider'): raise ValueError('unexpected role')
    user,password = (s.split('=',1)[1] for s in (site/(role+'-native')).read_text().splitlines())
    d.shell('pm','clear',PKG); d.shell('am','start','-n',PKG+'/.ui.SplashActivity')
    for key in ('Add Account','Other Seafile Server','https_checkbox','server_url'): d.tap(key)
    d.shell('input','keyevent','KEYCODE_MOVE_END'); d.type(server)
    d.tap('email_address'); d.type(user);d.tap('password');d.type(password)
    d.shell('input','keyevent',4);d.tap('login_button')
    # Do not accept SeaDroid's certificate-exception dialog.
    for _ in range(8):
        nodes=d.nodes()
        if any(n.get('resource-id','').endswith('/permission_allow_button') for n in nodes): d.tap('permission_allow_button')
        if any(n.get('resource-id','').endswith('/tabs_library') for n in nodes): return
    raise RuntimeError('stock login did not reach Libraries')


def upload(d, site, data):
    src=site/data['upload'];src.write_bytes(secrets.token_bytes(512))
    digest=hashlib.sha256(src.read_bytes()).hexdigest()
    d.cmd('push',str(src),'/sdcard/Download/'+src.name)
    d.tap(data['up']); d.tap('More options'); d.tap('Upload file')
    d.find('Show roots'); d.tap('Show roots'); d.tap('Downloads'); d.tap(src.name)
    return digest
