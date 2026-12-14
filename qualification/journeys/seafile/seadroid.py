"""Drive SeaDroid and the stock Android document picker (English Google APIs image)."""
import hashlib
import re
import secrets
from pathlib import Path
from journey_routes import host

PKG = 'com.seafile.seadroid2'
SERVER = host('files-native')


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
