"""Drive SeaDroid and the stock Android document picker (English AOSP image)."""
import hashlib
import secrets
from journey_routes import host
from signed_android import DOCUMENTS, PERMISSIONS
from android_ui import tap_node
import progress

PKG = 'com.seafile.seadroid2'
SERVER = host('files-native')


def libraries(d,nodes,dismissed):
    # The system picker grants access to the single synthetic file. No
    # additional permission is needed to recognize a successful account.
    prompts=[n for n in nodes if n.get('package')==PERMISSIONS]
    if prompts:
        if not dismissed:
            deny=[n for n in prompts if n.get('resource-id')==PERMISSIONS+':id/permission_deny_button']
            if len(deny)!=1:raise RuntimeError('unexpected SeaDroid permission request')
            tap_node(d,deny[0],PERMISSIONS)
        return False,True
    ready=any(n.get('package')==PKG and n.get('resource-id','').endswith('/tabs_library') for n in nodes)
    return ready,dismissed


def login(d, site, role, server=SERVER):
    if role not in ('owner','reader','outsider'): raise ValueError('unexpected role')
    user,password = (s.split('=',1)[1] for s in (site/(role+'-native')).read_text().splitlines())
    if d.cmd('shell','-T','pm','clear',PKG,timeout=60).strip()!=b'Success':
        raise RuntimeError('disposable Android account isolation failed')
    d.shell('am','start','-n',PKG+'/.ui.SplashActivity')
    for key in ('Add Account','Other Seafile Server','https_checkbox','server_url'):d.tap(key,package=PKG)
    d.shell('input','keyevent','KEYCODE_MOVE_END');d.type(server)
    d.tap('email_address',package=PKG);d.type(user);d.tap('password',package=PKG)
    field=d.find('password',package=PKG)
    if field.get('enabled')!='true' or field.get('focused')!='true' or field.get('password')!='true':raise RuntimeError('password field not focused')
    d.type(password);d.shell('input','keyevent',4);d.tap('login_button',package=PKG)
    # Do not accept SeaDroid's certificate-exception dialog.
    dismissed=False
    for _ in (iter(int,1) if progress.supervised() else range(8)):
        ready,dismissed=libraries(d,d.nodes(),dismissed)
        if ready:return
    raise RuntimeError('stock login did not reach Libraries')


def upload(d, site, data):
    src=site/data['upload'];src.write_bytes(secrets.token_bytes(512))
    digest=hashlib.sha256(src.read_bytes()).hexdigest()
    d.cmd('push',str(src),'/sdcard/Download/'+src.name)
    for key in (data['up'],'More options','Upload file'):d.tap(key,package=PKG)
    for key in ('Show roots','Downloads',src.name):d.tap(key,package=DOCUMENTS)
    return digest
