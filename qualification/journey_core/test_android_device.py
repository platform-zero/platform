"""The parent must not start ADB or enter an unrelated namespace during startup."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import android_device as device
import signed_android as signed


class PrivateBoot(unittest.TestCase):
    def test_action_requires_one_enabled_control_in_its_own_package(self):
        from android_ui import Device
        d=Device.__new__(Device);d.shell=Mock()
        target=dict(package='owned',enabled='true',text='Accept',bounds='[10,20][80,100]')
        foreign=dict(target,package='foreign',bounds='[200,210][220,230]')
        disabled=dict(target,enabled='false')
        for nodes in ([foreign,target],[target,foreign]):
            d.nodes=Mock(side_effect=[[disabled],nodes]);d.shell.reset_mock()
            d.tap('Accept',package='owned')
            d.shell.assert_called_once_with('input','tap',45,60)
        for tree in ([target,target],[target,disabled],[disabled,target],[dict(target,bounds='[-1,20][80,100]')]):
            d.nodes=Mock(return_value=tree);d.shell.reset_mock()
            with self.assertRaises(RuntimeError):d.tap('Accept',package='owned')
            d.shell.assert_not_called()

    def test_accessibility_transition_retries_only_exact_read_only_dump(self):
        import android_ui as ui
        d=ui.Device.__new__(ui.Device);d.adb=['adb']
        def response(out=b'',err=b'',code=0):return Mock(stdout=out,stderr=err,returncode=code)
        with patch.object(ui.progress,'supervised',return_value=True),patch.object(ui.progress,'diagnostic') as log, \
                patch.object(ui.time,'sleep'),patch.object(ui.sp,'run') as run:
            run.side_effect=[response(err=ui.TREE_TRANSITIONS[i%2],code=1) for i in range(7)]+[
                response(b'dumped to'),response(b'<hierarchy><node enabled="true"/></hierarchy>')]
            self.assertEqual(len(d.nodes()),1)
            self.assertEqual([c.args[0][1:] for c in run.call_args_list[:-1]],[['shell',ui.TREE_DUMP]]*8)
            log.assert_any_call(24,3);log.assert_any_call(24,4)
            for err in (b'device offline',ui.TREE_TRANSITIONS[0]+b' private'):
                run.reset_mock();run.side_effect=[response(err=err,code=1)]
                with self.assertRaises(RuntimeError):d.nodes()
                run.assert_called_once()
            run.reset_mock();run.side_effect=[response(err=ui.TREE_TRANSITIONS[0],code=1)]
            with self.assertRaisesRegex(RuntimeError,'device command refused'):d.shell('input','tap',10,20)
            run.assert_called_once();self.assertNotIn('private',str(log.call_args_list))

    def test_aosp_target_before_trust_or_apk(self):
        self.assertEqual(device.IMAGE,'system-images/android-34/default/x86_64/')
        expected={'ro.build.version.sdk':'34','ro.product.cpu.abi':'x86_64','ro.kernel.qemu':'1',
                  'pm':'package:org.chromium.chrome\npackage:com.android.webview\npackage:com.android.permissioncontroller\n'
                       'package:com.android.launcher3\npackage:com.android.documentsui\npackage:com.android.settings',
                  'cmd':'org.chromium.chrome/com.google.android.apps.chrome.Main',
                  'dumpsys':'Current WebView package (name, version): (com.android.webview, 153.0.0.0)'}
        d=Mock()
        def probe(values):
            def shell(op,*args):
                self.assertIn(op,('getprop','pm','cmd','dumpsys'))
                if op=='cmd':self.assertEqual(args[1],'resolve-activity')
                return (values[args[0] if op=='getprop' else op]+'\n').encode()
            d.shell.side_effect=shell
            signed.verify_runtime(d)
        probe(expected)
        for key,value in [('ro.build.version.sdk','33'),('ro.product.cpu.abi','arm64-v8a'),('ro.kernel.qemu','0'),
                          ('pm',expected['pm']+'\npackage:com.google.android.gms'),('pm','package:org.chromium.chrome'),
                          ('pm',expected['pm']+'\npackage:com.google.android.webview'),
                          ('pm',expected['pm']+'\npackage:com.google.android.permissioncontroller'),
                          ('pm',expected['pm'].replace('com.android.documentsui','com.google.android.documentsui')),
                          ('pm',expected['pm'].replace('com.android.launcher3','com.google.android.apps.nexuslauncher')),
                          ('cmd','com.android.chrome/.Main'),('cmd','android/.ResolverActivity'),
                          ('dumpsys',expected['dumpsys'].replace('com.android.webview','com.google.android.webview')),
                          ('dumpsys',expected['dumpsys']+'\n'+expected['dumpsys'])]:
            with self.subTest(key=key),self.assertRaises(RuntimeError):probe(expected|{key:value})
        d.cmd.assert_not_called()
        sdk=Path('/sdk')
        for failure in ('preinstalled','wrong-webview','signer','lost','wrong-role',None):
            d=Mock();installed=False
            def shell(op,*args):
                if op=='cmd' and args[0]=='role':
                    self.assertEqual(args,('role','add-role-holder','--user','0','android.app.role.BROWSER',signed.BROWSER))
                    self.assertTrue(installed)
                    return b''
                value=expected[args[0] if op=='getprop' else op]
                if op=='pm' and not installed and failure!='preinstalled':value=value.split('\n',1)[1]
                if op=='dumpsys' and failure=='wrong-webview':value='other'
                if op=='cmd' and failure=='wrong-role':value='android/.ResolverActivity'
                return value.encode()
            def install(*args,**kw):
                nonlocal installed
                self.assertEqual(args,('install',str(sdk/signed.BROWSER_APK)))
                installed=True
                return b'' if failure=='lost' else b'Performing Streamed Install\nSuccess\n'
            d.shell.side_effect=shell;d.cmd.side_effect=install
            with patch.object(signed,'verify_apk',side_effect=ValueError if failure=='signer' else None) as verify:
                if failure:
                    with self.assertRaises((RuntimeError,ValueError)):signed.install_browser(d,sdk)
                else:
                    stages=[]
                    signed.install_browser(d,sdk,mark=stages.append)
                    self.assertEqual(stages,['browser-signature','browser-install','browser-role','browser-resolution'])
                if failure in ('preinstalled','wrong-webview'):verify.assert_not_called()
                else:verify.assert_called_once_with(sdk/signed.BROWSER_APK,signed.BROWSER_SHA256,signed.BROWSER_SIGNER,sdk)
                self.assertEqual(d.cmd.call_count,int(failure not in ('preinstalled','wrong-webview','signer')))

    def test_certificate_picker_binds_settings_pin_and_document_before_input(self):
        with tempfile.TemporaryDirectory() as directory:
            home=Path(directory);(home/'edge-ca.pem').write_bytes(b'synthetic')
            for fault in ('dashboard','settings','pin','focus','picker','duplicate-tree','switch','duplicate','systemui',None):
                d=Mock();d.nodes.return_value=[];reads=[]
                def find(control,*,package=None):
                    reads.append(control)
                    package='com.android.documentsui' if control in ('Show roots','Downloads','edge-ca.crt') else 'com.android.settings'
                    if (fault,control) in [('settings','INSTALL ANYWAY'),('pin','password_entry'),('picker','edge-ca.crt')]:package='other'
                    if fault=='duplicate-tree' and control=='Install a certificate' and reads.count(control)>1:
                        self.fail('re-resolved a trusted action')
                    return dict(package=package,enabled='true',focused='false' if fault=='focus' else 'true',password='true',
                                bounds='[0,20][100,80]')
                field=find('password_entry');field['resource-id']='com.android.settings:id/password_entry'
                system={**field,'package':'com.android.systemui','resource-id':'com.android.systemui:id/lockPassword'}
                from xml.etree.ElementTree import Element
                field=Element('node',field);system=Element('node',system)
                if fault=='systemui':field=system
                d.nodes.side_effect=[[field,system] if fault=='duplicate' else [field],
                                     [system if fault=='switch' else field],
                                     [dict(find('Show roots'),**{'content-desc':'Show roots'})]]
                reads.clear()
                d.find.side_effect=find
                d.shell.return_value=b'Status: timeout\n' if fault=='dashboard' else b'Status: ok\n'
                if fault not in (None,'duplicate-tree','systemui'):
                    with self.assertRaises(RuntimeError):device.install_ca(d,home,'123456','edge')
                    if fault!='picker':d.type.assert_not_called()
                else:
                    device.install_ca(d,home,'123456','edge')
                    d.shell.assert_any_call('am','start','-W','-a','com.android.settings.security.SECURITY_ADVANCED_SETTINGS',
                                            '-n','com.android.settings/.Settings$SecurityAdvancedSettings')
                    self.assertEqual(reads[0],'Encryption & credentials')
                    self.assertEqual(d.nodes.call_count,3)
                    d.type.assert_called_once_with('123456')
                    self.assertEqual(d.shell.call_args.args,('rm','/sdcard/Download/edge-ca.crt'))
                d.tap.assert_not_called()

    def test_chrome_blocks_late_and_foreign_actions_and_uses_one_current_tree(self):
        import android_ui as ui
        chrome=signed.BROWSER
        button=dict(package=chrome,text='Use without an account',clickable='true',enabled='true',
                    bounds='[0,30][40,60]',**{'resource-id':chrome+':id/signin_fre_dismiss_button'})
        ready=dict(package=chrome,text='View site information')
        for tree in ([button,button],[dict(button,**{'resource-id':'other:id/fake'})],[button,dict(button,checkable='true',text='')]):
            phone=Mock();phone.nodes.return_value=tree
            with self.assertRaises(ui.ChromeRefusal):ui.wait_chrome(phone,{'files.example'})
            phone.shell.assert_not_called()
        phone=Mock();phone.nodes.side_effect=[[dict(button,enabled='false')],[button],[button],[ready]]
        with patch.object(ui.time,'sleep'):ui.wait_chrome(phone,{'files.example'})
        phone.shell.assert_called_once_with('input','tap',20,45)
        phone.reset_mock();phone.nodes.side_effect=[[button]]
        with patch.object(ui.time,'monotonic',side_effect=[0,1,65]),self.assertRaises(ui.ChromeRefusal):
            ui.wait_chrome(phone,{'files.example'})
        phone.shell.assert_not_called()
        d=ui.Device.__new__(ui.Device);d.nodes=Mock(return_value=[button]);d.shell=Mock()
        with patch.object(ui.time,'monotonic',side_effect=[0,16]),self.assertRaises(RuntimeError):
            d.tap(button['text'],package=chrome)
        d.shell.assert_not_called()

    def test_chromium_first_run_accepts_only_native_terms_once_before_login(self):
        from xml.etree.ElementTree import Element
        from unittest.mock import call
        import android_ui
        package=signed.BROWSER
        def node(text='',key='',**extra):
            attrs={'package':package,'text':text,'resource-id':package+':id/'+key,
                   'bounds':'[10,20][100,80]','enabled':'true','clickable':'true'}
            return Element('node',{**attrs,**extra})
        welcome=[node('Welcome to Chrome'),node('By continuing, you agree to the Terms of Service.')]
        button=node('Continue','signin_fre_continue_button')
        first=welcome+[button]
        d=Mock();d.shell.return_value=b'Status: ok\n';d.nodes.side_effect=[first,first,[node(key='url_bar')]]
        with patch.object(android_ui.time,'sleep'):
            device.initialize_chrome(d)
        self.assertEqual(d.shell.call_args_list,[call('am','start','-W','-a','android.intent.action.MAIN',
                         '-c','android.intent.category.LAUNCHER','-p',package),call('input','tap',55,50),
                         call('am','force-stop',package)])
        permission=node("Don’t allow",package=signed.PERMISSIONS,
                        **{'resource-id':signed.PERMISSIONS+':id/permission_deny_button'})
        decline=node('No thanks','negative_button')
        d.reset_mock();d.nodes.side_effect=[first,[permission],[permission],[decline],[decline],[node(key='url_bar')]]
        with patch.object(android_ui.time,'sleep'):
            device.initialize_chrome(d)
        self.assertEqual(d.shell.call_args_list[1:-1],[call('input','tap',55,50)]*3)
        for bad in [first+[button],first+[node(checkable='true')],first+[node('Sign in')],
                    first+[node(key='signin_fre_selected_account')],first+[node(**{'class':'android.webkit.WebView'})],
                    welcome+[node('Continue','other')],welcome+[node('Continue','fre_continue_button',package='other')],
                    welcome+[node('Continue','fre_continue_button',enabled='false')],welcome,[button]]:
            d.reset_mock();d.nodes.side_effect=[bad]
            with patch.object(android_ui.time,'monotonic',side_effect=[0,1,2,66]),patch.object(android_ui.time,'sleep'), \
                    self.assertRaises(RuntimeError):device.initialize_chrome(d)
            self.assertEqual(d.shell.call_count,2)
            d.shell.assert_called_with('am','force-stop',package)

    def test_cold_clone_requires_all_site_authorities_in_settings(self):
        import ssl
        from xml.etree.ElementTree import Element
        def cert(path):
            return {'subject':((('commonName',Path(path).stem),),)}
        def label(name,owner='com.android.settings'):
            return Element('node',{'package':owner,'resource-id':'com.android.settings:id/trusted_credential_subject_primary',
                                   'text':name+'-ca'})
        with patch.object(ssl._ssl,'_test_decode_cert',side_effect=cert):
            for bad in ([],[label('identity','other')],[label('different')],None):
                d=Mock();d.shell.return_value=b'Status: ok\n'
                d.nodes.return_value=[label('edge')]+([label('identity')] if bad is None else bad)
                with patch.object(device.time,'monotonic',side_effect=[0,21]):
                    if bad is not None:
                        with self.assertRaises(RuntimeError):device.trusted(d,Path('/test'),('edge','identity'))
                    else:
                        device.trusted(d,Path('/test'),('edge','identity'))
                        d.shell.assert_called_with('am','force-stop','com.android.settings')

    def test_emulator_clean_cut_delegates_without_replaying_stop(self):
        for supervised in (True,False):
            ns=Mock();ns.wait.return_value=0;ns.poll.return_value=0;d=Mock()
            shutdown=device.EmulatorShutdown(ns)
            with patch.object(device.progress,'supervised',return_value=supervised):shutdown.clean(d)
            ns.wait.assert_called_once_with(timeout=None if supervised else 45)
            shutdown.cleanup(d)
            with self.assertRaises(RuntimeError):shutdown.clean(d)
            d.cmd.assert_called_once_with('emu','kill',timeout=10)
        for failure in ('lost','exit','timeout'):
            ns=Mock(pid=123);ns.poll.return_value=None;d=Mock()
            if failure=='lost':d.cmd.side_effect=RuntimeError()
            ns.wait.side_effect=[device.sp.TimeoutExpired('launcher',45) if failure=='timeout' else 1,0]
            shutdown=device.EmulatorShutdown(ns)
            with self.assertRaises((RuntimeError,device.sp.TimeoutExpired)):shutdown.clean(d)
            with patch.object(device.os,'killpg') as kill:
                shutdown.cleanup(d);kill.assert_called_once_with(123,device.signal.SIGTERM)
            d.cmd.assert_called_once_with('emu','kill',timeout=10)

    def test_marker_is_private_before_launcher_redirection(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid'
            old=os.umask(0)
            try:
                device.prepare_adb_marker(home)
                self.assertEqual(marker.read_bytes(), b'')
                with self.assertRaises(FileExistsError):
                    device.prepare_adb_marker(home)
                marker.write_bytes(b'31415\n')
            finally:
                os.umask(old)
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            proc=Mock(pid=31415);proc.poll.return_value=None
            self.assertEqual(device.wait_adb(home,proc,float('inf')),'31415')

    def test_only_ready_live_launcher_can_offer_its_own_namespace(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid'
            proc=Mock(pid=31415);proc.poll.return_value=None
            def ready(_):
                marker.write_bytes(b'31415\n' if marker.exists() else b'')
                marker.chmod(0o600)
            with patch.object(device.time,'sleep',side_effect=ready) as wait:
                self.assertEqual(device.wait_adb(home,proc,float('inf')),'31415')
                self.assertEqual(wait.call_count,2)
            for raw in (b'31415',b'31416\n',b'31415\n31415\n',b'-1\n'):
                marker.write_bytes(raw)
                with self.assertRaisesRegex(RuntimeError,'unexpected private ADB'):
                    device.wait_adb(home,proc,float('inf'))
            marker.write_bytes(b'31415\n')
            with self.assertRaisesRegex(RuntimeError,'not ready'):device.wait_adb(home,proc,0)
            proc.poll.side_effect=[None,1]
            with self.assertRaisesRegex(RuntimeError,'unexpected private ADB'):
                device.wait_adb(home,proc,float('inf'))
            proc.poll.side_effect=[1]
            with self.assertRaisesRegex(RuntimeError,'not ready'):device.wait_adb(home,proc,float('inf'))

    def test_nonregular_public_linked_or_oversized_marker_never_authorizes_adb(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid';target=home/'other'
            proc=Mock(pid=31415);proc.poll.return_value=None
            target.write_bytes(b'31415\n');target.chmod(0o600)
            for kind in ('link','hardlink','fifo','public','large'):
                if kind=='link':marker.symlink_to(target)
                elif kind=='hardlink':os.link(target,marker)
                elif kind=='fifo':os.mkfifo(marker,0o600)
                else:
                    marker.write_bytes(b'31415\n'*(6 if kind=='large' else 1))
                    marker.chmod(0o600 if kind=='large' else 0o644)
                with self.subTest(kind=kind),self.assertRaisesRegex(RuntimeError,'unsafe private ADB marker'):
                    device.wait_adb(home,proc,float('inf'))
                marker.unlink()

    def test_only_publish_after_the_private_server_has_started(self):
        for launcher in (device.HERE/'android-namespace.sh', device.HERE/'android-hairpin.sh',
                         device.HERE.parent/'livekit/android-lan.sh'):
            text=launcher.read_text()
            with self.subTest(launcher=launcher.name):
                self.assertEqual(text.count('"$HOME/ns.pid"'),1)
                self.assertLess(text.index('umask 077'),text.index('"$HOME/ns.pid"'))
                self.assertLess(text.index('"$adb" start-server'),text.index('"$HOME/ns.pid"'))
                self.assertLess(text.index('"$HOME/ns.pid"'),text.index('"$ANDROID_HOME/emulator/emulator"'))
