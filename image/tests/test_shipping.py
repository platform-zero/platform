"""Offline image boundary tests. No VM, credentials, mounts or release pins."""
import hashlib
import io
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

IMAGE = Path(__file__).resolve().parents[1]
layout = runpy.run_path(str(IMAGE/'guest_layout.py'))
check = runpy.run_path(str(IMAGE/'check-payload.py'))['check']
records = runpy.run_path(str(IMAGE/'inspect-shipping.py'))['root_records']


class Shipping(unittest.TestCase):
    def test_disposable_disk_rotation_is_per_role_and_protects_busy_or_changed_images(self):
        import os
        import struct
        pool=self.bundle/'scratch';pool.mkdir(mode=0o700)
        script=IMAGE/'disposable_disks.py'
        def run(*args,ok=True):
            proc=subprocess.run([sys.executable,'-IB',script,pool,*args],capture_output=True,text=True)
            self.assertEqual(proc.returncode==0,ok,proc.stderr)
            return proc.stderr
        def image(name):
            path=pool/(name+'.qcow2');header=bytearray(104)
            struct.pack_into('>4sI',header,0,b'QFI\xfb',3)
            struct.pack_into('>Q',header,24,1<<30)
            path.write_bytes(header);path.chmod(0o600)
            return path
        run('init')
        unrelated=image('unregistered');site=pool/'site.raw';site.write_bytes(b'data')
        hold=image('queued');run('record','--held','services',hold.name)
        busy=image('live');run('record','services',busy.name)
        changed=image('changed');run('record','services',changed.name)
        original=changed.read_bytes();changed.unlink();changed.write_bytes(original)
        with busy.open('rb'):
            for i in range(4):
                for role in ('services','workplace'):
                    run('record',role,image(role+str(i)).name)
            for role in ('services','workplace'):
                self.assertFalse((pool/(role+'0.qcow2')).exists())
                self.assertTrue(all((pool/(role+str(i)+'.qcow2')).exists() for i in range(1,4)))
            self.assertTrue(hold.exists() and busy.exists() and changed.exists())
        self.assertIn('would prune',run('plan'));self.assertTrue(busy.exists())
        run('prune');self.assertFalse(busy.exists());self.assertTrue(hold.exists())
        run('release',hold.name);self.assertFalse(hold.exists())
        bad=image('backed');bad.write_bytes(original[:8]+b'\1'+original[9:])
        link=pool/'link.qcow2';link.symlink_to(unrelated)
        for name in (bad.name,link.name,site.name,'../unrelated.qcow2'):
            run('record','services',name,ok=False)
        pinned=pool/'services1.qcow2';os.link(pinned,pool/'duplicate')
        run('record','services',image('next').name)
        self.assertTrue(pinned.exists() and unrelated.exists() and changed.exists() and site.exists())
        (pool/'.p0-disposable/inventory.json').write_text('{')
        run('prune',ok=False);self.assertTrue(pinned.exists())

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bundle = b = Path(scratch.name)
        for folder in ('units', 'images', 'site-templates', 'release-inputs'):
            (b/folder).mkdir()
        for name in ('inputs.tsv', 'site-render.tsv', 'site-pki.tsv'):
            (b/name).touch()
        (b/'services.list').write_text('p0v3-vm-app.service\n')
        (b/'units/p0v3-vm-app.container').write_text('Network=p0v3-vm-net-app.network:alias=app\n')
        (b/'units/p0v3-vm-net-app.network').touch()
        (b/'images.tsv').write_text('app.oci\t'+'1'*64+'\n')
        (b/'images/app.oci').touch()

    def test_android_media_only_packs_exact_approved_files(self):
        import json
        pack=runpy.run_path(str(IMAGE/'pack-android.py'))
        sdk=self.bundle/'sdk';apps=self.bundle/'apks';apps.mkdir()
        index=self.bundle/'index';output=self.bundle/'phone.squashfs'
        files={};target=pack['IMAGE']
        for name in pack['REQUIRED']:
            p=sdk/name;p.parent.mkdir(parents=True,exist_ok=True)
            body=(b'SystemImage.TagId=default\nAndroidVersion.ApiLevel=34\nSystemImage.Abi=x86_64\n'
                  if name.endswith('source.properties') else b'synthetic '+name.encode())
            p.write_bytes(body)
            files[name]=dict(sha256=hashlib.sha256(body).hexdigest(),executable=name in pack['TOOLS'])
        data=dict(schema=1,image=target,browser='org.chromium.chrome',webview='com.android.webview',files=files)
        def approve():
            index.write_text(json.dumps(data,sort_keys=True));return hashlib.sha256(index.read_bytes()).hexdigest()
        def build(pin,out=output):return pack['build'](sdk,apps,index,pin,out)
        pin=approve()
        with self.assertRaisesRegex(ValueError,'Chromium'):build(pin)
        browser=pack['BROWSER_APK']
        self.enterContext(patch.dict(pack['inputs'].__globals__,BROWSER_SHA256=files[browser]['sha256']))
        with patch.dict(files[browser],executable=True),self.assertRaisesRegex(ValueError,'Chromium'):build(approve())
        with self.assertRaises(ValueError):build('0'*64)
        for key in ('../other','platform-tools/../other','platform-tools/.android/adbkey','emulator/other.apk',
                    'system-images/android-34/google_apis/x86_64/system.img'):
            with patch.dict(files,{key:files['emulator/emulator']}),self.assertRaises(ValueError):build(approve())
        with patch.dict(data,{'browser':'com.android.chrome'}),self.assertRaises(ValueError):build(approve())
        names=pack['apk_names']();self.assertEqual(len(pack['applications']()),5)
        for name in set(names.values()):(apps/name).write_bytes(b'synthetic '+name.encode())
        with self.assertRaises(ValueError):build(approve())
        self.assertFalse(output.exists())
        pins={key:hashlib.sha256((apps/names[key]).read_bytes()).hexdigest() for key in pack['APK_DIGESTS']}
        with patch.dict(pack['APK_DIGESTS'],pins):
            (sdk/'emulator/unlisted').write_text('unreviewed')
            original=sdk/target/'source.properties'
            good=original.read_bytes();original.write_bytes(good.replace(b'default',b'google_apis'))
            with patch.dict(files[target+'source.properties'],sha256=hashlib.sha256(original.read_bytes()).hexdigest()),self.assertRaises(ValueError):
                build(approve())
            original.write_bytes(good)
            moved=original.rename(sdk/'elsewhere');original.symlink_to(moved)
            with self.assertRaises(OSError):build(approve())
            original.unlink();moved.rename(original)
            self.assertFalse(output.exists())
            media=build(approve());self.assertEqual(output.stat().st_mode,0o100400)
            self.assertEqual(media,hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(media,build(pin,self.bundle/'repeat.squashfs'))
            with self.assertRaises(PermissionError):build(pin)
            paths=subprocess.check_output(['unsquashfs','-l',output],text=True).splitlines()
            self.assertFalse(any('unlisted' in p for p in paths))
            self.assertEqual({p.split('/')[-1] for p in paths if p.endswith('.apk')},set(names.values())|{Path(browser).name})
            self.assertEqual(subprocess.check_output(['unsquashfs','-cat',output,'sdk/'+target+'source.properties']),good)

    def test_offline_update_changes_only_one_pin_and_fences_interruption(self):
        update=runpy.run_path(str(IMAGE/'update-component.py'))
        root=self.bundle/'os'
        share=root/'usr/share/p0'
        units=root/'etc/containers/systemd'
        prepare=root/'usr/libexec/p0/prepare-site'
        for parent in (share/'images',units,prepare.parent): parent.mkdir(parents=True)
        shutil.copyfile(IMAGE/'guest/prepare-site.sh',prepare)
        source=self.bundle/'new.oci'
        source.write_bytes(b'synthetic archive')
        config=b'synthetic config'
        new=hashlib.sha256(config).hexdigest()
        old='a'*64
        pin=hashlib.sha256(source.read_bytes()).hexdigest()
        archive=share/'images/app.oci'
        archive.write_bytes(b'original')
        index=share/'images.tsv'
        index.write_text('app.oci\t'+old+'\nother.oci\t'+'b'*64+'\n')
        app=units/'p0v3-vm-app.container'
        app.write_text('[Container]\nPull=never\nImage='+old+'\n')
        other=units/'p0v3-vm-other.container'
        other.write_text('Image='+old+'\n')
        def apply(): update['apply'](root,'app',old,new,source,pin)
        with self.assertRaisesRegex(ValueError,'shared'): apply()
        other.write_text('Image='+'b'*64+'\n')
        with patch.object(subprocess,'check_output',return_value=b'wrong'),self.assertRaisesRegex(ValueError,'config'): apply()
        self.assertEqual(archive.read_bytes(),b'original')
        with patch.object(subprocess,'check_output',return_value=config):
            with patch.object(Path,'replace',side_effect=OSError),self.assertRaises(OSError): apply()
            fence=share/'.updating-component'
            self.assertIn(new,fence.read_text())
            with self.assertRaisesRegex(ValueError,'unresolved'): apply()
            # Synthetic intervention, before any replacement took place.
            fence.unlink()
            apply()
            self.assertFalse(fence.exists())
            self.assertEqual(archive.read_bytes(),source.read_bytes())
            self.assertEqual(index.read_text(),'app.oci\t'+new+'\nother.oci\t'+'b'*64+'\n')
            self.assertEqual(app.read_text(),'[Container]\nPull=never\nImage='+new+'\n')
            self.assertEqual(other.read_text(),'Image='+'b'*64+'\n')
            with self.assertRaisesRegex(ValueError,'stale'): apply()

    def test_exact_set_and_regular_members(self):
        check(self.bundle)
        for path in ('images/extra.oci', 'units/extra.container', 'units/p0v3-vm-net-extra.network'):
            extra = self.bundle/path
            extra.touch()
            with self.assertRaises(ValueError):
                check(self.bundle)
            extra.unlink()
        for path in ('images/app.oci', 'units/p0v3-vm-app.container', 'units/p0v3-vm-net-app.network'):
            original = self.bundle/path
            saved = original.rename(self.bundle/'outside')
            with self.assertRaises(ValueError):
                check(self.bundle)
            original.symlink_to(saved)
            with self.assertRaises(ValueError):
                check(self.bundle)
            saved.replace(original)

    def test_installed_bindings_and_unplanned_overrides(self):
        b = self.bundle
        root = b/'root'
        units = root/'etc/containers/systemd'
        system = root/'etc/systemd/system'
        system.mkdir(parents=True)
        for name in ('p0-appliance', 'p0-site-prepare', 'p0-rtc-media', 'p0-rtc-media-prepare'):
            (system/(name+'.service')).touch()
        payload = root/'usr/share/p0'
        payload.mkdir(parents=True)
        (b/'volumes.tsv').write_text('app-data\t1000\t1000\n')
        with (b/'units/p0v3-vm-app.container').open('a') as f:
            f.write('Volume=/var/lib/p0/volumes/app-data:/data:rw,rprivate\n')
        for name in ('initializers.tsv', 'site-policy.list'):
            (b/name).touch()
        with (b/'services.list').open('a') as services:
            for name in ('homeassistant', 'caddy', 'guard-decisions', 'rtc-authorizer', 'livekit'):
                services.write('p0v3-vm-'+name+'.service\n')
                (b/'units'/('p0v3-vm-'+name+'.container')).write_text('Network=none\n')
        for file in b.iterdir():
            if file.is_file():
                shutil.copy(file, payload)
        shutil.copytree(b/'units', units)
        helpers = root/'usr/libexec/p0'
        helpers.mkdir(parents=True)
        review = layout['review']
        with self.assertRaisesRegex(ValueError, 'missing installed helper'):
            review(b, root, install=True)
        for name in ('guard-decisions', 'rtc-edge-ca', 'rtc-private-media'):
            (helpers/name).touch(mode=0o755)
        result = review(b, root, install=True)
        self.assertEqual(result, review(b, root))
        self.assertFalse(result['runtimeObserved'])
        self.assertEqual(result['volumes']['app-data']['readers'], ['p0v3-vm-app.container'])
        facts = result['units']
        self.assertIn('p0-rtc-media.service', facts['p0-appliance.service']['Requires'])
        (system/'p0-rtc-media.service').unlink()
        with self.assertRaisesRegex(ValueError, 'missing service binding'):
            review(b, root)
        (system/'p0-rtc-media.service').touch()
        self.assertEqual(facts['p0v3-vm-caddy.container']['Volume'], ['/run/p0-decisions:/run/p0-decisions:ro,rprivate'])
        self.assertIn('/run/p0-decisions:/run/p0-decisions:rw,rprivate', facts['p0v3-vm-guard-decisions.container']['Volume'])
        self.assertIn('p0v3-vm-caddy.service', facts['p0v3-vm-rtc-authorizer.container']['Requires'])
        self.assertEqual(facts['p0v3-vm-livekit.container']['EnvironmentFile'], ['/run/p0-rtc-media/sfu.env'])
        self.assertEqual(facts['p0v3-vm-net-app.network']['Requires'], ['p0-site-prepare.service'])
        self.assertEqual(facts['p0v3-vm-homeassistant.container']['Volume'],
                         ['/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate'])
        for path in (units/'p0v3-vm-app.container', payload/'volumes.tsv',
                     units/'p0v3-vm-caddy.container.d/20-decisions.conf'):
            original = path.read_bytes()
            path.write_bytes(original+b'Network=p0v3-vm-net-db-admin.network\n')
            with self.assertRaises(ValueError):
                review(b, root)
            path.write_bytes(original)
        (units/'p0v3-vm-caddy.container.d/99-extra.conf').write_text('Volume=/unexpected:/run/secrets\n')
        with self.assertRaisesRegex(ValueError, 'unplanned'):
            review(b, root)

    def test_helper_authority_is_not_file_presence(self):
        b = self.bundle
        root = b/'root'
        helpers = root/'usr/libexec/p0'
        helpers.mkdir(parents=True)
        (helpers/'kopia-verify').touch(mode=0o755)
        select = layout['helper_bindings']
        self.assertEqual(select(b, root), set())
        auth = b/'auth-plan.json'
        auth.write_text('{"mode":"sso", "journeys":{"v3/kopia/r1": "scoped_operator_sso"}}')
        with self.assertRaises(ValueError):
            select(b, root)
        (b/'tasks').mkdir()
        (b/'tasks/kopia.json').touch()
        self.assertEqual(select(b, root), {'kopia-verify'})
        auth.write_text(auth.read_text().replace('"sso"', '"direct"'))
        with self.assertRaises(ValueError):
            select(b, root)

    def test_inventory_duplicate_and_partial_row(self):
        for name in ('images.tsv', 'services.list'):
            path = self.bundle/name
            original = path.read_bytes()
            for invalid in (original*2, original[:-1]):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    check(self.bundle)
            path.write_bytes(original)

    def test_optimized_python_still_checks_input_bindings(self):
        command = [sys.executable, '-IBO', IMAGE/'check-input-bindings.py', self.bundle]
        subprocess.run(command, check=True, capture_output=True)
        (self.bundle/'release-inputs/extra').touch()
        failed = subprocess.run(command, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b'inconsistent guest input bindings: release-inputs', failed.stderr)

    def test_inventory_preserves_metadata_and_detects_truncation(self):
        header = (b'a\\ b R 1 644 0 42 3 0 0\nlink S 1 777 0 0 a b\n'
                  b'#\n# START OF DATA - DO NOT MODIFY\n#\n')
        file, link = records(io.BytesIO(header+b'abc'))
        self.assertEqual(file['sha256'], hashlib.sha256(b'abc').hexdigest())
        self.assertIn('644 0 42', file['root'])
        self.assertEqual(link, {'root':'link S 1 777 0 0 a b'})
        for data in (b'ab', b'abcd'):
            with self.assertRaises(ValueError):
                list(records(io.BytesIO(header+data)))
