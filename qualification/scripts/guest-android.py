#!/usr/bin/python3
"""Private namespace worker for offline, launch-only Android UI observations."""
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time
import xml.etree.ElementTree as ET

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('qualified', SCRIPTS / 'qualified-runner.py')
qualified = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualified)
require = qualified.require
CASE_NAMES = ('manifest.json', 'official-clients.json', 'android-apps.json')
API = (34, 36)
SERIAL = 'emulator-5554'
WORK = Path('/work')
RUNTIME = WORK / 'runtime'
ADB = '/sdk/platform-tools/adb'
TOOLS = Path('/sdk/build-tools/36.0.0')
APK_CACHE = Path('/apks')
SHA = re.compile(r'[a-f0-9]{64}')
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+')
COMPONENT = re.compile(r'[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+')
ABI = re.compile(r'(?:arm64-v8a|armeabi(?:-v7a)?|x86(?:_64)?|riscv64)')
# Static first-screen oracles, not APK selection/provenance. No user input is sent.
VIEWS = {
    'io.heckel.ntfy': ('subscriptions', r'Add subscription|Subscribed topics|Subscribe to topic|No subscriptions'),
    'org.joinmastodon.android': ('welcome', r'Get started|Log in|Sign in|Welcome to Mastodon'),
    'org.jellyfin.mobile': ('server-picker', r'Add server|Connect to server|Server address|Select Server'),
    'io.homeassistant.companion.android.minimal': ('welcome', r'Welcome to Home Assistant|Enter manually|Discover servers|Connect to Home Assistant|(?s:.*Home Assistant (?:instance|server).*)'),
    'com.seafile.seadroid2': ('account-picker', r'Add account|Add server|Connect to server|No accounts'),
    'com.donetick.app': ('welcome', r'Welcome to Donetick|Sign in|Log in|Server URL|Server Address|Self.hosted'),
    'com.onlyoffice.documents': ('start-screen', r'Welcome to ONLYOFFICE|Connect to cloud|On device|Recent documents'),
    'io.element.android.x': ('welcome', r'Welcome to Element(?: X)?|Get started|Sign in|Create account'),
}


def catalog(raw):
    manifest, clients, pins = (json.loads(raw[name]) for name in CASE_NAMES)
    require((manifest['schemaVersion'], clients['schemaVersion'], pins['schemaVersion']) == (2, 1, 1), 'schema')
    rows = [row for row in manifest['cases'] if row['surface'] == 'ANDROID']
    declared = [row['target'] for row in clients['targets'] if row['androidRequired'] is True]
    variants = {(row['serviceId'], row['variant']) for row in rows}
    require(len(rows) == len(variants) and len(declared) == len(set(declared)) and declared and
            variants == {(name, f'API{api}') for name in declared for api in API}, 'case map mismatch')
    for row in rows:
        require(re.fullmatch('[a-z][a-z0-9-]{0,63}', row['serviceId']) and
                re.fullmatch('[a-z][a-z0-9-]{0,63}', row['journey']), 'invalid case key')
    indexed = {}
    packages = set()
    for app in pins['apps']:
        pkg = app['packageName']
        require(PACKAGE.fullmatch(pkg) and pkg not in packages and app['serviceIds'] and
                SHA.fullmatch(app['sha256']) and SHA.fullmatch(app['signerSha256']) and
                re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*\.apk', app['asset']) and
                type(app['minApi']) is int and app['minApi'] > 0, 'invalid APK pin')
        packages.add(pkg)
        for service in app['serviceIds']:
            require(service in declared and service not in indexed, 'foreign/duplicate pin')
            indexed[service] = app
    return rows, indexed


def apk_path(cache, app):
    # Use the existing GitHub cache naming convention. Publisher-HTTPS assets can
    # have a different local name; exact pin wins among flat asset-suffix matches.
    pattern = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
    tag = re.compile(r'[A-Za-z0-9_.-]+')
    if pattern.fullmatch(app['repository']) and tag.fullmatch(app['tag']):
        name = app['repository'].replace('/', '_') + '-' + app['tag'] + '-' + app['asset']
        files = [cache / name] if (cache / name).exists() or (cache / name).is_symlink() else []
    else:
        require(app.get('sourceUrl', '').startswith('https://'), 'unsupported cache naming')
        files = sorted(p for p in cache.iterdir() if p.name == app['asset'] or p.name.endswith('-' + app['asset']))
    if not files:
        return 'missing-apk', None
    matches = [p for p in files if not p.is_symlink() and p.is_file() and p.stat().st_size <= 512 << 20
               and qualified.file_digest(p) == app['sha256']]
    if len(matches) != 1:
        return 'apk-pin-mismatch' if not matches else 'refused-ambiguous-apk', None
    return None, matches[0]


def command(argv, timeout=20):
    p = sp.run(argv, stdout=sp.PIPE, stderr=sp.PIPE, stdin=sp.DEVNULL, timeout=timeout)
    require(len(p.stdout) <= 2 << 20 and len(p.stderr) <= 2 << 20, 'oversized tool output')
    return p.returncode, (p.stdout + b'\n' + p.stderr).decode('utf-8', errors='replace').strip()


def device(*args, timeout=20):
    return command([ADB, '-s', SERIAL, *args], timeout=timeout)


def get(*args, timeout=20):
    rc, text = device(*args, timeout=timeout)
    require(rc == 0, 'ADB command failed')
    return text


def boot_identity(api):
    rc, text = command([ADB, 'devices'])
    require(rc == 0 and text.splitlines() == ['List of devices attached', SERIAL + '\tdevice'], 'unexpected ADB inventory')
    props = {name: get('shell', 'getprop', name) for name in
             ('sys.boot_completed', 'ro.build.version.sdk', 'ro.kernel.qemu', 'ro.boot.qemu.avd_name', 'ro.product.cpu.abilist')}
    require([props[k] for k in ('sys.boot_completed', 'ro.build.version.sdk', 'ro.kernel.qemu', 'ro.boot.qemu.avd_name')] ==
            ['1', str(api), '1', f'p0v3-api{api}'], 'ADB guest identity mismatch')
    require(get('shell', 'id', '-u') == '2000', 'rooted ADB shell refused')
    abis = props['ro.product.cpu.abilist'].split(',')
    require('x86_64' in abis and all(ABI.fullmatch(x) for x in abis), 'unexpected guest ABIs')
    return {'serial': SERIAL, 'sdk': api, 'qemu': True, 'bootCompleted': True, 'adbShellUid': 2000,
            'guestAbis': abis}


def isolated():
    require(os.getpid() == 1 and os.getuid() == 0 and Path('/proc/self/uid_map').read_text().split()[0::2] == ['0', '1'], 'namespace')
    status = Path('/proc/self/status').read_text()
    require(re.search(r'^CapBnd:\s+0+$', status, re.M) and re.search(r'^NoNewPrivs:\s+1$', status, re.M), 'privileges')
    require(all(os.statvfs(p).f_flag & os.ST_RDONLY for p in ('/sdk', '/apks', '/usr', '/suite/cases/manifest.json',
                '/suite/cases/official-clients.json', '/suite/cases/android-apps.json')), 'input mount is writable')
    require(not any(Path(p).exists() for p in ('/home', '/mnt', '/run', '/root', '/old')), 'host root visible')
    os.closerange(3, os.sysconf('SC_OPEN_MAX'))
    rc, text = command(['/usr/bin/ip', '-j', 'link', 'show'])
    links = json.loads(text)
    require(rc == 0 and len(links) == 1 and links[0]['ifname'] == 'lo' and {'LOOPBACK', 'UP'} <= set(links[0]['flags']), 'network interfaces')
    for family, allowed in (('-4', {'127.0.0.0/8', '127.0.0.1', '127.255.255.255'}), ('-6', {'::1'})):
        rc, text = command(['/usr/bin/ip', '-j', family, 'route', 'show', 'table', 'all'])
        require(rc == 0 and all(row.get('dev') == 'lo' and row.get('dst') in allowed and
                               row.get('table') == 'local' for row in json.loads(text)), 'non-loopback route')
    return {'interfaces': ['lo'], 'loopbackRoutesOnly': True, 'hostRootDetached': True, 'inputsReadOnly': True,
            'privateUserNetworkMountPid': True, 'capsDropped': True}


def components(blob, keys):
    return re.findall(r'^[ \t]*(?:' + keys + r')[=:][^\n]*?\bu\d+ ([\w.$]+/[\w.$]+)', blob, re.M)


def foreground(activities, windows, pkg):
    resumed = components(activities, 'topResumedActivity') or components(activities, 'mResumedActivity')
    focused = components(windows, 'mCurrentFocus')
    return bool(resumed and focused) and all(item.split('/')[0] == pkg for item in resumed + focused)


def expected_view(xml, pkg, pattern):
    if len(xml) > 1 << 20 or '<!' in xml:
        return False
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return False
    if root.tag != 'hierarchy':
        return False
    for n in root.iter('node'):
        b = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', n.get('bounds', ''))
        if n.get('package') != pkg or n.get('visible-to-user') == 'false' or not b:
            continue
        x, y, right, bottom = map(int, b.groups())
        if x < right and y < bottom and any(re.fullmatch(pattern, n.get(a, '').strip(), re.I) for a in ('text', 'content-desc', 'resource-id')):
            return True
    return False


def adb_foreground(pkg):
    activities = get('shell', 'dumpsys', 'activity', 'activities')
    # 'dumpsys window windows' omits mCurrentFocus on these Android releases.
    windows = get('shell', 'dumpsys', 'window')
    permission_modal = any(re.fullmatch(r'com\.(?:google\.)?android\.permissioncontroller/'
                                        r'[\w.$]*GrantPermissionsActivity', component)
                           for component in components(windows, 'mCurrentFocus'))
    return foreground(activities, windows, pkg), permission_modal


def launch(pkg):
    label, pattern = VIEWS.get(pkg, (None, None))
    intent = ['-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.LAUNCHER']
    rc, text = device('shell', 'cmd', 'package', 'resolve-activity', '--brief', *intent, '-p', pkg)
    candidates = text.splitlines()
    activity = candidates[-1] if candidates else ''
    if rc or not COMPONENT.fullmatch(activity) or activity.split('/')[0] != pkg:
        return {'status': 'refused-launch-resolver'}
    result = {'launchAttempted': True, 'launcherComponent': activity, 'foreground': False}
    try:
        rc, text = device('shell', 'am', 'start', *intent, '-n', activity, timeout=20)
        if rc or not re.search(r'^Starting: Intent ', text, re.M) or re.search(r'^Error\b', text, re.M):
            return dict(result, status='launch-refused')
    except (ValueError, OSError, sp.SubprocessError):
        return dict(result, status='launch-refused')
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        time.sleep(1)
        try:
            focused, modal = adb_foreground(pkg)
            if modal:
                return dict(result, status='refused-system-permission-prompt')
            if not focused:
                continue
            result['foreground'] = True
            if not pattern:
                return dict(result, status='refused-no-view-oracle')
            dest = '/data/local/tmp/p0-offline-smoke.xml'
            get('shell', 'rm', '-f', dest)
            rc, _ = device('shell', 'uiautomator', 'dump', dest, timeout=8)
            if rc == 0 and expected_view(get('shell', 'cat', dest), pkg, pattern) and adb_foreground(pkg)[0]:
                return dict(result, status='offline-ui-observed', view=label)
        except (ValueError, OSError, sp.SubprocessError):
            continue
    return dict(result, status='expected-view-not-observed' if result['foreground'] else 'foreground-not-observed')


def smoke(app, row, api, identity, root):
    pkg = app['packageName']
    result = {'packageName': pkg}
    stage = 'refused-apk-input'
    try:
        failure, path = apk_path(APK_CACHE, app)
        if failure:
            return dict(result, status=failure)
        stage = 'refused-apk-signature-or-device-check'
        context = {'android': {'adb': ADB, 'apksigner': str(TOOLS / 'apksigner'), 'apk': str(path),
                               'packageName': pkg, 'serial': SERIAL}}
        try:
            provenance = qualified.android_provenance(row, context)
        except ValueError as exc:
            if str(exc) in ('APK signer mismatch', 'APK digest mismatch'):
                return dict(result, status='apk-pin-mismatch')
            raise
        stage = 'apk-package-or-metadata-mismatch'
        badging = qualified.command([str(TOOLS / 'aapt'), 'dump', 'badging', str(path)], timeout=40)
        require(re.findall(r"^package: name='([^']+)'", badging, re.M) == [pkg], 'package')
        libs = re.findall(r"'([^']+)'", ' '.join(re.findall(r'^native-code:(.*)$', badging, re.M)))
        require(all(ABI.fullmatch(abi) for abi in libs), 'ABI metadata')
        result.update(provenance, apkAbis=libs)
        if api < app['minApi']:
            return dict(result, status='refused-min-api')
        if libs and not set(libs) & set(identity['guestAbis']):
            return dict(result, status='abi-incompatible')
        stage = 'install-refused'
        rc, output = device('install', '--no-streaming', str(path), timeout=100)
        if rc or not re.search(r'^Success\s*$', output, re.M):
            return dict(result, status='abi-incompatible' if 'INSTALL_FAILED_NO_MATCHING_ABIS' in output else stage)
        stage = 'installed-readback-refused'
        root.mkdir()
        qualified.installed_android(root, context, provenance)
        result['installedBytesMatch'] = True
        stage = 'launch-refused'
        return dict(result, **launch(pkg))
    except (ValueError, OSError, sp.SubprocessError):
        return dict(result, status=stage)
    finally:
        # Stop only this package inside the owned guest before the next app.
        if stage in ('installed-readback-refused', 'launch-refused'):
            try:
                device('shell', 'am', 'force-stop', pkg)
            except (ValueError, OSError, sp.SubprocessError):
                pass


def start_guest(api):
    image = f'system-images/android-{api}/google_apis/x86_64/'
    require(Path('/sdk', image, 'system.img').is_file(), 'missing system image')
    for folder in ('home', 'adb', 'avd', 'cache', 'config', 'tmp'):
        (RUNTIME / folder).mkdir()
    avd = f'p0v3-api{api}'
    data = RUNTIME / 'avd' / (avd + '.avd')
    data.mkdir()
    (data.parent / (avd + '.ini')).write_text(f'path={data}\ntarget=android-{api}\n')
    (data / 'config.ini').write_text(f'''AvdId={avd}
avd.ini.displayname={avd}
abi.type=x86_64
hw.cpu.arch=x86_64
tag.id=google_apis
tag.display=Google APIs
image.sysdir.1={image}
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
hw.ramSize=3072
hw.cpu.ncore=4
hw.keyboard=yes
disk.dataPartition.size=6G
PlayStore.enabled=false
''')
    os.environ.update(HOME=str(RUNTIME / 'home'), ANDROID_HOME='/sdk', ANDROID_SDK_ROOT='/sdk',
                      ANDROID_AVD_HOME=str(data.parent), ANDROID_USER_HOME=str(RUNTIME / 'adb'),
                      ANDROID_EMULATOR_HOME=str(RUNTIME / 'config'), ADB_SERVER_SOCKET='tcp:127.0.0.1:5037',
                      XDG_CACHE_HOME=str(RUNTIME / 'cache'), XDG_CONFIG_HOME=str(RUNTIME / 'config'),
                      TMPDIR=str(RUNTIME / 'tmp'), LC_ALL='C.UTF-8')
    # Both emulator and owned daemon see the same fresh ADB key, never a host key.
    adb = sp.Popen([ADB, '-L', 'tcp:5037', 'server', 'nodaemon'], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    for _ in range(30):
        require(adb.poll() is None, 'owned adb exited')
        try:
            with socket.create_connection(('127.0.0.1', 5037), timeout=.2):
                break
        except OSError:
            time.sleep(.2)
    else:
        raise ValueError('owned adb not listening')
    emu = sp.Popen(['/sdk/emulator/emulator', '-avd', avd, '-accel', 'on', '-no-window', '-no-audio',
                    '-no-snapshot', '-no-boot-anim', '-gpu', 'swiftshader_indirect', '-port', '5554',
                    '-dns-server', '127.0.0.1'], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        require(emu.poll() is None and adb.poll() is None, 'owned guest process exited')
        try:
            if get('shell', 'getprop', 'sys.boot_completed', timeout=5) == '1':
                return dict(boot_identity(api), acceleration='required-kvm')
        except (ValueError, sp.TimeoutExpired):
            pass
        time.sleep(2)
    raise ValueError('guest boot timed out')


def main(api):
    status = 'refused-isolation'
    summary = {'kind': 'offline-android-ui-smoke', 'api': api, 'qualification': False}
    try:
        summary['isolation'] = isolated()
        status = 'refused-case-map'
        raw = {name: (SCRIPTS.parent / 'cases' / name).read_bytes() for name in CASE_NAMES}
        rows, pins = catalog(raw)
        summary['inputSha256'] = {k: qualified.digest(v) for k, v in raw.items()}
        status = 'refused-guest-boot-or-identity'
        summary['guest'] = start_guest(api)
        status = 'incomplete'
        observations = {}
        order = {name: index for index, name in enumerate(pins)}
        plan = sorted((row for row in rows if row['variant'] == f'API{api}'),
                      key=lambda row: order.get(row['serviceId'], len(order)))
        counts = {}
        for row in plan:
            service = row['serviceId']
            pin = pins.get(service)
            name = '--'.join([service, row['journey'], 'android', row['variant'].lower()])
            if not pin:
                item = {'status': 'missing-pin'}
            else:
                pkg = pin['packageName']
                if pkg not in observations:
                    observations[pkg] = smoke(pin, row, api, summary['guest'], RUNTIME / ('readback-' + pkg))
                item = observations[pkg]
            qualified.save(WORK / (name + '.json'), dict(item, kind=summary['kind'], qualification=False, api=api, case=name))
            counts[item['status']] = counts.get(item['status'], 0) + 1
        summary.update(cases=len(plan), uniquePinnedApks=len(observations), caseResults=counts)
        status = 'recorded' if counts.get('offline-ui-observed') == len(plan) else 'recorded-with-refusals'
    except (ValueError, OSError, KeyError, TypeError, sp.SubprocessError):
        pass  # No tool output, UI trees, paths, keys, or environment in the receipt.
    qualified.save(WORK / 'lane.json', dict(summary, status=status))
    return 0 if status == 'recorded' else 1


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('34', '36'):
        sys.exit(2)
    sys.exit(main(int(sys.argv[1])))
