#!/usr/bin/env python3
"""Explicitly install pinned, v3-only boot/shutdown units. No timers, image updates or pruning."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

if not __debug__:
    raise RuntimeError('Optimized Python would disable supervision safety checks')

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / 'platform/build/install/p0-v3-platform'
ACCEPTANCE_DIST = ROOT / 'acceptance/build/install/p0-v3-acceptance'
BASE = Path('/mnt/media/p0-v3/runtime-deployments')
SUPERVISION = Path('/mnt/media/p0-v3/runtime-supervision')
SYSTEMD = Path('/etc/systemd/system')
SLUG = re.compile(r'[a-z][a-z0-9-]{0,39}')


def distribution(source, launcher='p0-v3-platform'):
    assert launcher in ('p0-v3-platform', 'p0-v3-acceptance')
    """Snapshot bytes once; identity binds both paths and installed modes, not timestamps."""
    assert source.is_dir() and source.resolve() == source.absolute(), 'Canonical distribution required'
    files = {}
    for path in sorted(source.rglob('*')):
        info = path.lstat()
        assert not stat.S_ISLNK(info.st_mode), 'Distribution symlink rejected'
        if stat.S_ISDIR(info.st_mode):
            assert path.relative_to(source).as_posix() in ('bin', 'lib'), 'Unexpected distribution directory'
            continue
        relative = path.relative_to(source).as_posix()
        assert stat.S_ISREG(info.st_mode) and re.fullmatch(r'(bin|lib)/[A-Za-z0-9_.-]+', relative)
        mode = 0o755 if relative == 'bin/' + launcher else 0o644
        files[relative] = (mode, path.read_bytes())
    assert 'bin/' + launcher in files and any(p.startswith('lib/') and p.endswith('.jar') for p in files)
    descriptor = json.dumps({p: {'mode': mode, 'sha256': hashlib.sha256(data).hexdigest()}
        for p, (mode, data) in files.items()}, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(descriptor).hexdigest(), files, descriptor


def same_root_file(path, content, mode):
    if not path.exists() and not path.is_symlink():
        return False
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == mode, 'Unsafe existing supervised file'
    assert path.read_bytes() == content, 'Existing supervised file differs; explicit replacement review required'
    return True


def call(args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=900, **kwargs)
    assert result.returncode == 0, 'Supervision command failed: ' + args[0] + '; existing state retained'
    return result.stdout


def root_directory(path, command=None):
    if not path.exists() and not path.is_symlink():
        (command or call)(['sudo', '-n', 'mkdir', '--mode=0755', '--', str(path)])
    info = path.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755, 'Unsafe supervision directory'


def install_file(source, destination, content, mode):
    if not same_root_file(destination, content, mode):
        call(['sudo', '-n', 'install', '-m', oct(mode)[2:], '-o', 'root', '-g', 'root', '-T', str(source), str(destination)])
    assert same_root_file(destination, content, mode)


def selected_root_command(receipt, ordinal, args, scope):
    """Existing one-use root command intent/actual-exit ACK, shared by bounded publishers."""
    name = 'command-' + format(ordinal, '04d')
    with os.fdopen(os.open(receipt / (name + '.intent.json'),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'ordinal': ordinal, 'effect': args[2],
            'scope': scope}, sort_keys=True).encode())
        out.flush(); os.fsync(out.fileno())
    try:
        result = subprocess.run(args, capture_output=True, timeout=900)
    except Exception:
        with os.fdopen(os.open(receipt / (name + '.uncertain.json'),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
            out.write(b'{"status":"UNKNOWN","replayForbidden":true}'); out.flush(); os.fsync(out.fileno())
        raise
    with os.fdopen(os.open(receipt / (name + '.ack.json'),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'ordinal': ordinal,
            'actualExit': result.returncode}, sort_keys=True).encode()); out.flush(); os.fsync(out.fileno())
    receipt_fd = os.open(receipt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(receipt_fd)
    finally: os.close(receipt_fd)
    assert result.returncode == 0, 'Controller copy command failed; preserve actual ACK'
    return result.stdout


def stage_controller_only(receipts=Path('/mnt/media/p0-v3/image-acquisition-receipts'),
                          supervision=SUPERVISION, kind='platform'):
    """Separate immutable controller trees only; no unit, enable or daemon-reload."""
    assert kind in ('platform', 'acceptance')
    launcher = 'p0-v3-' + kind
    digest, files, descriptor = distribution(DIST if kind == 'platform' else ACCEPTANCE_DIST, launcher)
    tree = 'releases' if kind == 'platform' else 'acceptance-releases'
    release = supervision / tree / digest
    assert receipts.is_dir() and receipts.stat().st_uid == os.getuid() and \
        stat.S_IMODE(receipts.stat().st_mode) == 0o700
    receipt = receipts / (('quadlet-controller-' if kind == 'platform' else 'acceptance-controller-') + digest[:16])
    assert not receipt.exists() and not receipt.is_symlink() and not release.exists() and not release.is_symlink(), \
        'Controller distribution already attempted; reconcile, do not replay'
    receipt.mkdir(mode=0o700)
    with os.fdopen(os.open(receipt / 'stage.intent.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as output:
        output.write(json.dumps({'schemaVersion': 1, 'controllerSha256': digest,
            'files': {name: hashlib.sha256(data).hexdigest() for name, (_, data) in files.items()},
            'scope': 'pinned-controller-only-no-units', 'kind': kind}, sort_keys=True, separators=(',', ':')).encode())
        output.flush(); os.fsync(output.fileno())
    receipt_fd = os.open(receipt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(receipt_fd)
    finally: os.close(receipt_fd)
    serial = 0
    def command(args):
        nonlocal serial
        serial += 1
        return selected_root_command(receipt, serial, args, kind + '-controller-copy-only')
    def make_root(path):
        root_directory(path, command)
    make_root(supervision)
    make_root(supervision / tree)
    make_root(release)
    make_root(release / 'bin')
    make_root(release / 'lib')
    root_copy = '''import hashlib, os, pathlib, stat, sys
source, target, expected, mode, tree, kind = sys.argv[1:]
assert kind in ('platform', 'acceptance')
launcher = 'p0-v3-' + kind
root = pathlib.Path('/mnt/media/p0-v3/runtime-supervision') / ('releases' if kind == 'platform' else 'acceptance-releases') / tree
path = pathlib.Path(target)
assert len(tree) == 64 and all(c in '0123456789abcdef' for c in tree)
assert path.is_absolute() and path == pathlib.Path(os.path.normpath(path)) and path.is_relative_to(root)
assert path.relative_to(root).as_posix() == 'controller.json' or (len(path.relative_to(root).parts) == 2 and path.relative_to(root).parts[0] in ('bin', 'lib'))
assert mode in ('644', '755') and (mode == '755') == (path.relative_to(root).as_posix() == 'bin/' + launcher)
for parent in (root.parent.parent, root.parent, root, path.parent):
    info = parent.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
assert not path.exists() and not path.is_symlink()
src = pathlib.Path(source); info = src.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == int(os.environ['SUDO_UID']) and stat.S_IMODE(info.st_mode) == 0o600
with src.open('rb') as inp:
    data = inp.read(268435457)
assert 0 < len(data) <= 268435456 and hashlib.sha256(data).hexdigest() == expected
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, int(mode, 8))
with os.fdopen(fd, 'wb') as out:
    os.fchmod(out.fileno(), int(mode, 8)); out.write(data); out.flush(); os.fsync(out.fileno())
dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try: os.fsync(dirfd)
finally: os.close(dirfd)
'''
    with tempfile.TemporaryDirectory(prefix='quadlet-controller-', dir=receipt) as staging_path:
        staging = Path(staging_path)
        for name, (mode, data) in list(files.items()) + [('controller.json', (0o644, descriptor))]:
            source = staging / name
            source.parent.mkdir(exist_ok=True)
            with os.fdopen(os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as output:
                output.write(data); output.flush(); os.fsync(output.fileno())
            command(['sudo', '-n', '/usr/bin/python3', '-I', '-c', root_copy, str(source),
                str(release / name), hashlib.sha256(data).hexdigest(), format(mode, 'o'), digest, kind])
            assert same_root_file(release / name, data, mode)
    assert set(p.relative_to(release).as_posix() for p in release.rglob('*') if p.is_file()) == set(files) | {'controller.json'}
    with os.fdopen(os.open(receipt / 'stage.result.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as output:
        output.write(json.dumps({'schemaVersion': 1, 'controllerSha256': digest, 'staged': True,
            'unitsInstalled': False, 'unitStarted': False, 'kind': kind}, sort_keys=True, separators=(',', ':')).encode())
        output.flush(); os.fsync(output.fileno())
    receipt_fd = os.open(receipt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(receipt_fd)
    finally: os.close(receipt_fd)
    print(json.dumps({'controllerTreeSha256': digest, 'unitsInstalled': False,
        'unitStarted': False, 'fullQualification': False}))


def publish_reviewed_metadata_selection(sha, receipts=Path('/mnt/media/p0-v3/image-acquisition-receipts')):
    """Only independently approved fixed original/metadata selections; never a GET."""
    assert re.fullmatch(r'[a-f0-9]{64}', sha)
    assert receipts.is_dir() and receipts.stat().st_uid == os.getuid() and \
        stat.S_IMODE(receipts.stat().st_mode) == 0o700
    source = receipts / ('selection-review-' + sha + '.json')
    info = source.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and \
        stat.S_IMODE(info.st_mode) == 0o600 and \
        (info.st_size == 87276 if sha == \
        '2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35' else \
        info.st_size == 87727 if sha == \
        '1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59' else \
        info.st_size == 1209220 if sha == \
        '01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4' else \
        1 <= info.st_size <= 65536)
    data = source.read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha
    selection = json.loads(data)
    chromium_measured = sha == 'd516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b'
    chromium_only = sha == 'cc1e140ea7fa8a23fec956f0c9f85a3adb31460476acdccca034593c1dcf143b'
    prelim14 = sha == 'cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd'
    prelim = sha == '312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d' or prelim14
    full = sha == '01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4'
    provider_only = sha == '162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3'
    qt_xcb_only = sha == '51578b5f5601845e06ca3f4f510e6a22db0681d1c0ab212d0f0eafb0e8c5d911'
    assert set(selection) == {'schemaVersion', 'purpose', 'sdkLicenseReviewed', 'sdkLicenseSha256',
        'assets', 'mode', 'contextFiles', 'preliminaryDebMembers', 'reviewedLicenseText',
        'derivedClosureSha256', 'jdkParentPinnedImage', 'jdkParentReference'}
    assert selection['schemaVersion'] == 1 and selection['purpose'] == 'OFFICIAL_QCLIENT_INPUTS' and \
        selection['mode'] in ('METADATA_OBSERVATION', 'DONETICK_APK_VERIFICATION',
            'VERIFIED_ORIGINALS', 'SIGNED_PROVIDER_ORIGINALS', 'SIGNED_QT_XCB_ORIGINALS') and \
        (full or selection['contextFiles'] == []) and (prelim or selection['preliminaryDebMembers'] == []) and \
        (full and selection['derivedClosureSha256']=='1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd' and \
            selection['jdkParentPinnedImage']=='docker.io/library/debian@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6' and \
            selection['jdkParentReference']=='docker.io/library/debian:trixie' or \
            not full and selection['derivedClosureSha256']=='' and selection['jdkParentPinnedImage']=='' and \
            selection['jdkParentReference']=='')
    if selection['mode'] == 'VERIFIED_ORIGINALS':
        licence = receipts / 'android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt'
        licence_info = licence.lstat()
        assert licence_info.st_uid == os.getuid() and licence_info.st_nlink == 1 and \
            stat.S_IMODE(licence_info.st_mode) == 0o600 and licence_info.st_size == 16962 and \
            selection['sdkLicenseReviewed'] is True and selection['sdkLicenseSha256'] == \
            '1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16' and \
            selection['reviewedLicenseText'].encode() == licence.read_bytes()
    else:
        assert selection['sdkLicenseReviewed'] is False and selection['sdkLicenseSha256'] == '' and \
            selection['reviewedLicenseText'] == ''
    def asset(id, url, category, digest='', size=0):
        return {'id': id, 'url': url, 'expectedSha256': digest, 'expectedBytes': size,
            'category': category, 'publishedSha1': '', 'reviewedMetadataSha256': '',
            'androidPackagePath': '', 'packageName': '', 'androidArchiveRoot': ''}
    donetick = asset('donetick-release',
        'https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74',
        'DONETICK_RELEASE_METADATA')
    batch = [asset(id, url, kind) for id, url, kind in (
        ('google-repository', 'https://dl.google.com/android/repository/repository2-3.xml', 'ANDROID_REPOSITORY_METADATA'),
        ('google-images', 'https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml', 'ANDROID_SYSTEM_IMAGE_METADATA'),
        ('temurin-jdk', 'https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux', 'JDK_UPSTREAM_METADATA'),
        ('seafile-inrelease', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/InRelease', 'SEAFILE_DEBIAN_INRELEASE'),
        ('seafile-sources', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/source/Sources.gz', 'SEAFILE_DEBIAN_SOURCES'),
        ('seafile-packages', 'https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/binary-amd64/Packages.gz', 'SEAFILE_DEBIAN_PACKAGES'))]
    chromium = asset('chromium-playwright-155-index',
        'https://raw.githubusercontent.com/microsoft/playwright/f992162f04ae0b0b5a0f4b6114b894215be98995/packages/playwright-core/browsers.json',
        'CHROMIUM_UPSTREAM_METADATA')
    apk = asset('donetick-apk',
        'https://github.com/donetick/donetick/releases/download/v0.1.74/app-release.apk',
        'DONETICK_APK', '05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920', 38951580)
    pinned = asset(donetick['id'], donetick['url'], donetick['category'],
        'ee943de3142027aa76e472ddf8b9c74fc71f9d687e71af1ef10ca64ec66a31a5', 15399)
    sdk = asset('google-build-tools-36',
        'https://dl.google.com/android/repository/build-tools_r36_linux.zip', 'ANDROID_SDK_ARCHIVE',
        '', 63737259)
    sdk.update(publishedSha1='b0b6376977657e8ad9b969bacf4093601da2c6fb',
        reviewedMetadataSha256='8db7cc1bd65bf8c9dffc3678a70d6dc98b02781a24d1ef0d31ecf111a55cc2d5',
        androidPackagePath='build-tools;36.0.0')
    google = asset('google-repository',batch[0]['url'],batch[0]['category'],
        '8db7cc1bd65bf8c9dffc3678a70d6dc98b02781a24d1ef0d31ecf111a55cc2d5',436016)
    sid = [asset('seafile-inrelease',batch[3]['url'],batch[3]['category'],
        '95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',215815),
        asset('seafile-sources',batch[4]['url'],batch[4]['category'],
        '32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',14778590),
        asset('seafile-packages',batch[5]['url'],batch[5]['category'],
        'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',14017282),
        asset('seafile-original-tar',
            'https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/s/seafile/seafile_9.0.15.orig.tar.gz',
            'SEAFILE_ORIGINAL_TAR', '7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf',770548)]
    sdk_full = sha == '6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f'
    combined = sha == '2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35'
    bridge = sha == '1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59'
    closure = sha == '5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725' or prelim or combined or bridge or full
    if chromium_measured:
        index=asset('chromium-playwright-155-index',chromium['url'],'CHROMIUM_UPSTREAM_METADATA',
            '6a346d802543e845c5e79715b99d58fc2bbf58f2a509dccc00f08b634dcb7894',1857)
        archive=asset('chromium-1187-official',
            'https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip',
            'CHROMIUM_ARCHIVE','395e829e88f9ff3fc108cc9a3db49907afd9f5860066e9678694b01a406ee979',182166967)
        archive['reviewedMetadataSha256']=index['expectedSha256']
        assert selection['assets']==[google,index,archive]
        observed=Path('/mnt/media/p0-v3/release-generations/qualification-client-browser-observations/qbo-64f81c83d127')
        original=observed/'chromium-linux.zip.original';info=original.lstat()
        ack=json.loads((observed/'transfer.ack.json').read_bytes())
        assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o600 and info.st_size==archive['expectedBytes'] and \
            hashlib.sha256(original.read_bytes()).hexdigest()==archive['expectedSha256'] and \
            ack['httpStatus']==200 and ack['actualBytes']==info.st_size and \
            ack['actualSha256']==archive['expectedSha256'] and ack['redirectCount']==1 and \
            ack['expectedPublisherSha256'] is None and ack['expectedPublisherBytes'] is None
        source=Path('/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-634ad0e205c3')
        assert hashlib.sha256((source/'chromium-playwright-155-index.original').read_bytes()).hexdigest()==index['expectedSha256'] and \
            json.loads((source/'chromium-playwright-155-index.ack.json').read_bytes())['httpStatus']==200
    if sdk_full:
        prior=receipts / 'selection-review-44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json'
        previous=prior.read_bytes()
        assert hashlib.sha256(previous).hexdigest()== \
            '44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417' and \
            selection['assets'][:10]==json.loads(previous)['assets'] and len(selection['assets'])==12 and \
            selection['assets'][10:]==[
                asset('temurin-jdk',batch[2]['url'],batch[2]['category'],
                    '4fb56b4449f965f47f443fd498a8f07c2a450140358d4aa2499787aa1d6fa564',1769),
                dict(asset('temurin-jdk-21',
                    'https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13_9.tar.gz',
                    'JDK21_ARCHIVE','d7f5d5cf865a2902b70ff549b97586a7d3f234e016f041ab447ea740c7d66d1c',207858352),
                    reviewedMetadataSha256='4fb56b4449f965f47f443fd498a8f07c2a450140358d4aa2499787aa1d6fa564')]
        for id,name,size,expected in (
            ('qca-918d6a7c1306','google-images',240650,'f46a7c36aba029eba520189f731901a95c8f423bc446d16c326bf351efd8855e'),
            ('qca-a1f38c9e06c5','temurin-jdk',1769,'4fb56b4449f965f47f443fd498a8f07c2a450140358d4aa2499787aa1d6fa564')):
            path=Path('/mnt/media/p0-v3/release-generations/qualification-client-acquisitions')/id/(name+'.original')
            info=path.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and \
                stat.S_IMODE(info.st_mode)==0o600 and info.st_size==size and \
                hashlib.sha256(path.read_bytes()).hexdigest()==expected
    if combined:
        prior_sha='5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725'
        previous=Path('/mnt/media/p0-v3/release-trust/qualification-client-selections')/(prior_sha+'.json')
        info=previous.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o644
        raw=previous.read_bytes()
        old_assets=json.loads(raw)['assets']
        assert hashlib.sha256(raw).hexdigest()==prior_sha and len(old_assets)==83 and \
            all(a in selection['assets'] for a in old_assets) and \
            len({a['id'] for a in selection['assets']})==166
        old_ids={a['id'] for a in old_assets}
        added=[a for a in selection['assets'] if a['id'] not in old_ids]
        assert len(selection['assets'])==166 and len(added)==83 and \
            len({a['packageName'] for a in added})==83 and \
            all(a['category']=='SEAFILE_DEBIAN_BINARY_PACKAGE' for a in added) and \
            sum(a['expectedBytes'] for a in added)==65404460
    if bridge:
        prior_sha='2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35'
        previous=Path('/mnt/media/p0-v3/release-trust/qualification-client-selections')/(prior_sha+'.json')
        info=previous.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o644 and info.st_size==87276
        raw=previous.read_bytes();old_assets=json.loads(raw)['assets']
        assert hashlib.sha256(raw).hexdigest()==prior_sha and len(old_assets)==166 and \
            len(selection['assets'])==167 and all(a in selection['assets'] for a in old_assets) and \
            len({a['id'] for a in selection['assets']})==167
        added=[a for a in selection['assets'] if a['id'] not in {v['id'] for v in old_assets}]
        assert added==[dict(asset('deb-libatk-bridge2.0-0t64',
            'https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/a/at-spi2-core/libatk-bridge2.0-0t64_2.57.1-1_amd64.deb',
            'SEAFILE_DEBIAN_BINARY_PACKAGE',
            '0a7461e794ce0c5971f3481de4fbc14cd85e452a76e29140e54375c9018fc48a',68848),
            packageName='libatk-bridge2.0-0t64')]
    if full:
        prior_sha='1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59'
        prior=Path('/mnt/media/p0-v3/release-trust/qualification-client-selections')/(prior_sha+'.json')
        assert same_root_file(prior,(receipts/('selection-review-'+prior_sha+'.json')).read_bytes(),0o644)
        assert len(selection['assets'])==180 and selection['assets'][:167]==json.loads(prior.read_bytes())['assets']
        rows=selection['contextFiles'];paths=[row['imagePath'] for row in rows]
        assert len(rows)==3071 and len(set(paths))==3071 and all(p.startswith('/') and \
            not any(part in ('','.','..') for part in p[1:].split('/')) for p in paths) and \
            len([r for r in rows if r['archiveFormat']=='LOCAL_VERIFIED'])==17 and \
            len([r for r in rows if r['archiveFormat']=='AVD_GENERATED' and r['installedBytes']==0 and \
                r['installedSha256']==''])==8 and \
            len([a for a in selection['assets'] if a['category']=='SEAFILE_DEBIAN_BINARY_PACKAGE'])==162
        review=receipts/'combined-derived-context-review-4bcf2ad814db36020642bb6d8736d0aa4182801795d261eaadd4a00555a4c012.json'
        assert hashlib.sha256(review.read_bytes()).hexdigest()=='4bcf2ad814db36020642bb6d8736d0aa4182801795d261eaadd4a00555a4c012'
        ack=receipts/'seafile-derived-publish-1082c65d41b3a782/command-0001.ack.json'
        assert json.loads(ack.read_bytes())['actualExit']==0
    if prelim:
        prior_sha=('312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d'
            if prelim14 else '5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725')
        previous=Path('/mnt/media/p0-v3/release-trust/qualification-client-selections')/(prior_sha+'.json')
        info=previous.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o644
        prior=previous.read_bytes()
        assert hashlib.sha256(prior).hexdigest()==prior_sha
        old=json.loads(prior)
        assert {k:v for k,v in selection.items() if k!='preliminaryDebMembers'}== \
            {k:v for k,v in old.items() if k!='preliminaryDebMembers'}
        if prelim14:
            old_rows=old['preliminaryDebMembers'];new_rows=selection['preliminaryDebMembers']
            added=[r for r in new_rows if r not in old_rows]
            assert len(old_rows)==8 and len(new_rows)==14 and all(r in new_rows for r in old_rows) and \
                len(added)==6 and set(r['relativeFile'] for r in added)=={
                    'python/pysearpc/'+name+'.py' for name in
                    ('common','server','transport','named_pipe','utils','errors')} and \
                all(r['packageName']=='python3-searpc' and r['installedMode']==384 for r in added)
        else:
            assert len(selection['preliminaryDebMembers'])==8 and old['preliminaryDebMembers']==[]
    if provider_only:
        approved=receipts/'UNREVIEWED-image-only-x11-signed-sid-batch-8b7f5d31b83b75bd2077d76c3beb852c30ff57917e9698f7fa0a8ab6dd8badde.json'
        info=approved.lstat()
        raw=approved.read_bytes()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o600 and hashlib.sha256(raw).hexdigest()== \
            '8b7f5d31b83b75bd2077d76c3beb852c30ff57917e9698f7fa0a8ab6dd8badde'
        reviewed=json.loads(raw)
        assert reviewed['proposedRecipeSha256']=='2fa0756a6f7f25425267ddf40d6d8c71b03708665b0783c5e5a636a4c6db1854'
        expected=[]
        for row in reviewed['newSignedOriginalsToReview']:
            a=asset('deb-'+row['Package'],row['archiveUrl'],
                'SEAFILE_DEBIAN_BINARY_PACKAGE',row['SHA256'],int(row['Size']))
            a['packageName']=row['Package'];expected.append(a)
        assert selection['mode']=='SIGNED_PROVIDER_ORIGINALS' and selection['assets']==sorted(expected,key=lambda a:a['id']) and len(expected)==5
        old=Path('/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-7348cf25a429')
        assert hashlib.sha256((old/'selection.json').read_bytes()).hexdigest()== \
            '01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4' and \
            hashlib.sha256((old/'seafile-packages.original').read_bytes()).hexdigest()== \
            'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209'
    if qt_xcb_only:
        approved=receipts/'one-batch-retained-elf-absent-provider-analysis-e7ffc869b8df549e55351dedf55d7043e5bcb3daf806b01c3736c66cf2911024.json'
        info=approved.lstat();review_raw=approved.read_bytes()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o600 and hashlib.sha256(review_raw).hexdigest()== \
            'e7ffc869b8df549e55351dedf55d7043e5bcb3daf806b01c3736c66cf2911024'
        reviewed=json.loads(review_raw);rows=reviewed['additionalSignedSidCandidateMetadataNotApprovedOrGET']
        assert set(rows)=={'libice6','libsm6'} and reviewed['signedSid20250813SourcePackagesSha256']== \
            'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209'
        expected=[]
        for name,row in rows.items():
            a=asset('deb-'+name,'https://snapshot.debian.org/archive/debian/20250813T120000Z/'+row['Filename'],
                'SEAFILE_DEBIAN_BINARY_PACKAGE',row['SHA256'],int(row['Size']))
            a['packageName']=name;expected.append(a)
        assert selection['mode']=='SIGNED_QT_XCB_ORIGINALS' and len(expected)==2 and \
            selection['assets']==sorted(expected,key=lambda a:a['id'])
        old=Path('/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-971aeb533cdc')
        prior=old/'selection.json';original=old/'acquisition.result.json'
        assert hashlib.sha256(prior.read_bytes()).hexdigest()== \
            '162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3' and \
            json.loads(original.read_bytes())['selectedSha256']==hashlib.sha256(prior.read_bytes()).hexdigest()
    assert (provider_only or qt_xcb_only or selection['mode'] == 'METADATA_OBSERVATION' and (selection['assets'] in ([donetick], batch) or
        chromium_only and selection['assets']==[chromium]) or
        selection['mode'] == 'DONETICK_APK_VERIFICATION' and selection['assets'] == [pinned, apk] or
        selection['mode'] == 'VERIFIED_ORIGINALS' and (selection['assets'] in ([google, sdk], [google, sdk]+sid) or
            (combined and len(selection['assets'])==166 or bridge and len(selection['assets'])==167 or full and len(selection['assets'])==180) and selection['assets'][:1]==[google] or
            closure and not combined and len(selection['assets'])==83 and selection['assets'][:1]==[google] and
            selection['assets'][1:]==[sid[0],sid[1],sid[3],sid[2]]+selection['assets'][5:] and
            len([a for a in selection['assets'][5:] if a.get('category')=='SEAFILE_DEBIAN_BINARY_PACKAGE'])==78 or
            sdk_full and len(selection['assets'])==12 or chromium_measured and len(selection['assets'])==3))
    if closure:
        historical=Path('/mnt/media/p0-v3/release-trust/seafile-historical-sid-20250813.json')
        assert same_root_file(historical, (receipts / ('historical-sid-review-'+
            'f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083.json')).read_bytes(), 0o644)
        original=Path('/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-f74c4f2dd11c/seafile-packages.original')
        info=original.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and \
            stat.S_IMODE(info.st_mode)==0o600 and info.st_size==14017282 and \
            hashlib.sha256(original.read_bytes()).hexdigest()==sid[2]['expectedSha256']
    # The root copy independently reopens the retained official metadata ORIGINAL
    # before accepting an APK selection; the Kotlin GET binds it again before APK HTTP.
    digest, files, descriptor = distribution(DIST)
    release = SUPERVISION / 'releases' / digest
    assert same_root_file(release / 'controller.json', descriptor, 0o644)
    for relative, (mode, content) in files.items():
        assert same_root_file(release / relative, content, mode)
    receipt = receipts / ('selection-publish-' + sha[:16])
    assert not receipt.exists() and not receipt.is_symlink()
    receipt.mkdir(mode=0o700)
    with os.fdopen(os.open(receipt / 'stage.intent.json',
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'selectionSha256': sha,
            'source': str(source), 'scope': 'reviewed-fixed-selection-copy-no-get',
            'mode': selection['mode']},
            sort_keys=True).encode()); out.flush(); os.fsync(out.fileno())
    root_publish = '''import hashlib, json, os, pathlib, stat, sys
sha, expected_uid = sys.argv[1:]
assert len(sha)==64 and all(c in '0123456789abcdef' for c in sha)
base=pathlib.Path('/mnt/media/p0-v3')
source=base/'image-acquisition-receipts'/('selection-review-'+sha+'.json')
info=source.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==int(expected_uid) and stat.S_IMODE(info.st_mode)==0o600
assert source.parent.stat().st_uid==int(expected_uid) and stat.S_IMODE(source.parent.stat().st_mode)==0o700
raw=source.read_bytes()
assert (len(raw)==87276 if sha=='2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35' else len(raw)==87727 if sha=='1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59' else len(raw)==1209220 if sha=='01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4' else 1<=len(raw)<=65536) and hashlib.sha256(raw).hexdigest()==sha
selection=json.loads(raw)
chromium_measured=sha=='d516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b'
chromium_only=sha=='cc1e140ea7fa8a23fec956f0c9f85a3adb31460476acdccca034593c1dcf143b'
prelim14=sha=='cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd'
prelim=sha=='312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d' or prelim14
full=sha=='01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4'
provider_only=sha=='162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3'
qt_xcb_only=sha=='51578b5f5601845e06ca3f4f510e6a22db0681d1c0ab212d0f0eafb0e8c5d911'
assert set(selection)=={'schemaVersion','purpose','sdkLicenseReviewed','sdkLicenseSha256','assets','mode','contextFiles','preliminaryDebMembers','reviewedLicenseText','derivedClosureSha256','jdkParentPinnedImage','jdkParentReference'}
assert selection['schemaVersion']==1 and selection['purpose']=='OFFICIAL_QCLIENT_INPUTS' and selection['mode'] in ('METADATA_OBSERVATION','DONETICK_APK_VERIFICATION','VERIFIED_ORIGINALS','SIGNED_PROVIDER_ORIGINALS','SIGNED_QT_XCB_ORIGINALS')
assert (full or selection['contextFiles']==[]) and (prelim or selection['preliminaryDebMembers']==[]) and (full and selection['derivedClosureSha256']=='1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd' and selection['jdkParentPinnedImage']=='docker.io/library/debian@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6' and selection['jdkParentReference']=='docker.io/library/debian:trixie' or not full and selection['derivedClosureSha256']=='' and selection['jdkParentPinnedImage']=='' and selection['jdkParentReference']=='')
if selection['mode']=='VERIFIED_ORIGINALS':
    licence=base/'image-acquisition-receipts/android-sdk-license-observed-1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16.txt'
    info=licence.lstat()
    assert info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==16962
    assert selection['sdkLicenseReviewed'] is True and selection['sdkLicenseSha256']=='1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16' and selection['reviewedLicenseText'].encode()==licence.read_bytes()
else:
    assert selection['sdkLicenseReviewed'] is False and selection['sdkLicenseSha256']=='' and selection['reviewedLicenseText']==''
def asset(id,url,kind,digest='',size=0):
    return {'id':id,'url':url,'expectedSha256':digest,'expectedBytes':size,'category':kind,'publishedSha1':'','reviewedMetadataSha256':'','androidPackagePath':'','packageName':'','androidArchiveRoot':''}
donetick=asset('donetick-release','https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74','DONETICK_RELEASE_METADATA')
batch=[asset(id,url,kind) for id,url,kind in (
    ('google-repository','https://dl.google.com/android/repository/repository2-3.xml','ANDROID_REPOSITORY_METADATA'),
    ('google-images','https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml','ANDROID_SYSTEM_IMAGE_METADATA'),
    ('temurin-jdk','https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux','JDK_UPSTREAM_METADATA'),
    ('seafile-inrelease','https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/InRelease','SEAFILE_DEBIAN_INRELEASE'),
    ('seafile-sources','https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/source/Sources.gz','SEAFILE_DEBIAN_SOURCES'),
    ('seafile-packages','https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/binary-amd64/Packages.gz','SEAFILE_DEBIAN_PACKAGES'))]
pinned=asset(donetick['id'],donetick['url'],donetick['category'],'ee943de3142027aa76e472ddf8b9c74fc71f9d687e71af1ef10ca64ec66a31a5',15399)
chromium=asset('chromium-playwright-155-index','https://raw.githubusercontent.com/microsoft/playwright/f992162f04ae0b0b5a0f4b6114b894215be98995/packages/playwright-core/browsers.json','CHROMIUM_UPSTREAM_METADATA')
apk=asset('donetick-apk','https://github.com/donetick/donetick/releases/download/v0.1.74/app-release.apk','DONETICK_APK','05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920',38951580)
sdk=asset('google-build-tools-36','https://dl.google.com/android/repository/build-tools_r36_linux.zip','ANDROID_SDK_ARCHIVE','',63737259)
sdk.update(publishedSha1='b0b6376977657e8ad9b969bacf4093601da2c6fb',reviewedMetadataSha256='8db7cc1bd65bf8c9dffc3678a70d6dc98b02781a24d1ef0d31ecf111a55cc2d5',androidPackagePath='build-tools;36.0.0')
google=asset('google-repository',batch[0]['url'],batch[0]['category'],'8db7cc1bd65bf8c9dffc3678a70d6dc98b02781a24d1ef0d31ecf111a55cc2d5',436016)
sid=[asset('seafile-inrelease',batch[3]['url'],batch[3]['category'],'95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',215815),
asset('seafile-sources',batch[4]['url'],batch[4]['category'],'32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',14778590),
asset('seafile-packages',batch[5]['url'],batch[5]['category'],'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',14017282),
asset('seafile-original-tar','https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/s/seafile/seafile_9.0.15.orig.tar.gz','SEAFILE_ORIGINAL_TAR','7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf',770548)]
sdk_full=sha=='6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f'
combined=sha=='2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35'
bridge=sha=='1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59'
closure=sha=='5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725' or prelim or combined or bridge or full
if chromium_measured:
    index=asset('chromium-playwright-155-index',chromium['url'],'CHROMIUM_UPSTREAM_METADATA','6a346d802543e845c5e79715b99d58fc2bbf58f2a509dccc00f08b634dcb7894',1857)
    archive=asset('chromium-1187-official','https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip','CHROMIUM_ARCHIVE','395e829e88f9ff3fc108cc9a3db49907afd9f5860066e9678694b01a406ee979',182166967)
    archive['reviewedMetadataSha256']=index['expectedSha256']
    assert selection['assets']==[google,index,archive]
    observed=base/'release-generations/qualification-client-browser-observations/qbo-64f81c83d127'
    original=observed/'chromium-linux.zip.original';info=original.lstat();ack=json.loads((observed/'transfer.ack.json').read_bytes())
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==archive['expectedBytes'] and hashlib.sha256(original.read_bytes()).hexdigest()==archive['expectedSha256'] and ack['httpStatus']==200 and ack['actualBytes']==info.st_size and ack['actualSha256']==archive['expectedSha256'] and ack['redirectCount']==1 and ack['expectedPublisherSha256'] is None and ack['expectedPublisherBytes'] is None
    metadata=base/'release-generations/qualification-client-acquisitions/qca-634ad0e205c3'
    assert hashlib.sha256((metadata/'chromium-playwright-155-index.original').read_bytes()).hexdigest()==index['expectedSha256'] and json.loads((metadata/'chromium-playwright-155-index.ack.json').read_bytes())['httpStatus']==200
if sdk_full:
    prior=base/'image-acquisition-receipts/selection-review-44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json'
    info=prior.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
    previous=prior.read_bytes()
    assert hashlib.sha256(previous).hexdigest()=='44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417' and selection['assets'][:10]==json.loads(previous)['assets'] and len(selection['assets'])==12
    jdk_index=asset('temurin-jdk',batch[2]['url'],batch[2]['category'],'4fb56b4449f965f47f443fd498a8f07c2a450140358d4aa2499787aa1d6fa564',1769)
    jdk=asset('temurin-jdk-21','https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13_9.tar.gz','JDK21_ARCHIVE','d7f5d5cf865a2902b70ff549b97586a7d3f234e016f041ab447ea740c7d66d1c',207858352)
    jdk['reviewedMetadataSha256']=jdk_index['expectedSha256']
    assert selection['assets'][10:]==[jdk_index,jdk]
    for id,name,size,expected in (
        ('qca-918d6a7c1306','google-images',240650,'f46a7c36aba029eba520189f731901a95c8f423bc446d16c326bf351efd8855e'),
        ('qca-a1f38c9e06c5','temurin-jdk',1769,jdk_index['expectedSha256'])):
        original=base/'release-generations/qualification-client-acquisitions'/id/(name+'.original')
        info=original.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==size and hashlib.sha256(original.read_bytes()).hexdigest()==expected
if combined:
    prior_sha='5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725'
    previous=base/'release-trust/qualification-client-selections'/(prior_sha+'.json')
    info=previous.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644
    old=previous.read_bytes()
    old_assets=json.loads(old)['assets']
    assert hashlib.sha256(old).hexdigest()==prior_sha and len(old_assets)==83 and all(a in selection['assets'] for a in old_assets) and len({a['id'] for a in selection['assets']})==166
    old_ids={a['id'] for a in old_assets}
    added=[a for a in selection['assets'] if a['id'] not in old_ids]
    assert len(selection['assets'])==166 and len(added)==83 and len({a['packageName'] for a in added})==83 and all(a['category']=='SEAFILE_DEBIAN_BINARY_PACKAGE' for a in added) and sum(a['expectedBytes'] for a in added)==65404460
if bridge:
    prior_sha='2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35'
    previous=base/'release-trust/qualification-client-selections'/(prior_sha+'.json')
    info=previous.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644 and info.st_size==87276
    old=previous.read_bytes();old_assets=json.loads(old)['assets']
    assert hashlib.sha256(old).hexdigest()==prior_sha and len(old_assets)==166 and len(selection['assets'])==167 and all(a in selection['assets'] for a in old_assets) and len({a['id'] for a in selection['assets']})==167
    added=[a for a in selection['assets'] if a['id'] not in {v['id'] for v in old_assets}]
    assert added==[dict(asset('deb-libatk-bridge2.0-0t64','https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/a/at-spi2-core/libatk-bridge2.0-0t64_2.57.1-1_amd64.deb','SEAFILE_DEBIAN_BINARY_PACKAGE','0a7461e794ce0c5971f3481de4fbc14cd85e452a76e29140e54375c9018fc48a',68848),packageName='libatk-bridge2.0-0t64')]
if full:
    prior_sha='1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59'
    prior=base/'release-trust/qualification-client-selections'/(prior_sha+'.json')
    info=prior.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644
    old=prior.read_bytes()
    assert hashlib.sha256(old).hexdigest()==prior_sha and len(selection['assets'])==180 and selection['assets'][:167]==json.loads(old)['assets']
    rows=selection['contextFiles'];paths=[row['imagePath'] for row in rows]
    assert len(rows)==3071 and len(set(paths))==3071 and all(p.startswith('/') and not any(part in ('','.','..') for part in p[1:].split('/')) for p in paths) and len([r for r in rows if r['archiveFormat']=='LOCAL_VERIFIED'])==17 and len([r for r in rows if r['archiveFormat']=='AVD_GENERATED' and r['installedBytes']==0 and r['installedSha256']==''])==8 and len([a for a in selection['assets'] if a['category']=='SEAFILE_DEBIAN_BINARY_PACKAGE'])==162
    review=base/'image-acquisition-receipts/combined-derived-context-review-4bcf2ad814db36020642bb6d8736d0aa4182801795d261eaadd4a00555a4c012.json'
    info=review.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and hashlib.sha256(review.read_bytes()).hexdigest()=='4bcf2ad814db36020642bb6d8736d0aa4182801795d261eaadd4a00555a4c012'
    ack=base/'image-acquisition-receipts/seafile-derived-publish-1082c65d41b3a782/command-0001.ack.json'
    assert json.loads(ack.read_bytes())['actualExit']==0
    derived=base/'release-trust/seafile-derived-closures/1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd'
    assert derived.is_dir() and derived.stat().st_uid==0 and stat.S_IMODE(derived.stat().st_mode)==0o700 and hashlib.sha256((derived/'signed-producer-closure.json').read_bytes()).hexdigest()==selection['derivedClosureSha256']
if prelim:
    prior_sha='312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d' if prelim14 else '5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725'
    prior=base/'release-trust/qualification-client-selections'/(prior_sha+'.json')
    info=prior.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644
    previous=prior.read_bytes()
    assert hashlib.sha256(previous).hexdigest()==prior_sha
    old=json.loads(previous)
    assert {k:v for k,v in selection.items() if k!='preliminaryDebMembers'}=={k:v for k,v in old.items() if k!='preliminaryDebMembers'}
    if prelim14:
        old_rows=old['preliminaryDebMembers'];new_rows=selection['preliminaryDebMembers']
        added=[r for r in new_rows if r not in old_rows]
        assert len(old_rows)==8 and len(new_rows)==14 and all(r in new_rows for r in old_rows) and len(added)==6 and set(r['relativeFile'] for r in added)=={'python/pysearpc/'+name+'.py' for name in ('common','server','transport','named_pipe','utils','errors')} and all(r['packageName']=='python3-searpc' and r['installedMode']==384 for r in added)
    else:
        assert len(selection['preliminaryDebMembers'])==8 and old['preliminaryDebMembers']==[]
if provider_only:
    approved=base/'image-acquisition-receipts/UNREVIEWED-image-only-x11-signed-sid-batch-8b7f5d31b83b75bd2077d76c3beb852c30ff57917e9698f7fa0a8ab6dd8badde.json'
    info=approved.lstat();review_raw=approved.read_bytes()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and hashlib.sha256(review_raw).hexdigest()=='8b7f5d31b83b75bd2077d76c3beb852c30ff57917e9698f7fa0a8ab6dd8badde'
    reviewed=json.loads(review_raw)
    assert reviewed['proposedRecipeSha256']=='2fa0756a6f7f25425267ddf40d6d8c71b03708665b0783c5e5a636a4c6db1854'
    expected=[]
    for row in reviewed['newSignedOriginalsToReview']:
        a=asset('deb-'+row['Package'],row['archiveUrl'],'SEAFILE_DEBIAN_BINARY_PACKAGE',row['SHA256'],int(row['Size']))
        a['packageName']=row['Package'];expected.append(a)
    assert selection['mode']=='SIGNED_PROVIDER_ORIGINALS' and selection['assets']==sorted(expected,key=lambda a:a['id']) and len(expected)==5
    old=base/'release-generations/qualification-client-acquisitions/qca-7348cf25a429'
    assert hashlib.sha256((old/'selection.json').read_bytes()).hexdigest()=='01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4' and hashlib.sha256((old/'seafile-packages.original').read_bytes()).hexdigest()=='c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209'
if qt_xcb_only:
    approved=base/'image-acquisition-receipts/one-batch-retained-elf-absent-provider-analysis-e7ffc869b8df549e55351dedf55d7043e5bcb3daf806b01c3736c66cf2911024.json'
    info=approved.lstat();review_raw=approved.read_bytes()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and hashlib.sha256(review_raw).hexdigest()=='e7ffc869b8df549e55351dedf55d7043e5bcb3daf806b01c3736c66cf2911024'
    reviewed=json.loads(review_raw);rows=reviewed['additionalSignedSidCandidateMetadataNotApprovedOrGET']
    assert set(rows)=={'libice6','libsm6'} and reviewed['signedSid20250813SourcePackagesSha256']=='c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209'
    expected=[]
    for name,row in rows.items():
        a=asset('deb-'+name,'https://snapshot.debian.org/archive/debian/20250813T120000Z/'+row['Filename'],'SEAFILE_DEBIAN_BINARY_PACKAGE',row['SHA256'],int(row['Size']))
        a['packageName']=name;expected.append(a)
    assert selection['mode']=='SIGNED_QT_XCB_ORIGINALS' and len(expected)==2 and selection['assets']==sorted(expected,key=lambda a:a['id'])
    old=base/'release-generations/qualification-client-acquisitions/qca-971aeb533cdc'
    prior=old/'selection.json';original=old/'acquisition.result.json'
    assert hashlib.sha256(prior.read_bytes()).hexdigest()=='162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3' and json.loads(original.read_bytes())['selectedSha256']==hashlib.sha256(prior.read_bytes()).hexdigest()
assert (provider_only or qt_xcb_only or selection['mode']=='METADATA_OBSERVATION' and (selection['assets'] in ([donetick],batch) or chromium_only and selection['assets']==[chromium]) or selection['mode']=='DONETICK_APK_VERIFICATION' and selection['assets']==[pinned,apk] or selection['mode']=='VERIFIED_ORIGINALS' and (selection['assets'] in ([google,sdk],[google,sdk]+sid) or (combined and len(selection['assets'])==166 or bridge and len(selection['assets'])==167 or full and len(selection['assets'])==180) and selection['assets'][:1]==[google] or closure and not combined and not bridge and not full and len(selection['assets'])==83 and selection['assets'][:1]==[google] and selection['assets'][1:5]==[sid[0],sid[1],sid[3],sid[2]] and len([a for a in selection['assets'][5:] if a.get('category')=='SEAFILE_DEBIAN_BINARY_PACKAGE'])==78 or sdk_full and len(selection['assets'])==12 or chromium_measured and len(selection['assets'])==3))
if closure:
    historical=base/'release-trust/seafile-historical-sid-20250813.json'
    info=historical.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644 and hashlib.sha256(historical.read_bytes()).hexdigest()=='f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083'
    packages=base/'release-generations/qualification-client-acquisitions/qca-f74c4f2dd11c/seafile-packages.original'
    info=packages.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==14017282 and hashlib.sha256(packages.read_bytes()).hexdigest()==sid[2]['expectedSha256']
if selection['mode']=='VERIFIED_ORIGINALS':
    original=base/'release-generations/qualification-client-acquisitions/qca-7f17d57210f2/google-repository.original'
    info=original.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==436016 and hashlib.sha256(original.read_bytes()).hexdigest()==google['expectedSha256']
if selection['mode']=='DONETICK_APK_VERIFICATION':
    original=base/'release-generations/qualification-client-acquisitions/qca-819a7f5e9f6a/donetick-release.original'
    info=original.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(expected_uid) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==15399 and hashlib.sha256(original.read_bytes()).hexdigest()==pinned['expectedSha256']
def ensure_directory(path,owner):
    if not path.exists() and not path.is_symlink():
        os.mkdir(path,0o700)
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fchmod(fd,0o755);os.fsync(fd)
        finally:os.close(fd)
    info=path.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid==owner and stat.S_IMODE(info.st_mode)==0o755
    assert path.resolve()==path
parent=base/'release-trust'; folder=parent/'qualification-client-selections'
for path in (parent,folder):ensure_directory(path,0)
out=folder/(sha+'.json')
assert not out.exists() and not out.is_symlink()
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
with os.fdopen(fd,'wb') as stream:
    os.fchmod(stream.fileno(),0o644);stream.write(raw);stream.flush();os.fsync(stream.fileno())
for path in (folder,parent):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
'''
    selected_root_command(receipt, 1, ['sudo', '-n', '/usr/bin/python3', '-I', '-c', root_publish,
        sha, str(os.getuid())], 'reviewed-fixed-selection-copy-no-get')
    # Read-only root readback is separate from the actual command ACK.
    destination = Path('/mnt/media/p0-v3/release-trust/qualification-client-selections') / (sha + '.json')
    assert same_root_file(destination, data, 0o644)
    with os.fdopen(os.open(receipt / 'stage.result.json',
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'selectionSha256': sha,
            'published': True, 'httpAttempted': False,
            'sdkLicenseReviewed': selection['sdkLicenseReviewed']},
            sort_keys=True).encode()); out.flush(); os.fsync(out.fileno())
    print(json.dumps({'selectionSha256': sha, 'mode': selection['mode'],
        'httpAttempted': False, 'sdkLicenseReviewed': selection['sdkLicenseReviewed']}))


def publish_reviewed_seafile_key(sha, receipts=Path('/mnt/media/p0-v3/image-acquisition-receipts')):
    """Only the independently reviewed FIRST_PARTY_LOCAL Seafile public key hash."""
    expected='a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d'
    assert sha==expected and re.fullmatch(r'[a-f0-9]{64}',sha)
    root=Path('/mnt/media/p0-v3/release-generations/qualification-client-signer-preparations/seafile-first-party-local-7bf15acc69d95d35')
    scope=root/'scope.json';pem=root/'seafile-first-party-local.public.pem'
    info=root.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700
    for path in (scope,pem,root/'seafile-first-party-local.private.pem'):
        info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
    body=json.loads(scope.read_bytes());key=pem.read_bytes()
    assert len(key)==113 and hashlib.sha256(key).hexdigest()==sha and body=={
        'schemaVersion':1,'scope':'FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY',
        'publicPemSha256':sha,'publicPemBytes':113,
        'preparedKeyPath':str(root/'seafile-first-party-local.private.pem'),
        'publicKeyPath':str(pem),'reviewed':False,'enrolled':False,'signedClosure':False,
        'notVendorIdentity':True,'notSourceToBinaryReproducibility':True}
    for number in ('0001','0002'):
        ack=json.loads((root/('command-'+number+'.ack.json')).read_bytes())
        assert ack['actualExit']==0 and not (root/('command-'+number+'.uncertain.json')).exists()
    digest,files,descriptor=distribution(DIST)
    release=SUPERVISION/'releases'/digest
    assert same_root_file(release/'controller.json',descriptor,0o644)
    assert all(same_root_file(release/name,content,mode) for name,(mode,content) in files.items())
    receipt=receipts/('seafile-key-enroll-'+sha[:16])
    assert not receipt.exists() and not receipt.is_symlink()
    receipt.mkdir(mode=0o700)
    with os.fdopen(os.open(receipt/'stage.intent.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600),'wb') as out:
        out.write(json.dumps({'schemaVersion':1,'publicPemSha256':sha,
            'scope':'FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY','noSigning':True,
            'notVendorIdentity':True},sort_keys=True).encode());out.flush();os.fsync(out.fileno())
    root_copy='''import hashlib,json,os,pathlib,stat,sys
sha,owner=sys.argv[1:]
assert sha=='a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d'
base=pathlib.Path('/mnt/media/p0-v3')
source=base/'release-generations/qualification-client-signer-preparations/seafile-first-party-local-7bf15acc69d95d35'
info=source.lstat();assert stat.S_ISDIR(info.st_mode) and info.st_uid==int(owner) and stat.S_IMODE(info.st_mode)==0o700
private=source/'seafile-first-party-local.private.pem';public=source/'seafile-first-party-local.public.pem';scope=source/'scope.json'
for path in (private,public,scope):
    info=path.lstat();assert stat.S_ISREG(info.st_mode) and info.st_uid==int(owner) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
raw=public.read_bytes();assert len(raw)==113 and hashlib.sha256(raw).hexdigest()==sha
body=json.loads(scope.read_bytes())
assert body=={'schemaVersion':1,'scope':'FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY','publicPemSha256':sha,'publicPemBytes':113,'preparedKeyPath':str(private),'publicKeyPath':str(public),'reviewed':False,'enrolled':False,'signedClosure':False,'notVendorIdentity':True,'notSourceToBinaryReproducibility':True}
for n in ('0001','0002'):
    assert json.loads((source/('command-'+n+'.ack.json')).read_bytes())['actualExit']==0 and not (source/('command-'+n+'.uncertain.json')).exists()
parent=base/'release-trust';info=parent.lstat();assert stat.S_ISDIR(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o755 and parent.resolve()==parent
out=parent/'seafile-reviewed-producer-key.sha256';assert not out.exists() and not out.is_symlink()
fd=os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
with os.fdopen(fd,'wb') as stream:
    os.fchmod(stream.fileno(),0o644);stream.write((sha+'\\n').encode());stream.flush();os.fsync(stream.fileno())
fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:os.fsync(fd)
finally:os.close(fd)
'''
    selected_root_command(receipt,1,['sudo','-n','/usr/bin/python3','-I','-c',root_copy,
        sha,str(os.getuid())],'first-party-local-seafile-v9.0.15-public-key-only')
    destination=Path('/mnt/media/p0-v3/release-trust/seafile-reviewed-producer-key.sha256')
    assert same_root_file(destination,(sha+'\n').encode(),0o644)
    with os.fdopen(os.open(receipt/'stage.result.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600),'wb') as out:
        out.write(json.dumps({'schemaVersion':1,'publicPemSha256':sha,'enrolled':True,
            'scope':'FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY','signedClosure':False,
            'notVendorIdentity':True},sort_keys=True).encode());out.flush();os.fsync(out.fileno())
    print(json.dumps({'publicPemSha256':sha,'enrolled':True,'signedClosure':False,
        'notVendorIdentity':True}))


def publish_reviewed_historical_sid(sha, receipts=Path('/mnt/media/p0-v3/image-acquisition-receipts')):
    """Exact independently reviewed expired sid exception; never changes global freshness."""
    assert re.fullmatch(r'[a-f0-9]{64}', sha)
    assert receipts.is_dir() and receipts.stat().st_uid == os.getuid() and \
        stat.S_IMODE(receipts.stat().st_mode) == 0o700
    source = receipts / ('historical-sid-review-' + sha + '.json')
    info = source.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and \
        stat.S_IMODE(info.st_mode) == 0o600 and info.st_size in range(1, 4097)
    data = source.read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha
    expected = {'schemaVersion': 1, 'scope': 'EXACT_HISTORICAL_SID_20250813_EXPIRED_REVIEW',
        'signedInReleaseSha256': '95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',
        'signedSourceIndexSha256': '32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',
        'signedPackagesGzSha256': 'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',
        'signedValidUntil': 'Wed, 20 Aug 2025 08:14:41 UTC',
        'archiveKeyringSha256': '506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'}
    assert json.loads(data) == expected
    digest, files, descriptor = distribution(DIST)
    release = SUPERVISION / 'releases' / digest
    assert same_root_file(release / 'controller.json', descriptor, 0o644)
    for relative, (mode, content) in files.items():
        assert same_root_file(release / relative, content, mode)
    receipt = receipts / ('historical-sid-publish-' + sha[:16])
    assert not receipt.exists() and not receipt.is_symlink()
    receipt.mkdir(mode=0o700)
    with os.fdopen(os.open(receipt / 'stage.intent.json',
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'sourceSha256': sha, 'source': str(source),
            'scope': 'exact-reviewed-expired-sid-only-not-global-freshness'},
            sort_keys=True).encode()); out.flush(); os.fsync(out.fileno())
    root_copy = '''import hashlib, json, os, pathlib, stat, sys
sha,owner=sys.argv[1:]
assert len(sha)==64 and all(c in '0123456789abcdef' for c in sha)
base=pathlib.Path('/mnt/media/p0-v3')
source=base/'image-acquisition-receipts'/('historical-sid-review-'+sha+'.json')
info=source.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_uid==int(owner) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and 1<=info.st_size<=4096
assert source.parent.stat().st_uid==int(owner) and stat.S_IMODE(source.parent.stat().st_mode)==0o700
raw=source.read_bytes()
assert hashlib.sha256(raw).hexdigest()==sha
expected={'schemaVersion':1,'scope':'EXACT_HISTORICAL_SID_20250813_EXPIRED_REVIEW',
'signedInReleaseSha256':'95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9',
'signedSourceIndexSha256':'32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3',
'signedPackagesGzSha256':'c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209',
'signedValidUntil':'Wed, 20 Aug 2025 08:14:41 UTC',
'archiveKeyringSha256':'506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'}
assert json.loads(raw)==expected
for id,name,key in (('qca-fad05aa18c4e','seafile-inrelease','signedInReleaseSha256'),
    ('qca-fb9eed713a75','seafile-sources','signedSourceIndexSha256'),
    ('qca-44a6987eeee0','seafile-packages','signedPackagesGzSha256')):
    path=base/'release-generations/qualification-client-acquisitions'/id/(name+'.original')
    info=path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==int(owner) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
    assert hashlib.sha256(path.read_bytes()).hexdigest()==expected[key]
keyring=pathlib.Path('/usr/share/keyrings/debian-archive-keyring.pgp')
info=keyring.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o644 and hashlib.sha256(keyring.read_bytes()).hexdigest()==expected['archiveKeyringSha256']
parent=base/'release-trust';info=parent.lstat()
assert stat.S_ISDIR(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o755 and parent.resolve()==parent
out=parent/'seafile-historical-sid-20250813.json'
assert not out.exists() and not out.is_symlink()
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
with os.fdopen(fd,'wb') as stream:
    os.fchmod(stream.fileno(),0o644);stream.write(raw);stream.flush();os.fsync(stream.fileno())
fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:os.fsync(fd)
finally:os.close(fd)
'''
    selected_root_command(receipt, 1, ['sudo', '-n', '/usr/bin/python3', '-I', '-c', root_copy,
        sha, str(os.getuid())], 'exact-reviewed-expired-sid-only-not-global-freshness')
    target = Path('/mnt/media/p0-v3/release-trust/seafile-historical-sid-20250813.json')
    assert same_root_file(target, data, 0o644)
    with os.fdopen(os.open(receipt / 'stage.result.json',
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(json.dumps({'schemaVersion': 1, 'dispositionSha256': sha,
            'published': True, 'globalFreshnessBypass': False, 'archiveSignatureClaim': False},
            sort_keys=True).encode()); out.flush(); os.fsync(out.fileno())
    print(json.dumps({'dispositionSha256': sha, 'published': True,
        'globalFreshnessBypass': False, 'archiveSignatureClaim': False}))


PORTABLE_AUTHORITY = Path('/etc/p0-v3/sites')


def portable_require(ok, message):
    if not ok:
        raise ValueError(message)


def portable_path(value):
    portable_require(type(value) is str and re.fullmatch(r'/[A-Za-z0-9_./-]+', value), 'Invalid portable host path')
    path = Path(value)
    portable_require(str(path) == value and not any(part.startswith('.') for part in path.parts), 'Noncanonical portable host path')
    return path


def portable_authority_bytes(path, *, anchor=Path('/'), authority_uid=0, limit=65536):
    portable_require(path.is_absolute() and path.is_relative_to(anchor) and path != anchor, 'Foreign authority path')
    options = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC
    fd = os.open(anchor, options)
    try:
        for part in (*path.relative_to(anchor).parts[:-1], None):
            info = os.fstat(fd)
            portable_require(info.st_uid == authority_uid and not (info.st_mode & 0o022), 'Writable authority ancestor')
            if part is not None:
                child = os.open(part, options, dir_fd=fd)
                os.close(fd)
                fd = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            portable_require(stat.S_ISREG(info.st_mode) and info.st_uid == authority_uid and info.st_nlink == 1 and
                             not (info.st_mode & 0o7022) and 0 < info.st_size <= limit, 'Unsafe authority file')
            with os.fdopen(os.dup(leaf), 'rb') as stream:
                content = stream.read(limit + 1)
            after = os.fstat(leaf)
            portable_require(len(content) == info.st_size and after.st_size == info.st_size and
                             after.st_mtime_ns == info.st_mtime_ns and after.st_ctime_ns == info.st_ctime_ns, 'Changed authority file')
            return content
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def portable_canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')


def portable_doc(data):
    def pairs(entries):
        result = {}
        for key, val in entries:
            portable_require(key not in result, 'Duplicate portable authority key')
            result[key] = val
        return result
    value = json.loads(data.decode('utf-8'), object_pairs_hook=pairs)
    portable_require(type(value) is dict and portable_canonical(value) == data, 'Noncanonical authority document')
    return value


def portable_host_plan(site, base=PORTABLE_AUTHORITY, *, anchor=Path('/'), authority_uid=0):
    # Optional bases/UID are an internal fixture seam. Neither portable command accepts them.
    portable_require(type(site) is str and re.fullmatch(r'[a-z](?:[a-z0-9-]{0,10}[a-z0-9])?', site), 'Invalid portable site ID')
    def authority(name, limit=65536):
        return portable_authority_bytes(base / site / name, anchor=anchor, authority_uid=authority_uid, limit=limit)
    original_policy = authority('policy.json')
    policy = portable_doc(original_policy)
    boot = portable_doc(authority('bootstrap.json'))
    portable_require(set(policy) == {'schemaVersion', 'siteId', 'profile', 'privateDomain', 'publicActivation', 'rssPublication'} and
                     type(policy['schemaVersion']) is int and policy['schemaVersion'] == 1 and policy['siteId'] == site and
                     policy['profile'] == 'private-native-bao-principals-v2' and policy['publicActivation'] is False and
                     policy['rssPublication'] is False, 'Foreign private site policy')
    domain = policy['privateDomain']
    portable_require(type(domain) is str and len(domain) <= 240 and '.' in domain and
                     all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in domain.split('.')) and
                     re.search(r'[a-z]', domain.rsplit('.', 1)[-1]), 'Invalid portable private domain')
    portable_require(set(boot) == {'schemaVersion', 'siteId', 'sitePolicySha256', 'releaseManifestSha256', 'ownerUid',
                                  'ownerGid', 'dataRoot', 'runtimeRoot', 'releaseRoot', 'tools'} and
                     type(boot['schemaVersion']) is int and boot['schemaVersion'] == 1 and boot['siteId'] == site and
                     boot['sitePolicySha256'] == hashlib.sha256(original_policy).hexdigest() and
                     type(boot['releaseManifestSha256']) is str and re.fullmatch(r'[a-f0-9]{64}', boot['releaseManifestSha256']) and
                     all(type(boot[key]) is int and 1 <= boot[key] <= 65534 for key in ('ownerUid', 'ownerGid')), 'Foreign portable bootstrap')
    data, run, release = (portable_path(boot[key]) for key in ('dataRoot', 'runtimeRoot', 'releaseRoot'))
    store = data.with_name(f'p0v3-{site}-store') / 'canonical-v2'
    libpod = run.with_name(f'p0v3-{site}-podman')
    roots = (data, run, release, store.parent, libpod)
    forbidden = tuple(map(Path, ('/etc', '/usr', '/proc', '/sys', '/dev')))
    portable_require(not any(left.is_relative_to(right) or right.is_relative_to(left) for i, left in enumerate(roots)
                             for right in (*roots[i + 1:], *forbidden)), 'Overlapping portable host roots')
    release_manifest = portable_authority_bytes(release / 'portable-release.json', anchor=anchor,
                                                authority_uid=authority_uid, limit=1048576)
    portable_require(hashlib.sha256(release_manifest).hexdigest() == boot['releaseManifestSha256'], 'Foreign installed release')
    tool_pins = boot['tools']
    portable_require(type(tool_pins) is dict and {'java', 'podman', 'sudo', 'systemctl', 'setpriv', 'platform-controller', 'quadlet-generator'} <= tool_pins.keys(),
                     'Incomplete host tools')
    for role, pin in tool_pins.items():
        portable_require(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', role) and type(pin) is dict and set(pin) == {'path', 'sha256'} and
                         type(pin['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', pin['sha256']), 'Invalid host tool pin')
        portable_path(pin['path'])
    java = portable_path(tool_pins['java']['path'])
    controller = portable_path(tool_pins['platform-controller']['path'])
    portable_require(java.name == 'java' and java.parent.name == 'bin' and controller.name == 'p0-v3-platform' and
                     controller.parent.name == 'bin' and controller.parent.parent != release and
                     controller.parent.parent.is_relative_to(release), 'Misplaced portable executable')
    graph = store / 'graph'
    cfg = (f'[engine]\nlock_type = "file"\ntmp_dir = "{libpod / "libpod"}"\n'
           f'static_dir = "{graph / "libpod"}"\nvolume_path = "{graph / "volumes"}"\n'
           '[network]\ndefault_subnet = "10.204.0.0/24"\ndefault_subnet_pools = [{base = "10.203.0.0/16", size = 24}]\n')
    return {'siteId': site, 'ownerUid': boot['ownerUid'], 'ownerGid': boot['ownerGid'], 'controller': str(controller),
            'javaHome': str(java.parent.parent), 'unitRoot': '/etc/systemd/system', 'quadletRoot': '/etc/containers/systemd/p0-v3',
            'graph': str(graph), 'run': str(libpod / 'store'), 'network': str(store / 'networks'),
            'module': str(store / 'containers.conf'), 'configuration': cfg,
            'readyPath': str(store / 'ready'), 'ready': hashlib.sha256(cfg.encode()).hexdigest() + '\n'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--portable-plan', metavar='SITE', help='Read-only portable host layout; no unit copy or start')
    parser.add_argument('--activate', action='store_true', help='Enable at boot and start ONLY the explicitly named units')
    parser.add_argument('--controller-only', action='store_true', help='Stage immutable pinned development controller without installing units')
    parser.add_argument('--acceptance-controller-only', action='store_true', help='Stage immutable Acceptance controller bin/lib only, no units')
    parser.add_argument('--qualification-publish', type=Path, help='Root-owned original qualification publication request; no boot changes')
    parser.add_argument('--qualification-selection-publish', help='Publish independently reviewed fixed content-addressed metadata/APK selection; no GET')
    parser.add_argument('--qualification-historical-sid-publish', help='Publish only independently reviewed exact expired sid disposition, no global freshness bypass')
    parser.add_argument('--qualification-seafile-producer-key-publish', help='Enroll independently reviewed FIRST_PARTY_LOCAL Seafile v9.0.15 public fingerprint only; no signing')
    parser.add_argument('names', nargs='*')
    args = parser.parse_args()
    if args.portable_plan is not None:
        portable_require(not args.activate and not args.names and not args.controller_only and not args.acceptance_controller_only and
                         all(value is None for value in (args.qualification_publish, args.qualification_selection_publish,
                             args.qualification_historical_sid_publish, args.qualification_seafile_producer_key_publish)),
                         'Portable planning and historical effects are disjoint')
        plan = portable_host_plan(args.portable_plan)
        portable_require((os.getuid(), os.getgid()) == (plan['ownerUid'], plan['ownerGid']), 'Wrong portable runtime owner')
        print(portable_canonical(plan).decode())
        return
    assert 1 <= os.getuid() <= 65534, 'Run as the private runtime owner, not root'
    if args.controller_only or args.acceptance_controller_only:
        assert not (args.controller_only and args.acceptance_controller_only) and \
            not args.activate and not args.names and args.qualification_publish is None and \
            args.qualification_selection_publish is None and args.qualification_historical_sid_publish is None and \
            args.qualification_seafile_producer_key_publish is None
        stage_controller_only(kind='acceptance' if args.acceptance_controller_only else 'platform')
        return
    if args.qualification_seafile_producer_key_publish is not None:
        assert not args.activate and not args.names and args.qualification_publish is None and \
            args.qualification_selection_publish is None and args.qualification_historical_sid_publish is None
        publish_reviewed_seafile_key(args.qualification_seafile_producer_key_publish)
        return
    if args.qualification_historical_sid_publish is not None:
        assert not args.activate and not args.names and args.qualification_publish is None and \
            args.qualification_selection_publish is None and args.qualification_seafile_producer_key_publish is None
        publish_reviewed_historical_sid(args.qualification_historical_sid_publish)
        return
    if args.qualification_selection_publish is not None:
        assert not args.activate and not args.names and args.qualification_publish is None and \
            args.qualification_seafile_producer_key_publish is None and args.qualification_historical_sid_publish is None
        publish_reviewed_metadata_selection(args.qualification_selection_publish)
        return
    if args.qualification_publish is not None:
        assert not args.activate and not args.names and args.qualification_seafile_producer_key_publish is None and \
            args.qualification_selection_publish is None and args.qualification_historical_sid_publish is None, \
            'Publication and boot enrollment are disjoint effects'
        source = args.qualification_publish
        assert source.is_absolute() and source == Path(os.path.normpath(source)) and \
            source.parent == Path('/mnt/media/p0-v3/qualification-publication') and \
            source.name == 'artifacts.request.json', 'Fixed original root request location required'
        # The root-only directory is intentionally inaccessible to this non-root caller.
        # The root-owned platform publisher independently verifies mode/owner/links/bytes.
        digest, files, descriptor = distribution(DIST)
        release = SUPERVISION / 'releases' / digest
        assert same_root_file(release / 'controller.json', descriptor, 0o644)
        for relative, (mode, data) in files.items():
            assert same_root_file(release / relative, data, mode)
        platform = release / 'bin/p0-v3-platform'
        assert call(['sudo', '-n', str(platform), 'qualification', 'publish-artifacts', str(source)])
        return
    assert args.names and len(args.names) == len(set(args.names)) and all(SLUG.fullmatch(n) for n in args.names)
    assert BASE.resolve() == BASE and SYSTEMD.resolve() == SYSTEMD
    env = {**os.environ, 'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64'}
    # Audit live resources before installing anything; do not adopt incomplete or stopped deployments.
    for name in args.names:
        path = BASE / (name + '.json')
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
        spec = json.loads(path.read_text())
        assert spec['name'] == name
        status = json.loads(call([str(DIST / 'bin/p0-v3-platform'), 'runtime', 'status-private', str(path)], env=env).splitlines()[0])
        states = {s['id']: s['state'] for s in status}
        assert all(states[p['id']] == 'running' for p in spec['processes'] if not p.get('oneShot', False)), 'Only already-running private deployments may be enrolled'
    digest, files, descriptor = distribution(DIST)
    units = {}
    for name in args.names:
        unit = call([str(DIST / 'bin/p0-v3-platform'), 'runtime', 'boot-unit', name, digest, str(os.getuid())], env=env)
        assert unit.startswith(b'# Managed by p0v3-private-boot-v1;') and len(unit) < 65536
        filename = 'p0v3-private-' + name + '.service'
        same_root_file(SYSTEMD / filename, unit, 0o644)  # Refuse ALL conflicting units before any installs.
        units[filename] = unit
    root_directory(SUPERVISION)
    root_directory(SUPERVISION / 'releases')
    release = SUPERVISION / 'releases' / digest
    root_directory(release)
    for child in ('bin', 'lib'):
        root_directory(release / child)
    with tempfile.TemporaryDirectory(prefix='p0v3-boot-') as temp:
        staging = Path(temp)
        for relative, (mode, data) in files.items():
            source = staging / relative
            source.parent.mkdir(exist_ok=True)
            source.write_bytes(data)
            install_file(source, release / relative, data, mode)
        marker = staging / 'controller.json'
        marker.write_bytes(descriptor)
        install_file(marker, release / marker.name, descriptor, 0o644)
        # Reject undeclared files as well as substitutions in the pinned controller tree.
        actual = set()
        for path in release.rglob('*'):
            info = path.lstat()
            relative = path.relative_to(release).as_posix()
            assert not stat.S_ISLNK(info.st_mode), 'Symlink in pinned controller'
            if stat.S_ISDIR(info.st_mode):
                assert relative in ('bin', 'lib'), 'Unexpected pinned directory'
            else:
                actual.add(relative)
        assert actual == set(files) | {'controller.json'}
        for filename, unit in units.items():
            (staging / filename).write_bytes(unit)
        call(['systemd-analyze', 'verify', *[str(staging / filename) for filename in units]])
        for filename, unit in units.items():
            install_file(staging / filename, SYSTEMD / filename, unit, 0o644)
    call(['sudo', '-n', 'systemctl', 'daemon-reload'])
    if args.activate:
        call(['sudo', '-n', 'systemctl', 'enable', '--now', *units])
        for filename in units:
            assert call(['systemctl', 'is-enabled', filename]).strip() == b'enabled'
            assert call(['systemctl', 'is-active', filename]).strip() == b'active'
    print(json.dumps({'controllerTreeSha256': digest, 'units': list(units), 'activated': args.activate,
        'scope': 'private-boot-shutdown-only', 'hostRebootTest': False, 'crashWatchdog': False,
        'automaticImageUpdates': False, 'fullStackAcceptance': False}, indent=2))


if __name__ == '__main__':
    main()
