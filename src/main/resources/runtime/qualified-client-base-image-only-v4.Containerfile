# OFFLINE SOURCE RECIPE, not an acquisition or ready image. No tag/default/pull/install.
# DISTRIBUTION_BASE is the independently reviewed, actually acquired linux/amd64
# docker.io/library/debian:trixie image pinned by its observed OCI manifest digest.
# The separately authenticated FULL JDK21_ARCHIVE (compiler/modules/jmods) is copied
# below into /opt/qualified-tools; Debian is not misrepresented as a JDK image.
ARG DISTRIBUTION_BASE
FROM ${DISTRIBUTION_BASE}
ARG BASE_ASSET_MANIFEST_SHA256
# Only an owner-verified complete, indexed build context; no host bind mounts.
COPY --chown=0:0 assets/native/usr/ /usr/
# Restore ONLY two authenticated loader image paths before the FIRST RUN. The
# completed qca context and its signed Debian archive member modes stay intact.
COPY --chown=0:0 --chmod=0755 assets/native/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
COPY --chown=0:0 --chmod=0755 assets/native/usr/lib64/ld-linux-x86-64.so.2 /usr/lib64/ld-linux-x86-64.so.2
COPY --chown=0:0 assets/chromium-1187/chrome-linux/ /mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/
COPY --chown=0:0 assets/qualified-tools/ /opt/qualified-tools/
COPY --chown=0:0 assets/android-sdk/ /opt/android-sdk/
COPY --chown=0:0 assets/android-avd/ /opt/android-avd/
COPY --chown=0:0 assets/source-manifest.json /opt/p0v3/base-source-manifest.json
# Verifies *actual image files* against the independently reviewed source manifest.
# The manifest's source custody and upstream provenance are separate owner receipts.
RUN python3 - <<'PY'
import hashlib, json, os, re, stat, struct, subprocess
path = '/opt/p0v3/base-source-manifest.json'
raw = open(path, 'rb').read()
expected = os.environ.get('BASE_ASSET_MANIFEST_SHA256')
if not expected or not re.fullmatch('[a-f0-9]{64}', expected) or hashlib.sha256(raw).hexdigest() != expected:
    raise SystemExit('Unreviewed QClient base source manifest')
manifest = json.loads(raw)
if manifest.get('schemaVersion') != 1 or not isinstance(manifest.get('assets'), list) or not manifest['assets']:
    raise SystemExit('Incomplete QClient base manifest')
signer_root = '/opt/qualified-tools/seafile-v9.0.15/'
signer_names = {'signed-producer-closure.json', 'signed-producer-key.pem', 'signed-producer-closure.sig'}
signer_rows = [row for row in manifest['assets'] if
               row.get('imagePath') in {signer_root + name for name in signer_names}]
if len(signer_rows) != 3 or {row['imagePath'] for row in signer_rows} != {signer_root + name for name in signer_names}:
    raise SystemExit('Incomplete first-party local signer envelope')
closure_sha = next(row['sha256'] for row in signer_rows if row['imagePath'] == signer_root + 'signed-producer-closure.json')
if not re.fullmatch('[a-f0-9]{64}', closure_sha):
    raise SystemExit('Unreviewed signed closure SHA')
seen = set()
loader_tests = []
device_link_libraries = 0
def reviewed_device_link(path, uri, source_sha, header):
    root = '/opt/android-sdk/build-tools/36.0.0/renderscript/lib/'
    if not path.startswith(root):
        return False
    parts = path[len(root):].split('/')
    modes = {'arm64-v8a': (2, 183), 'armeabi-v7a': (1, 40), 'x86': (1, 3), 'x86_64': (2, 62)}
    names = {'blas': {'libblasV8.so'}, 'intermediates': {'libc.so', 'libm.so'},
             'packaged': {'libRSSupport.so', 'librsjni.so', 'librsjni_androidx.so'}}
    if len(parts) != 3 or parts[1] not in modes or parts[2] not in names.get(parts[0], set()):
        return False
    if (uri != 'https://dl.google.com/android/repository/build-tools_r36_linux.zip' or
            source_sha != '5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b'):
        raise SystemExit('Foreign RenderScript device-link source: ' + path)
    cls, machine = modes[parts[1]]
    if (len(header) != 64 or header[:4] != b'\x7fELF' or header[4] != cls or
            header[5] != 1 or struct.unpack_from('<H', header, 18)[0] != machine):
        raise SystemExit('Wrong RenderScript device-link ELF ABI: ' + path)
    return True
executable = {
    '/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome',
    '/opt/qualified-tools/bin/certutil', '/opt/qualified-tools/bin/java',
    '/opt/qualified-tools/bin/keytool', '/opt/qualified-tools/bin/javac',
    '/opt/android-sdk/platform-tools/adb',
    '/opt/android-sdk/cmdline-tools/latest/bin/avdmanager',
    '/opt/android-sdk/build-tools/36.0.0/apksigner',
    '/opt/android-sdk/emulator/emulator',
    '/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64',
    '/opt/qualified-tools/lib/jspawnhelper',
    '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli',
    '/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon', '/usr/bin/openssl',
    '/usr/bin/python3',
}
# Exact runnable-header audit of the selected official SDK/Chromium members.
# The only archive-mode anomaly is emulator glslangValidator (PT_INTERP, 0644);
# only its reviewed staged copy may gain execution permission. No prefix chmod.
additional_executables = set('''
/opt/android-sdk/build-tools/36.0.0/aapt
/opt/android-sdk/build-tools/36.0.0/aapt2
/opt/android-sdk/build-tools/36.0.0/aidl
/opt/android-sdk/build-tools/36.0.0/d8
/opt/android-sdk/build-tools/36.0.0/dexdump
/opt/android-sdk/build-tools/36.0.0/lld
/opt/android-sdk/build-tools/36.0.0/split-select
/opt/android-sdk/build-tools/36.0.0/zipalign
/opt/android-sdk/build-tools/36.0.0/lld-bin/lld
/opt/android-sdk/emulator/qsn
/opt/android-sdk/emulator/netsimd
/opt/android-sdk/emulator/crashpad_handler
/opt/android-sdk/emulator/nimble_bridge
/opt/android-sdk/emulator/qemu-img
/opt/android-sdk/emulator/emulator-check
/opt/android-sdk/emulator/crashreport
/opt/android-sdk/emulator/mksdcard
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-aarch64-headless
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-i386
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-armel-headless
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-aarch64
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-armel
/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-i386-headless
/opt/android-sdk/emulator/lib64/qt/libexec/QtWebEngineProcess
/opt/android-sdk/emulator/lib64/qt/lib/libQt6CoreAndroidEmu.so.6
/opt/android-sdk/emulator/lib64/vulkan/glslangValidator
/opt/android-sdk/emulator/bin64/e2fsck
/opt/android-sdk/emulator/bin64/fsck.ext4
/opt/android-sdk/emulator/bin64/tune2fs
/opt/android-sdk/emulator/bin64/resize2fs
/opt/android-sdk/emulator/bin64/mkfs.ext4
/opt/android-sdk/platform-tools/etc1tool
/opt/android-sdk/platform-tools/fastboot
/opt/android-sdk/platform-tools/hprof-conv
/opt/android-sdk/platform-tools/make_f2fs
/opt/android-sdk/platform-tools/make_f2fs_casefold
/opt/android-sdk/platform-tools/mke2fs
/opt/android-sdk/platform-tools/sqlite3
/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/xdg-mime
/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome-wrapper
/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome_sandbox
/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/xdg-settings
'''.split())
if len(additional_executables) != 43:
    raise SystemExit('Changed audited runnable list')
def is_executable(path):
    return (path in additional_executables or path in executable or path.startswith('/opt/qualified-tools/bin/') or
            path in ('/opt/qualified-tools/lib/jexec',
                     '/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome_crashpad_handler') or
            path.startswith('/opt/android-sdk/cmdline-tools/latest/bin/') or
            bool(re.fullmatch(r'/usr/bin/python3\.[0-9]+', path)) or
            bool(re.fullmatch(r'/opt/android-sdk/emulator/bin64/(?:crashpad_handler|emulator-check)', path)))
required = executable | {
    '/usr/lib/x86_64-linux-gnu/libnss3.so',
    '/usr/lib/x86_64-linux-gnu/libnspr4.so',
    '/opt/qualified-tools/jmods/jdk.compiler.jmod',
    '/opt/qualified-tools/jmods/java.base.jmod',
    '/opt/qualified-tools/lib/modules', '/opt/qualified-tools/lib/jvm.cfg',
    '/opt/qualified-tools/lib/server/libjvm.so', '/opt/qualified-tools/release',
    '/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/icudtl.dat',
    '/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/resources.pak',
    '/opt/android-sdk/platform-tools/source.properties',
    '/opt/android-sdk/cmdline-tools/latest/source.properties',
    '/opt/android-sdk/build-tools/36.0.0/source.properties',
    '/opt/android-sdk/emulator/source.properties',
    '/opt/android-sdk/system-images/android-34/google_apis/x86_64/system.img',
    '/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img',
    '/opt/qualified-tools/seafile-v9.0.15/python/seafile/__init__.py',
    '/opt/qualified-tools/seafile-v9.0.15/python/seafile/rpcclient.py',
    '/opt/qualified-tools/seafile-v9.0.15/python/pysearpc/__init__.py',
    '/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.json',
    '/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem',
    '/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.sig',
}
for api in (34, 36):
    required.add(f'/opt/android-sdk/system-images/android-{api}/google_apis/x86_64/source.properties')
    for role in ('', '-reader'):
        name = f'p0v3-api{api}{role}'
        required.update((f'/opt/android-avd/{name}.ini',
                         f'/opt/android-avd/{name}.avd/config.ini'))
for item in manifest['assets']:
    if set(item) != {'imagePath', 'sourcePath', 'sha256', 'size', 'sourceUri', 'sourceSha256', 'origin'}:
        raise SystemExit('Unreviewed base source fields')
    p, h = item['imagePath'], item['sha256']
    if not isinstance(p, str) or not p.startswith('/') or '..' in p.split('/') or p in seen or not re.fullmatch('[a-f0-9]{64}', h):
        raise SystemExit('Unreviewed image path or digest')
    local = p in {signer_root + name for name in signer_names}
    uri, source_sha = item['sourceUri'], item['sourceSha256']
    if (not isinstance(uri, str) or not isinstance(source_sha, str) or
            not re.fullmatch('[a-f0-9]{64}', source_sha) or
            (local and (uri != 'first-party-local:sha256:' + closure_sha or
                        source_sha != h or item['origin'] != 'first-party-derived')) or
            (not local and (not uri.startswith('https://') or
                            p.startswith(signer_root) and
                            (item['origin'] != 'first-party-derived' or
                             not uri.startswith('https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/'))))):
        raise SystemExit('Foreign Seafile local signer or Debian member source attribution')
    seen.add(p)
    info = os.lstat(p)
    signed = p.startswith('/opt/qualified-tools/seafile-v9.0.15/')
    mode = (0o700 if is_executable(p) else 0o600) if signed else (0o755 if is_executable(p) else 0o644)
    # Two exact image-only 0755 COPYs: signed libc6's original regular 0755 loader
    # and its original symlink alias, materialized by selection as pinned regular bytes.
    # The owner-staged 0644 files and hashes remain unchanged.
    if p in ('/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',
             '/usr/lib64/ld-linux-x86-64.so.2'):
        if (h != 'daa5744b852336bc1ede78a80da7ba555ec92f92ee5b22d36c29b1684f885b9b' or
                source_sha != '6cff801097cd0eb2126b60e533f37afdc78456efacdf2bfae62877f00c795d0b' or
                uri != 'https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/g/glibc/libc6_2.41-12_amd64.deb' or
                item['origin'] != 'distribution-package'):
            raise SystemExit('Foreign signed Debian loader mode exception')
        mode = 0o755
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or
            stat.S_IMODE(info.st_mode) != mode or info.st_size != item['size']):
        raise SystemExit('Unowned, unreadable or non-executable base file: ' + p)
    with open(p, 'rb') as source:
        header = source.read(64)
        if header.startswith(b'\x7fELF'):
            if reviewed_device_link(p, uri, source_sha, header):
                source.seek(0)
                if hashlib.file_digest(source, 'sha256').hexdigest() != h:
                    raise SystemExit('Changed original RenderScript device-link bytes: ' + p)
                device_link_libraries += 1
                continue
            if (len(header) != 64 or header[4:6] != b'\x02\x01' or
                    struct.unpack_from('<H', header, 18)[0] != 62):
                raise SystemExit('Wrong ELF class/endianness/x86_64 ABI: ' + p)
            phoff = struct.unpack_from('<Q', header, 32)[0]
            phentsize, phnum = struct.unpack_from('<HH', header, 54)
            if phnum > 256 or phentsize != 56 or phoff + phentsize * phnum > info.st_size:
                raise SystemExit('Invalid ELF loader table: ' + p)
            source.seek(phoff)
            table = source.read(phentsize * phnum)
            interpreters = []
            if any(struct.unpack_from('<I', table, i * phentsize)[0] == 2
                   for i in range(phnum)):  # PT_DYNAMIC, including DT_NEEDED / symbol versions
                loader_tests.append(p)
            for i in range(phnum):
                offset = i * phentsize
                if struct.unpack_from('<I', table, offset)[0] == 3:  # PT_INTERP
                    start = struct.unpack_from('<Q', table, offset + 8)[0]
                    count = struct.unpack_from('<Q', table, offset + 32)[0]
                    if not 1 < count < 256 or start + count > info.st_size:
                        raise SystemExit('Invalid ELF interpreter offset: ' + p)
                    position = source.tell()
                    source.seek(start)
                    interpreters.append(source.read(count))
                    source.seek(position)
            if interpreters:
                allowed = (b'/lib64/ld-linux-x86-64.so.2\x00',
                           b'/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\x00')
                if len(interpreters) != 1 or interpreters[0] not in allowed:
                    raise SystemExit('Foreign ELF loader path: ' + p)
                loader = os.stat(interpreters[0][:-1].decode('ascii'))
                if not stat.S_ISREG(loader.st_mode) or loader.st_uid != 0 or loader.st_mode & 0o022:
                    raise SystemExit('Unowned Debian-parent ELF loader: ' + p)
        source.seek(0)
        if hashlib.file_digest(source, 'sha256').hexdigest() != h:
            raise SystemExit('Base file differs from reviewed source: ' + p)
if device_link_libraries != 24:
    raise SystemExit('Incomplete exact 24 original RenderScript device-link libraries')
if not required <= seen:
    raise SystemExit('Incomplete fixed QClient tools, JDK module or Android AVD templates')
if not 1 <= len(loader_tests) <= 5000:
    raise SystemExit('Missing or unbounded native loader closure')
# The pinned Debian trixie OCI parent supplies the glibc loader/base libraries. Ask that
# real loader to resolve EVERY installed dynamic ELF, including SONAME aliases and
# symbol versions, without executing its program entrypoint or linking host files.
# A signed Packages index proves source bytes, not this installed ABI relation.
loader = '/lib64/ld-linux-x86-64.so.2'
# Use EXACTLY the search path of the final immutable image, not a permissive
# build-only ABI that the non-root launcher could never load.
link_env = dict(os.environ, LD_LIBRARY_PATH=
                '/usr/lib/x86_64-linux-gnu:/opt/android-sdk/emulator/lib64:/opt/android-sdk/emulator/lib64/qt/lib')
for binary in loader_tests:
    # Resolve the exact reviewed vendor-family ELF closure using the caller's
    # selected image library directories, never host, private or mutable files.
    family = (('/opt/android-sdk/emulator/lib64/gles_llvmpipe',
               '/opt/android-sdk/emulator/lib64/vulkan') if binary.startswith('/opt/android-sdk/emulator/')
              else ('/opt/qualified-tools/lib/server',) if binary.startswith('/opt/qualified-tools/lib/') else ())
    for directory in family:
        info = os.stat(directory)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
                not any(name.startswith(directory + '/') for name in seen)):
            raise SystemExit('Foreign dynamic caller library directory: ' + binary)
    scoped_env = dict(link_env, LD_LIBRARY_PATH=link_env['LD_LIBRARY_PATH'] +
                      (':' + ':'.join(family) if family else ''))
    result = subprocess.run([loader, '--list', binary], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=scoped_env,
                            timeout=10, check=False)
    if result.returncode or len(result.stdout) > 65536 or b'not found' in result.stdout:
        raise SystemExit('Unresolved installed ELF/SONAME/version closure: ' + binary)
    for found in re.findall(rb'=>\s+(/[^\s(]+)', result.stdout):
        library = found.decode('utf-8', 'strict')
        resolved = os.path.realpath(library)
        info = os.stat(library)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
                resolved.startswith(('/tmp/', '/run/', '/home/'))):
            raise SystemExit('Loader resolved mutable or non-image ELF library: ' + binary)
python_roots = {match.group() for path in seen if
                (match := re.search(r'/usr/lib/python3\.[0-9]+/', path))}
if len(python_roots) != 1:
    raise SystemExit('No unambiguous installed Python stdlib')
stdlib = python_roots.pop()
if (sum(p.startswith(stdlib) for p in seen) < 300 or
        sum(p.startswith('/opt/qualified-tools/bin/') for p in seen) < 20 or
        sum(p.startswith('/opt/qualified-tools/jmods/') and p.endswith('.jmod') for p in seen) < 60 or
        sum(p.startswith('/opt/qualified-tools/lib/') for p in seen) < 30 or
        not {'/opt/qualified-tools/conf/security/java.security',
             '/opt/qualified-tools/legal/java.base/LICENSE',
             '/opt/qualified-tools/lib/jrt-fs.jar'} <= seen):
    raise SystemExit('Selected JDK21 or Python is a cherry-picked executable, not full runtime')
if not all(stdlib + name in seen for name in
           ('encodings/__init__.py', 'ssl.py', 'sqlite3/__init__.py',
            'ctypes/__init__.py', 'hashlib.py')) or not all(
        any(path.startswith(stdlib + 'lib-dynload/' + name) and path.endswith('.so')
            for path in seen) for name in ('_ssl.', '_hashlib.', '_sqlite3.', '_ctypes.')):
    raise SystemExit('Interpreter installed without required stdlib/native extensions')
if not all(any(path.startswith('/usr/lib/x86_64-linux-gnu/' + name) for path in seen)
           for name in ('libssl.so', 'libcrypto.so', 'libsqlite3.so')):
    raise SystemExit('No indexed OpenSSL/SQLite loader closure')
if not (any(path.startswith('/opt/android-sdk/emulator/lib64/') for path in seen) and
        any(path.startswith('/opt/android-sdk/emulator/qemu/linux-x86_64/') for path in seen) and
        any(path.startswith('/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/locales/')
            and path.endswith('.pak') for path in seen)):
    raise SystemExit('No indexed Android emulator or Chromium resource closure')
avd_paths = {path for path in seen if path.startswith('/opt/android-avd/')}
avd_required = {path for path in required if path.startswith('/opt/android-avd/')}
if avd_paths != avd_required:
    raise SystemExit('Foreign or writable Android AVD state entered immutable base image')
for api in (34, 36):
    for role in ('', '-reader'):
        name = f'p0v3-api{api}{role}'
        index = f'/opt/android-avd/{name}.ini'
        config = f'/opt/android-avd/{name}.avd/config.ini'
        def properties(path):
            with open(path, encoding='ascii') as source:
                lines = source.read(65537)
            if len(lines) > 65536:
                raise SystemExit('Oversized AVD property file: ' + path)
            entries = {}
            for line in lines.splitlines():
                if not line or line.startswith('#'):
                    continue
                key, sep, value = line.partition('=')
                if not sep or key in entries or not re.fullmatch('[A-Za-z][A-Za-z0-9_.-]*', key):
                    raise SystemExit('Ambiguous AVD property: ' + path)
                entries[key] = value
            return entries
        values = properties(index)
        if (set(values) not in ({'avd.ini.encoding', 'path', 'target'},
                                {'avd.ini.encoding', 'path', 'path.rel', 'target'}) or
                values['avd.ini.encoding'] != 'UTF-8' or
                values['path'] != f'/opt/android-avd/{name}.avd' or
                values['target'] != f'android-{api}' or
                ('path.rel' in values and values['path.rel'] != f'avd/{name}.avd')):
            raise SystemExit('Wrong independent AVD index: ' + name)
        values = properties(config)
        if (values.get('avd.id') != '<build>' or values.get('avd.name') != '<build>' or
                values.get('disk.dataPartition.path') != '<temp>' or
                values.get('abi.type') != 'x86_64' or
                values.get('tag.id') != 'google_apis' or
                values.get('image.sysdir.1') !=
                f'system-images/android-{api}/google_apis/x86_64/'):
            raise SystemExit('Wrong official Android system image: ' + name)
PY
# The signed original staging tree remains 0700. Only AFTER root verifies the
# complete pinned bytes above, make this COPIED image tree readable/executable by
# the non-root client. Never chmod the host context, private key or image writable.
RUN python3 - <<'PY'
import hashlib, json, os, stat
root = '/opt/qualified-tools/seafile-v9.0.15'
parent = '/opt/qualified-tools'
manifest = json.load(open('/opt/p0v3/base-source-manifest.json', 'r', encoding='utf-8'))
expected = {row['imagePath']: row['sha256'] for row in manifest['assets']
            if row['imagePath'].startswith(root + '/')}
if not 8 <= len(expected) <= 1024 or os.geteuid() != 0:
    raise SystemExit('Missing bounded signed Seafile image closure')

def owned(path, directory=False):
    info = os.lstat(path)
    if info.st_uid != 0 or info.st_mode & 0o022 or not (
            stat.S_ISDIR(info.st_mode) if directory else
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        raise SystemExit('Unowned, linked or writable Seafile image source')
    return info

if stat.S_IMODE(owned(root, True).st_mode) != 0o700:
    raise SystemExit('Copied signed source must remain private until byte verification')
owned(parent, True)
directories, files = [], []
for directory, names, filenames in os.walk(root, topdown=True, followlinks=False):
    directories.append(directory)
    owned(directory, True)
    for name in names:
        owned(os.path.join(directory, name), True)
    for name in filenames:
        path = os.path.join(directory, name)
        info = owned(path)
        if path not in expected or not 0 < info.st_size <= 268435456:
            raise SystemExit('Foreign or oversized Seafile image file')
        with open(path, 'rb') as source:
            if hashlib.file_digest(source, 'sha256').hexdigest() != expected[path]:
                raise SystemExit('Seafile copied byte changed after pinned image verification')
        files.append((path, bool(info.st_mode & stat.S_IXUSR)))
    if len(files) > 1024 or len(directories) > 1024:
        raise SystemExit('Unbounded Seafile image closure')
if {path for path, _ in files} != set(expected):
    raise SystemExit('Missing signed Seafile image file')
for path, executable in files:
    os.chmod(path, 0o755 if executable else 0o644, follow_symlinks=False)
    if stat.S_IMODE(owned(path).st_mode) != (0o755 if executable else 0o644):
        raise SystemExit('Seafile copied image file mode changed')
for path in reversed(directories):
    os.chmod(path, 0o755, follow_symlinks=False)
    if stat.S_IMODE(owned(path, True).st_mode) != 0o755:
        raise SystemExit('Seafile copied image directory mode changed')
os.chmod(parent, 0o755, follow_symlinks=False)
if stat.S_IMODE(owned(parent, True).st_mode) != 0o755:
    raise SystemExit('Seafile copied parent traversal changed')
PY
ENV ANDROID_HOME=/opt/android-sdk ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_AVD_HOME=/opt/android-avd JAVA_HOME=/opt/qualified-tools \
    HOME=/tmp TMPDIR=/tmp \
    PATH=/opt/qualified-tools/seafile-v9.0.15/bin:/opt/qualified-tools/bin:/opt/android-sdk/platform-tools:/usr/bin:/bin \
    LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu:/opt/android-sdk/emulator/lib64:/opt/android-sdk/emulator/lib64/qt/lib \
    PYTHONPATH=/opt/qualified-tools/seafile-v9.0.15/python
USER 1000:1000
# Build-time compatibility check only: no network, guest start, credentials or VM boot.
# Sol must run this recipe with --network=none against genuinely reviewed source.
RUN /usr/bin/python3 - <<'PY'
import os, pathlib, subprocess, sys, tempfile
if os.getuid() != 1000 or os.getgid() != 1000 or sys.version_info < (3, 11):
    raise SystemExit('Wrong QClient build user or Python runtime')
import hashlib, json, ssl, sqlite3, ctypes, sysconfig, seafile, seafile.rpcclient, pysearpc
ctypes.CDLL('/usr/lib/x86_64-linux-gnu/libnss3.so', mode=os.RTLD_NOW)
ctypes.CDLL('/usr/lib/x86_64-linux-gnu/libnspr4.so', mode=os.RTLD_NOW)
if not ssl.OPENSSL_VERSION.startswith('OpenSSL ') or sysconfig.get_path('stdlib') != '/usr/lib/python%d.%d' % sys.version_info[:2]:
    raise SystemExit('Installed Python does not use its indexed native stdlib/SSL')
with open('/opt/p0v3/base-source-manifest.json', encoding='utf-8') as source:
    source_manifest = json.load(source)
for row in source_manifest['assets']:
    path = row['imagePath']
    if not os.access(path, os.R_OK):
        raise SystemExit('Pinned image file not readable by non-root client: ' + path)
for path in ('/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome',
             '/opt/qualified-tools/bin/certutil', '/opt/qualified-tools/bin/java',
             '/opt/qualified-tools/bin/keytool', '/opt/qualified-tools/bin/javac',
             '/opt/android-sdk/platform-tools/adb',
             '/opt/android-sdk/cmdline-tools/latest/bin/avdmanager',
             '/opt/android-sdk/build-tools/36.0.0/apksigner',
             '/opt/android-sdk/emulator/emulator',
             '/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64',
             '/opt/qualified-tools/lib/jspawnhelper',
             '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli',
             '/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon', '/usr/bin/openssl',
             '/usr/bin/python3'):
    if not os.access(path, os.X_OK):
        raise SystemExit('Pinned image tool not executable by non-root client: ' + path)

def checked(argv, marker=None):
    observed = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=25, check=True, env=os.environ.copy())
    if not (0 < len(observed.stdout) <= 32768):
        raise SystemExit('Missing bounded native tool version/help readback')
    if marker and marker not in observed.stdout.decode('utf-8', 'replace'):
        raise SystemExit('Wrong selected native tool version or feature')

with tempfile.TemporaryDirectory(prefix='p0v3-jdk21-source-', dir='/tmp') as temporary:
    java = pathlib.Path(temporary) / 'QClientJdk21SourceProof.java'
    java.write_text('class QClientJdk21SourceProof { public static void main(String[] args) { System.out.println("P0V3_JDK21_SOURCE_OK"); } }', encoding='ascii')
    checked(['/opt/qualified-tools/bin/java', '-Djava.io.tmpdir=/tmp', str(java)], 'P0V3_JDK21_SOURCE_OK')
checked(['/opt/qualified-tools/bin/keytool', '-help'])
checked(['/opt/qualified-tools/bin/javac', '-version'], '21.')
# NSS certutil -H prints usage but returns 1. Exercise a real ephemeral, empty
# non-root certificate DB instead; no login, trust import or host NSS changes.
with tempfile.TemporaryDirectory(prefix='p0v3-nss-source-', dir='/tmp') as nss:
    init = subprocess.run(['/opt/qualified-tools/bin/certutil', '-N', '-d', 'sql:' + nss,
                           '--empty-password'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=25, check=True, env=os.environ.copy())
    if init.stdout:
        raise SystemExit('Unexpected non-root NSS initialization output')
    checked(['/opt/qualified-tools/bin/certutil', '-L', '-d', 'sql:' + nss], 'Certificate Nickname')
checked(['/opt/android-sdk/platform-tools/adb', 'version'])
# The genuine SDK returns 1 for --help; read back all FOUR generated AVDs
# instead, without starting a guest or writing into its immutable SDK root.
avds = subprocess.run(['/opt/android-sdk/cmdline-tools/latest/bin/avdmanager', 'list', 'avd'],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25,
                      check=True, env=os.environ.copy())
if not (0 < len(avds.stdout) <= 32768 and all(
        ('Name: ' + name).encode() in avds.stdout
        for name in ('p0v3-api34', 'p0v3-api34-reader', 'p0v3-api36', 'p0v3-api36-reader'))):
    raise SystemExit('Actual non-root AVD inventory is incomplete')
checked(['/opt/android-sdk/build-tools/36.0.0/apksigner', '--version'])
checked(['/opt/android-sdk/emulator/emulator', '-version'])  # version only; NEVER boot an AVD
checked(['/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64', '-version'])
checked(['/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome', '--version'])
with tempfile.TemporaryDirectory(prefix='p0v3-chromium-source-', dir='/tmp') as profile:
    checked(['/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome',
             '--headless', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
             '--no-first-run', '--user-data-dir=' + profile, '--dump-dom', 'about:blank'], '<html')
# The original upstream daemon's --help prints this exact usage and exits 1;
# --version also exits 1 silently. Demand its real signed-source CLI behavior,
# not an invented successful version response or a daemon/server start.
daemon_help = subprocess.run(['/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon', '--help'],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             timeout=25, check=False, env=os.environ.copy())
if (daemon_help.returncode != 1 or daemon_help.stdout !=
        b'usage: seaf-daemon [-c config_dir] [-d seafile_dir] [-w worktree_dir] [--daemon]\n'):
    raise SystemExit('Wrong actual signed Seafile daemon help behavior')
checked(['/usr/bin/python3', '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli', '--help'])
with open('/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem', 'rb') as source:
    key = source.read(4097)
if not key.startswith(b'-----BEGIN PUBLIC KEY-----') or b'PRIVATE KEY' in key or len(key) > 4096:
    raise SystemExit('Seafile derived closure key must be PUBLIC; no private signing key in image')
PY
