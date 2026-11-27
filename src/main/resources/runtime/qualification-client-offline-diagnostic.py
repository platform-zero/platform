"""Fixed controller payload; never runs the qualification entrypoint or installs an app."""
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import signal
import socket
import stat
import subprocess
import sys
import time

ENTRY = Path('/opt/p0v3/qualified-client-entry.py')
MANIFEST = Path('/opt/p0v3/base-source-manifest.json')
SDK = Path('/opt/android-sdk')
ADB = SDK / 'platform-tools/adb'
EMU = SDK / 'emulator/emulator'
ENGINE = SDK / 'emulator/qemu/linux-x86_64/qemu-system-x86_64-headless'
FEATURES = SDK / 'emulator/lib/advancedFeatures.ini'
SCRATCH = Path('/tmp/boot-only')
PORT = '5564'
SERIAL = 'emulator-' + PORT
MARKER = 'P0V3_OFFLINE_ANDROID_DIAGNOSTIC '
RESTRICT = 'restrict=on,ipv6=off'
HEX = re.compile(r'[a-f0-9]{64}')


def require(predicate, reason):
    if not predicate:
        raise RuntimeError(reason)


def sha(path):
    with path.open('rb') as original:
        return hashlib.file_digest(original, 'sha256').hexdigest()


def isolation(host_network):
    network = os.readlink('/proc/self/ns/net')
    require(re.fullmatch(r'net:\[\d+\]', network) and network != host_network and
            {name for _, name in socket.if_nameindex()} == {'lo'}, 'network namespace is not loopback-only')
    require(all(line.split()[0] == 'lo' for line in Path('/proc/net/route').read_text().splitlines()[1:]) and
            all(line.split()[-1] == 'lo' for line in Path('/proc/net/ipv6_route').read_text().splitlines()),
            'unexpected IP route in boot-only namespace')
    return network


def deny_host_vsock():
    # Guest-only emulated virtio pipes do not require a Linux host AF_VSOCK
    # socket. Stack this narrower filter for this process and all its children.
    # seccomp_data: nr@0, arch@4, args[0] low word@16 on Linux x86-64.
    require(os.uname().machine == 'x86_64' and sys.byteorder == 'little' and
            ctypes.sizeof(ctypes.c_void_p) == 8 and socket.AF_VSOCK == 40, 'unsupported syscall ABI')
    class Filter(ctypes.Structure):
        _fields_ = [('code', ctypes.c_uint16), ('jt', ctypes.c_uint8), ('jf', ctypes.c_uint8), ('k', ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_ = [('length', ctypes.c_uint16), ('filters', ctypes.POINTER(Filter))]
    rows = [
        (0x20, 0, 0, 4),           # load architecture
        (0x15, 1, 0, 0xc000003e),  # AUDIT_ARCH_X86_64
        (0x06, 0, 0, 0x80000000),  # kill on incompatible ABI
        (0x20, 0, 0, 0),           # load syscall number
        (0x45, 5, 0, 0x40000000),  # reject x32 ABI
        (0x15, 4, 0, 425),         # reject io_uring_setup (alternate socket path)
        (0x15, 1, 0, 41),          # socket
        (0x15, 0, 3, 53),          # socketpair; unrelated calls go to ALLOW
        (0x20, 0, 0, 16),          # load socket family
        (0x15, 0, 1, 40),          # AF_VSOCK
        (0x06, 0, 0, 0x00050000 | errno.EPERM),
        (0x06, 0, 0, 0x7fff0000),  # ALLOW (existing filters still apply)
    ]
    filters = (Filter * len(rows))(*(Filter(*row) for row in rows))
    program = Program(len(rows), filters)
    require(ctypes.CDLL(None, use_errno=True).prctl(22, 2, ctypes.byref(program), 0, 0) == 0,
            'failed to install diagnostic-only kernel socket filter')
    try:
        with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM):
            raise RuntimeError('host AF_VSOCK unexpectedly available')
    except OSError as exc:
        require(exc.errno == errno.EPERM, 'host AF_VSOCK block unverified')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
        pass
    return True


def sandbox(host_network, kvm_gid):
    require(os.getpid() == 1 and (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (1000,) * 4 and
            set(os.getgroups()) <= {1000, kvm_gid} and kvm_gid in os.getgroups(), 'unexpected PID or user mapping')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    require(all(int(status[k], 16) == 0 for k in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')) and
            status['NoNewPrivs'].strip() == '1' and status['Seccomp'].strip() == '2', 'unexpected process confinement')
    profile = Path('/proc/self/attr/apparmor/current').read_text().strip()
    # The controller separately reads the authoritative loaded component modes.
    # Debian's named unconfined crun layer can make the stack report mixed.
    require(profile in ('p0v3-private-v1 (enforce)', 'p0v3-private-v1//&crun (enforce)',
                        'crun//&p0v3-private-v1 (enforce)', 'p0v3-private-v1//&crun (mixed)',
                        'crun//&p0v3-private-v1 (mixed)'), f'unexpected AppArmor label: {profile!r}')
    require(Path.cwd() == Path('/') and os.statvfs('/').f_flag & os.ST_RDONLY,
            'wrong workdir or root filesystem is not read-only')
    tmp = Path('/tmp')
    fs = os.statvfs(tmp)
    size = fs.f_blocks * fs.f_frsize
    mount = next((line.split(' - ', 1)[1].split()[0] for line in
                  Path('/proc/self/mountinfo').read_text().splitlines() if line.split()[4] == '/tmp'), None)
    # Podman 5.4 does not pass uid/gid for --tmpfs. This root-owned sticky mount
    # is private to the container; the actual AVD/work dirs are created as UID 1000/0700.
    require(tmp.resolve() == tmp and tmp.stat().st_uid == 0 and stat.S_IMODE(tmp.stat().st_mode) == 0o1777 and
            mount == 'tmpfs' and not fs.f_flag & os.ST_RDONLY and size == 14 << 30,
            f'diagnostic tmpfs bound differs: {mount!r}, {size}, {oct(stat.S_IMODE(tmp.stat().st_mode))}, {tmp.stat().st_uid}')
    for name, expected in (('memory.max', '19327352832'), ('memory.swap.max', '0'), ('pids.max', '256')):
        require((Path('/sys/fs/cgroup') / name).read_text().strip() == expected, 'unexpected cgroup ' + name)
    q, p = map(int, Path('/sys/fs/cgroup/cpu.max').read_text().split())
    require(0 < p and q == 2 * p, 'unexpected fixed CPU cap')
    network = isolation(host_network)
    # The frozen image declares /opt/p0v3/acceptance as its normal WORKDIR.
    # An empty image directory is harmless; an attached or populated suite is forbidden.
    suite = Path('/opt/p0v3/acceptance')
    require(not suite.is_symlink() and (not suite.exists() or (suite.is_dir() and suite.resolve() == suite and
            not suite.is_mount() and not any(suite.iterdir()) and os.statvfs(suite).f_flag & os.ST_RDONLY)),
            'diagnostic must not see a production suite')
    for prohibited in ('/case', '/run/secrets/source-ca.pem', '/dev/net/tun',
                       '/dev/vhost-vsock', '/dev/vhost-net', '/run/podman/podman.sock', '/var/run/docker.sock'):
        require(not Path(prohibited).exists(), 'unwanted diagnostic path: ' + prohibited)
    kvm = Path('/dev/kvm')
    info = kvm.lstat()
    require(stat.S_ISCHR(info.st_mode) and (os.major(info.st_rdev), os.minor(info.st_rdev)) == (10, 232) and
            info.st_uid == 0 and info.st_gid == kvm_gid and stat.S_IMODE(info.st_mode) == 0o660,
            'unexpected scoped KVM device')
    fd = os.open(kvm, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        kvm_api = fcntl.ioctl(fd, 0xAE00)  # KVM_GET_API_VERSION; does not create a VM
    finally:
        os.close(fd)
    require(kvm_api == 12, 'unexpected KVM API version')
    return dict(uid=os.getuid(), gid=os.getgid(), kvmApi=kvm_api, network=network,
                interfaces=['lo'], tmpfsBytes=size, appArmor=profile)


def verified_primitives(manifest_sha, entry_sha, adb_sha, emulator_sha, api, system_sha):
    require(all(HEX.fullmatch(x) for x in (manifest_sha, entry_sha, adb_sha, emulator_sha)), 'invalid image pins')
    # The final IMAGE intentionally COPYs the entry as UID/GID 1000/0600;
    # the root-owned source manifest is inherited. Both reside on the read-only overlay.
    for p, expected, limit, owner, mode in ((ENTRY, entry_sha, 262144, 1000, 0o600),
                                           (MANIFEST, manifest_sha, 4194304, 0, 0o644)):
        s = p.lstat()
        require(p.resolve() == p and stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
                (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (owner, owner, mode) and
                os.statvfs(p).f_flag & os.ST_RDONLY and 0 < s.st_size <= limit and sha(p) == expected,
                'image provenance pin differs: ' + str(p))
    spec = importlib.util.spec_from_file_location('_p0v3_pinned_avd_primitives', ENTRY)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)  # main is guarded; use only the immutable template verifier/copier
    all_rows = json.loads(MANIFEST.read_bytes(), object_pairs_hook=launcher.unique)
    require(set(all_rows) == {'schemaVersion', 'assets'} and all_rows['schemaVersion'] == 1, 'bad image source manifest')
    wanted = {ADB: adb_sha, EMU: emulator_sha, ENGINE: None, FEATURES: None}
    if api != 'preflight':
        require(HEX.fullmatch(system_sha), 'missing system image pin')
        wanted[SDK / f'system-images/android-{api}/google_apis/x86_64/system.img'] = system_sha
    else:
        require(system_sha == '-', 'preflight must not select a guest')
    rows = {}
    for row in all_rows['assets']:
        p = Path(row['imagePath'])
        if p in wanted:
            require(p not in rows and HEX.fullmatch(row['sha256']) and row['sourcePath'] ==
                    'assets/android-sdk/' + str(p.relative_to(SDK)), 'unknown source row')
            require(wanted[p] in (None, row['sha256']) and p.stat().st_size == row['size'], 'pinned image row differs')
            s = p.lstat()
            require(p.resolve() == p and stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
                    not s.st_mode & 0o022 and sha(p) == row['sha256'], 'immutable tool or system bytes differ: ' + str(p))
            rows[p] = row['sha256']
    require(rows.keys() == wanted.keys(), 'missing selected original bytes')
    launcher.CASE = SCRATCH
    return launcher, rows[ENGINE]


def environment():
    for name in ('home', 'temp', 'config'):
        (SCRATCH / name).mkdir(mode=0o700)
    return {'HOME': str(SCRATCH / 'home'), 'TMPDIR': str(SCRATCH / 'temp'),
            'ANDROID_USER_HOME': str(SCRATCH / 'home'), 'ANDROID_EMULATOR_HOME': str(SCRATCH / 'home'),
            'ANDROID_AVD_HOME': str(SCRATCH / 'android-avd'), 'XDG_CONFIG_HOME': str(SCRATCH / 'config'),
            'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            'ANDROID_SDK_ROOT': str(SDK), 'ANDROID_HOME': str(SDK),
            'LD_LIBRARY_PATH': '/usr/lib/x86_64-linux-gnu:/opt/android-sdk/emulator/lib64:/opt/android-sdk/emulator/lib64/qt/lib',
            'QT_QPA_PLATFORM': 'offscreen', 'ADB_SERVER_SOCKET': 'tcp:127.0.0.1:5037', 'ADB_LOCAL_TRANSPORT_MAX_PORT': str(int(PORT) + 2)}


def emulator_argv(avd):
    return [str(EMU), '-avd', avd, '-no-window', '-no-audio', '-no-metrics', '-no-snapshot', '-no-boot-anim', '-show-kernel',
            '-camera-back', 'none', '-camera-front', 'none', '-gpu', 'swiftshader_indirect', '-accel', 'on',
            '-cores', '2', '-memory', '2048', '-wipe-data', '-port', PORT, '-dns-server', '127.0.0.1',
            '-network-user-mode-options', RESTRICT, '-wifi-user-mode-options', RESTRICT,
            '-feature', 'VirtioVsockPipe']


def perform(argv, env, seconds=6):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, check=True, timeout=seconds, env=env, cwd=SCRATCH)
    require(len(result.stdout) <= 8192 and len(result.stderr) <= 8192, 'unexpected native response size')
    return result.stdout.strip()


def verify_emulator_version(env):
    # Vendor 37.x embeds these networking options but does not export them as
    # individual -help-* topics. Check the already byte-verified engine, then
    # exercise only the native version operation (no AVD can start here).
    require(0 < ENGINE.stat().st_size <= 64 * 1024 * 1024, 'unexpected headless engine size')
    flags = ENGINE.read_bytes()
    require(all(option in flags for option in (b'network_user_mode_options\x00', b'wifi_user_mode_options\x00',
                                               b'net=%s,restrict=%s')) and
            0 < FEATURES.stat().st_size <= 65536 and
            re.search(r'^VirtioVsockPipe = (?:on|off)$', FEATURES.read_text(), re.M),
            'pinned engine lacks the boot-only networking controls')
    result = subprocess.run([str(EMU), '-version'], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            timeout=10, env=env, cwd=SCRATCH, check=False)
    text = (result.stdout + '\n' + result.stderr).strip()
    print('emulator-version-readback: ' + json.dumps({'nativeExit': result.returncode, 'output': text[:1600]}), flush=True)
    require(result.returncode == 0 and 0 < len(text) <= 8192 and
            re.search(r'Android emulator version \d+\.\d+', text), 'engine version did not run without an AVD')


def parent_of(pid):
    return int(next(x.split()[1] for x in (Path('/proc') / str(pid) / 'status').read_text().splitlines()
                    if x.startswith('PPid:')))


def owned_engine(process, network):
    family = []
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        try:
            pid = int(p.name)
            if Path(os.readlink(p / 'exe')) == ENGINE:
                parent = parent_of(pid)
                require((pid == process.pid and parent == 1) or
                        (parent == process.pid and parent_of(parent) == 1), 'QEMU parent is not the owned launcher')
                require(p.stat().st_uid == 1000 and os.readlink(p / 'ns/net') == network, 'QEMU changed user or network namespace')
                fds = {os.readlink(f) for f in (p / 'fd').iterdir() if f.exists() or f.is_symlink()}
                require('/dev/kvm' in fds and any('kvm-vm' in fd or 'kvm-vcpu' in fd for fd in fds),
                        'QEMU has no actual KVM VM/VCPU descriptor')
                family.append((pid, parent))
        except (FileNotFoundError, ProcessLookupError):
            continue
    require(len(family) == 1 and process.poll() is None, 'expected exactly one live owned headless QEMU engine')
    return family[0]


def stop(proc):
    if proc is None:
        return None
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
    return proc.returncode


def log_tail(name):
    p = SCRATCH / name
    if p.is_file():
        with p.open('rb') as f:
            f.seek(max(0, p.stat().st_size - 12500))
            for line in f.read(12500).decode('utf-8', errors='replace').splitlines():
                print('native-log: ' + line[:2000], flush=True)


def boot(api, shell, env, network):
    avd = 'p0v3-api' + api
    shell.stage_official_avds(api, (avd,))
    emu = server = None
    try:
        with (SCRATCH / 'adb.log').open('xb') as log:
            server = subprocess.Popen([str(ADB), '-P', '5037', 'nodaemon', 'server'], stdin=subprocess.DEVNULL,
                                      stdout=log, stderr=log, env=env, cwd=SCRATCH, start_new_session=True)
        def adb(*args, seconds=6):
            require(server.poll() is None, 'diagnostic ADB server is not owned/live')
            return perform([str(ADB), '-P', '5037', *args], env, seconds)
        until = time.monotonic() + 12
        while True:
            require(server.poll() is None, 'owned foreground ADB exited before listening')
            with socket.socket() as endpoint:
                endpoint.settimeout(.2)
                if endpoint.connect_ex(('127.0.0.1', 5037)) == 0:
                    break
            require(time.monotonic() < until, 'diagnostic ADB startup timed out')
            time.sleep(.2)
        require(adb('devices') == 'List of devices attached', 'unexpected existing local Android transport')
        args = emulator_argv(avd)
        print('owned-emulator-argv: ' + json.dumps(args), flush=True)
        with (SCRATCH / 'emulator.log').open('xb') as log:
            emu = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                   env=env, cwd=SCRATCH, start_new_session=True)
        def prop(key):
            return adb('-s', SERIAL, 'shell', 'getprop', key)
        until = time.monotonic() + 440
        observed = None
        while time.monotonic() < until:
            require(emu.poll() is None, f'owned emulator exited before boot: {emu.returncode}')
            try:
                if prop('sys.boot_completed') == '1':
                    break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
            try:
                devices = adb('devices', seconds=3).splitlines()[1:]
                state = [line.split()[-1] for line in devices if line.split() and line.split()[0] == SERIAL]
                if state != observed:
                    print('owned-adb-transport-state: ' + json.dumps(state), flush=True)
                    observed = state
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        else:
            try:
                print('owned-adb-boot-timeout: ' + json.dumps({k: prop(k) for k in
                    ('sys.boot_completed', 'ro.build.version.sdk', 'ro.boot.qemu.avd_name',
                     'init.svc.bootanim', 'dev.bootcomplete')}), flush=True)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                print('owned-adb-boot-timeout: property readback unavailable (' + type(exc).__name__ + ')', flush=True)
            raise TimeoutError('isolated Android boot did not complete')
        require(adb('devices').splitlines() == ['List of devices attached', SERIAL + '\tdevice'],
                'not exactly one actual selected ADB transport')
        require(prop('ro.build.version.sdk') == api and prop('ro.kernel.qemu') == '1' and
                prop('ro.boot.qemu.avd_name') == avd, 'booted SDK/QEMU/AVD differs from owned slot')
        print('owned-serial-observation-before-fence: ' + json.dumps({'serial': SERIAL, 'sdk': api,
              'bootCompleted': '1', 'avd': avd}), flush=True)
        engine_pid, engine_parent = owned_engine(emu, network)
        receipt = dict(serial=SERIAL, bootCompleted='1', sdk=api, qemu='1', avd=avd, launcherPid=emu.pid,
                       enginePid=engine_pid, engineParent=engine_parent, kvmDescriptors=True)
        # Normal native shutdown is through this one original serial, not the host ADB server.
        adb('-s', SERIAL, 'emu', 'kill')
        receipt['emulatorExit'] = emu.wait(timeout=20)
        require(receipt['emulatorExit'] == 0, 'emulator did not acknowledge a clean stop')
        receipt['engineAbsent'] = not (Path('/proc') / str(engine_pid)).exists()
        require(receipt['engineAbsent'], 'owned engine still present after wait')
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if adb('devices') == 'List of devices attached':
                receipt['transportAbsent'] = True
                break
            time.sleep(.4)
        require(receipt.get('transportAbsent'), 'original Android transport did not disappear')
        return receipt
    finally:
        try:
            stop(emu)
        finally:
            stop(server)
            log_tail('emulator.log')
            log_tail('adb.log')


def main(args):
    api, host_network, group, m, entry, adb, emulator, system = args
    require(api in ('preflight', '34', '36') and group.isdecimal() and
            re.fullmatch(r'net:\[\d+\]', host_network), 'unexpected boot-only bootstrap')
    signals = (signal.SIGTERM, signal.SIGINT)
    for signum in signals:
        signal.signal(signum, interrupted)
    os.umask(0o077)
    # Native scratch and logs share capped tmpfs. The engine owns the global deadline.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    info = sandbox(host_network, int(group))
    info['hostVsockBlocked'] = deny_host_vsock()
    launcher, engine_sha = verified_primitives(m, entry, adb, emulator, api, system)
    SCRATCH.mkdir(mode=0o700)
    require(SCRATCH.resolve() == SCRATCH and SCRATCH.stat().st_uid == 1000 and
            stat.S_IMODE(SCRATCH.stat().st_mode) == 0o700, 'owned boot-only scratch not private')
    env = environment()
    if api == 'preflight':
        for level in ('34', '36'):
            launcher.CASE = SCRATCH / ('template-check-' + level)
            launcher.CASE.mkdir(mode=0o700)
            launcher.stage_official_avds(level, ('p0v3-api' + level,))
        verify_emulator_version(env)
        print('adb-version-readback: ' + perform([str(ADB), 'version'], env, 10), flush=True)
        receipt = {}
    else:
        receipt = boot(api, launcher, env, info['network'])
    require(isolation(host_network) == info['network'], 'diagnostic network changed')
    print(MARKER + json.dumps(dict(schemaVersion=1, scope='OFFLINE_ENGINEERING_ONLY', api=api,
                                 engineSha256=engine_sha, sandbox=info, **receipt), sort_keys=True), flush=True)


def interrupted(signum, _frame):
    raise RuntimeError(f'diagnostic interrupted by signal {signum}')


if __name__ == '__main__':
    main(sys.argv[1:])
