#!/usr/bin/env python3
r"""Run a trusted local browser witness on a fresh disposable no-NIC P0SITE.

Example (all executable/input paths absolute):
  python3 image/test-private-browser-transport.py RELEASE.qcow2 NEW_RUN \
    --planka-notice NOTICE --browser /abs/chromium-elf \
    --accept-disposable-qbt-notice -- /usr/bin/python3 /abs/guest_keycloak_browser.py \
      --fixture /tmp/p0-keycloak --phase first-use --chromium /abs/chromium-elf \
      --chromium-sha256 SHA256 --playwright-module /abs/node_modules/playwright

The trusted runner starts in NEW_RUN (private) with no interfaces except lo.
P0_BROWSER_URL is https://auth.p0.home.arpa; P0_BROWSER_LOGIN is labowner.
P0_BROWSER_EXECUTABLE is the selected Chromium; the named runner also requires
its explicit ELF path and independent SHA-256. No proxy or TLS bypass.
P0_BROWSER_FIXTURE (/tmp/p0-keycloak) aliases NEW_RUN/keycloak. It contains
protected site.json, identity-ca.pem, initial.txt (exact owner-access format)
and a generated replacement.txt. Import only identity-ca.pem in a fresh
profile under the namespace's private tmpfs /tmp (not under the durable
fixture). initial.txt is removed after the run. Preserve intent/results
and restrict access to the remaining fixture; the runner can write the TOTP
shown by Chromium, not a server-side secret export. Runner stdout/stderr are
discarded. Never retry first-use on a previously used site; this launcher
accepts no existing site at all. Reboot/restore custody is outside this CLI.
Exit 0 means the runner exited 0 and the test disk shut down cleanly;
application assertions are the runner's responsibility. Never pass real accounts.
"""

import argparse
import asyncio
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
from ovmf_test import FIRMWARE, diagnostics, powerdown

HOST = 'auth.p0.home.arpa'
PORT = 443
USER = 'labowner'
LOOP = '127.0.0.1'
GUEST = Path(__file__).resolve().parent / 'tests/private-browser-transport.sh'
HEADER = struct.Struct('!cII')
CHUNK = 16384
STREAMS = 24
SITE_BYTES = 96 * 1024**3
FIXTURE_ALIAS = Path('/tmp/p0-keycloak')
UUID = rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
SUBJECT = rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n?'


class TransportError(RuntimeError):
    pass


def require(ok, stage):
    if not ok:
        raise TransportError(stage)


def quiet(argv, stage, *, capture=False, timeout=60, env=None):
    result = subprocess.run(list(map(str, argv)), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout, env=env)
    require(result.returncode == 0, stage)
    return result.stdout


def private_file(path, content):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(content)


def handoff(payload, work):
    password, subject, ca = payload.split(b'\n', 2)
    require(re.fullmatch(rb'[a-f0-9]{64}', password) and re.fullmatch(SUBJECT, subject)
            and len(ca) <= 8192 and re.fullmatch(CERT, ca), 'invalid disposable handoff')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca.decode('ascii'))
    require(ctx.cert_store_stats() == {'x509': 1, 'crl': 0, 'x509_ca': 1}, 'handoff must contain one public CA')
    fixture = work / 'keycloak'
    fixture.mkdir(mode=0o700)
    fixture.chmod(0o700)
    site = {'schemaVersion': 1, 'disposable': True, 'ownerLogin': USER, 'ownerEmail': 'labowner@p0.invalid',
            'subject': subject.decode('ascii'), 'caSha256': hashlib.sha256(ca).hexdigest()}
    private_file(fixture / 'site.json', json.dumps(site).encode() + b'\n')
    private_file(fixture / 'identity-ca.pem', ca)
    private_file(fixture / 'initial.txt', b'login=labowner\ninitial-password=' + password + b'\n')
    while (replacement := secrets.token_hex(32).encode()) == password:
        pass
    private_file(fixture / 'replacement.txt', replacement + b'\n')
    FIXTURE_ALIAS.mkdir(mode=0o700)
    quiet(['mount', '--bind', fixture, FIXTURE_ALIAS], 'cannot bind the short owner-private fixture path')


async def frame(reader):
    op, stream, size = HEADER.unpack(await reader.readexactly(HEADER.size))
    require(size <= CHUNK, 'oversized virtio frame')
    return op, stream, await reader.readexactly(size)


class Bridge:
    def __init__(self, rx, tx):
        self.rx, self.tx = rx, tx
        self.streams = {}
        self.tasks = set()
        self.next_id = 1
        self.failure = asyncio.get_running_loop().create_future()

    async def send(self, op, stream, payload=b''):
        # One synchronous write per frame; the shared writer preserves ordering.
        self.tx.write(HEADER.pack(op, stream, len(payload)) + payload)
        try:
            await asyncio.wait_for(self.tx.drain(), 5)
        except (OSError, TimeoutError):
            if not self.failure.done():
                self.failure.set_result(None)
            raise

    def accept(self, rx, tx):
        if len(self.tasks) >= STREAMS:
            tx.close()
            return
        task = asyncio.create_task(self.client(rx, tx))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def client(self, rx, tx):
        sid = self.next_id
        self.next_id += 1
        done = asyncio.Event()
        self.streams[sid] = (tx, done)
        eof = False
        try:
            await self.send(b'O', sid)
            while (data := await asyncio.wait_for(rx.read(CHUNK), 120)):
                await self.send(b'D', sid, data)
            await self.send(b'F', sid)
            await asyncio.wait_for(done.wait(), 120)
            eof = True
        except (OSError, TimeoutError):
            pass
        finally:
            live = self.streams.pop(sid, None)
            tx.close()
            if live is not None and not eof:
                with suppress(OSError, TimeoutError):
                    await self.send(b'R', sid)

    async def receive(self):
        while True:
            op, sid, data = await frame(self.rx)
            require(0 < sid < self.next_id and ((op == b'D' and data) or
                    (op in (b'F', b'R') and not data)), 'invalid virtio stream frame')
            if sid not in self.streams:  # late bytes crossing a reset
                continue
            tx, done = self.streams[sid]
            try:
                if op == b'R':
                    self.streams.pop(sid)
                    tx.close()
                    done.set()
                elif op == b'F':
                    require(not done.is_set(), 'duplicate guest half-close')
                    tx.write_eof()
                    done.set()
                else:
                    require(not done.is_set(), 'guest data after half-close')
                    tx.write(data)
                    await asyncio.wait_for(tx.drain(), 5)
            except (OSError, TimeoutError):
                # A client that hangs or closes only kills its own stream.
                self.streams.pop(sid, None)
                tx.close()
                done.set()
                await self.send(b'R', sid)

    async def close(self):
        tasks = list(self.tasks)
        self.streams.clear()  # no resets needed; the whole channel is closing
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.tx.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(self.tx.wait_closed(), 5)


def namespace_setup(work, outer_net):
    require(os.getuid() == 0 and os.readlink('/proc/self/ns/net') != outer_net and os.getpid() == 1,
            'refusing to set up a listener outside its private PID/network namespace')
    links = json.loads(quiet(['ip', '-j', 'link'], 'cannot inspect namespace links', capture=True))
    require([link['ifname'] for link in links] == ['lo'], 'unexpected link in browser namespace')
    quiet(['ip', 'link', 'set', 'lo', 'up'], 'cannot enable private loopback')
    # Non-root runner, with no ambient capabilities, can connect to loopback:443.
    Path('/proc/sys/net/ipv4/ip_unprivileged_port_start').write_text('443\n')
    private_file(work / 'hosts', f'127.0.0.1 localhost {HOST}\n::1 localhost\n'.encode())
    private_file(work / 'nsswitch', b'passwd: files\ngroup: files\nhosts: files\n')
    for source, target in (('hosts', '/etc/hosts'), ('nsswitch', '/etc/nsswitch.conf')):
        quiet(['mount', '--bind', work / source, target], 'cannot install private name resolution')
        quiet(['mount', '-o', 'remount,bind,ro', target], 'cannot protect private name resolution')
    # Chromium's process-singleton UNIX socket cannot use the long work path.
    # Its short /tmp is a private, in-memory mount, not the host's /tmp.
    quiet(['mount', '-t', 'tmpfs', '-o', 'mode=1777,nosuid,nodev,noexec,size=512m', 'tmpfs', '/tmp'],
          'cannot create a short private Chromium temp directory')
    quiet(['mount', '-t', 'tmpfs', '-o', 'mode=0755,nosuid,nodev,noexec,size=8m', 'tmpfs', '/run'],
          'cannot hide host runtime sockets from the witness')
    require(not json.loads(quiet(['ip', '-j', 'route'], 'cannot inspect private routes', capture=True)),
            'unexpected route in browser namespace')


def runner_env(work, browser):
    home = work / 'browser-home'
    home.mkdir(mode=0o700)
    return {'HOME': str(home), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'TMPDIR': '/tmp', 'XDG_CONFIG_HOME': str(home / 'config'),
           'XDG_CACHE_HOME': str(home / 'cache'), 'XDG_DATA_HOME': str(home / 'data'),
           'PYTHONDONTWRITEBYTECODE': '1', 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1',
           'P0_BROWSER_URL': f'https://{HOST}', 'P0_BROWSER_LOGIN': USER,
           'P0_BROWSER_EXECUTABLE': str(browser), 'P0_BROWSER_FIXTURE': str(FIXTURE_ALIAS),
           'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/no-session-bus',
           'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/tmp/no-system-bus'}


async def connect(path, seconds):
    end = time.monotonic() + seconds
    while True:
        try:
            return await asyncio.open_unix_connection(path)
        except (FileNotFoundError, ConnectionRefusedError):
            require(time.monotonic() < end, 'QEMU virtio socket did not appear')
            await asyncio.sleep(0.1)


async def isolated(work, outer_net, browser, boot_budget, runner_budget, command):
    namespace_setup(work, outer_net)
    rx, tx = await connect(work / 'browser.sock', boot_budget)
    bridge = Bridge(rx, tx)
    receiver = runner_wait = None
    try:
        try:
            op, sid, data = await asyncio.wait_for(frame(rx), boot_budget)
        except (TimeoutError, asyncio.IncompleteReadError):
            raise TransportError('no guest handoff: check disposable boot, commissioning, TLS and virtio readiness') from None
        require(op == b'H' and sid == 0, 'missing first virtio handoff frame')
        handoff(data, work)
        del data
        env = runner_env(work, browser)
        async with await asyncio.start_server(bridge.accept, LOOP, PORT, limit=CHUNK * 2) as listener:
            require(listener.sockets[0].getsockname() == (LOOP, PORT), 'wrong listener')
            receiver = asyncio.create_task(bridge.receive())
            # UID/GID map to the original host owner, not host root. Remap to
            # non-root in the child; its net/mount capabilities vanish on exec.
            proc = await asyncio.create_subprocess_exec(
                'unshare', '-U', '--map-user=1000', '--map-group=1000',
                'setpriv', '--no-new-privs', '--', *command,
                cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            runner_wait = asyncio.create_task(proc.wait())
            done, _ = await asyncio.wait((runner_wait, receiver, bridge.failure), timeout=runner_budget,
                                         return_when=asyncio.FIRST_COMPLETED)
            require(done and runner_wait in done and receiver not in done and bridge.failure not in done,
                    'browser runner timed out or virtio relay failed')
            require(runner_wait.result() == 0, 'browser runner failed; inspect its redacted result record')
    finally:
        for task in (receiver, runner_wait):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        await bridge.close()


def policy(notice):
    with notice.open('rb') as source:
        content = source.read(2049).decode('utf-8')
    require(len(content.encode()) <= 2048 and content.strip() and
            all(c == '\n' or (c.isprintable() and c not in '<>') for c in content),
            'expected a short, public disposable Planka notice')
    return ('P0-COMMISSION-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
            'qbittorrent=accept-notice\n' + content.rstrip('\n') + '\n').encode()


def new_site(work):
    disk = work / 'site.raw'
    with disk.open('xb') as stream:
        stream.truncate(SITE_BYTES)
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                and st.st_uid == os.getuid() and st.st_blocks == 0, 'site must be a new standalone sparse file')
    quiet(['/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E', 'root_owner=0:0,root_perms=0700', disk],
          'cannot format new disposable site')
    uuid = quiet(['/usr/sbin/blkid', '-p', '-s', 'UUID', '-o', 'value', disk], 'cannot identify new site', capture=True).strip()
    require(re.fullmatch(UUID, uuid), 'invalid new site UUID')
    return disk, uuid.decode('ascii')


def watch_shutdown(console, evidence):
    # Never store or print a raw serial line; only retain fixed shutdown flags.
    for line in iter(lambda: console.readline(16384), b''):
        if re.search(rb'Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.', line):
            evidence.add('site-unmounted')
        if b'System Power Off' in line:
            evidence.add('system-power-off')


def stop(proc, qmp, seconds):
    try:
        require(proc.poll() is None, 'QEMU exited before controlled shutdown')
        powerdown(qmp)
        require(proc.wait(timeout=seconds) == 0, 'QEMU shutdown failed')
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def launch(args, command):
    require(os.getuid() != 0, 'run as the unprivileged owner, not root')
    image = args.image.resolve(strict=True)
    work = args.run.parent.resolve(strict=True) / args.run.name
    browser = args.browser.resolve(strict=True)
    require(image.is_file() and os.access(browser, os.X_OK) and browser.is_file(), 'expected release image and selected Chromium')
    with browser.open('rb') as executable:
        require(executable.read(4) == b'\x7fELF', 'choose the actual Chromium ELF, not its shell wrapper')
    require(all(not any(c in str(p) for c in ',\n\r') for p in (image, work)) and
            len(os.fsencode(work / 'browser.sock')) < 108, 'QEMU path is too long or contains a reserved character')
    require(args.accept_disposable_qbt_notice, 'requires explicit acceptance for this disposable site only')
    require(1 <= args.cpus <= 8 and 512 <= args.memory_mib <= 65536 and
            1 <= args.boot_seconds <= 14400 and 1 <= args.runner_seconds <= 14400 and
            1 <= args.shutdown_seconds <= 900, 'out-of-range witness budget')
    info = json.loads(quiet(['qemu-img', 'info', '-f', 'qcow2', '--output=json', image],
                            'cannot inspect release QCOW2', capture=True))
    require('backing-filename' not in info and 'data-file' not in info['format-specific']['data'],
            'expected standalone read-only release QCOW2')
    commission = policy(args.planka_notice)
    before = image.stat()
    work.mkdir(mode=0o700)
    work.chmod(0o700)  # clear inherited setgid
    disk, uuid = new_site(work)
    qmp, serial, vars_file = (work / name for name in ('qmp.sock', 'browser.sock', 'vars.fd'))
    shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', vars_file)
    vm = ['qemu-system-x86_64', '-name', 'p0-disposable-browser', '-nodefaults', '-machine', 'q35,accel=kvm',
          '-cpu', 'host', '-m', str(args.memory_mib), '-smp', str(args.cpus), '-display', 'none', '-monitor', 'none',
          '-nic', 'none', '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', 'stdio',
          '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
          '-drive', f'if=pflash,format=raw,file={vars_file}',
          '-drive', f'if=virtio,format=qcow2,readonly=on,file={image}', '-drive', f'if=virtio,format=raw,file={disk}',
          '-device', 'virtio-serial-pci,id=browser_bus', '-chardev', f'socket,id=browser,path={serial},server=on,wait=off',
          '-device', 'virtserialport,bus=browser_bus.0,chardev=browser,name=p0.disposable.browser']
    vm += diagnostics(uuid, GUEST, args.boot_seconds + args.runner_seconds + 180,
                      observer_args=(args.boot_seconds,), independent=True,
                      public_credentials={'p0-commission-v1': commission}, import_credentials=('p0-commission-v1',))
    ns = ['unshare', '-Urnmpf', '--mount-proc', '--kill-child', '--propagation', 'private',
          sys.executable, '-B', str(Path(__file__).resolve()), '--isolated', str(work),
          os.readlink('/proc/self/ns/net'), str(browser), str(args.boot_seconds), str(args.runner_seconds), *command]
    with subprocess.Popen(vm, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as guest:
        evidence = set()
        drain = threading.Thread(target=watch_shutdown, args=(guest.stdout, evidence), daemon=True)
        drain.start()
        try:
            with subprocess.Popen(ns, stdin=subprocess.DEVNULL) as witness:
                try:
                    while witness.poll() is None:
                        require(guest.poll() is None, 'QEMU exited during private browser witness')
                        time.sleep(0.25)
                    require(witness.returncode == 0, 'private browser witness did not finish successfully')
                finally:
                    if witness.poll() is None:
                        witness.kill()  # --kill-child tears down the PID namespace (including Chromium)
                        witness.wait()
        except BaseException:
            if guest.poll() is None:
                with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                    stop(guest, qmp, args.shutdown_seconds)
            raise
        else:
            stop(guest, qmp, args.shutdown_seconds)
            drain.join(5)
            require(evidence == {'site-unmounted', 'system-power-off'}, 'missing clean guest unmount and power-off')
        finally:
            (work / 'keycloak' / 'initial.txt').unlink(missing_ok=True)
            shutil.rmtree(work / 'browser-home', ignore_errors=True)
    quiet(['/usr/sbin/e2fsck', '-fn', disk], 'disposable test disk did not pass offline filesystem check', timeout=300)
    after = image.stat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(all(getattr(before, key) == getattr(after, key) for key in fields), 'release image changed')
    print('Private no-NIC browser runner exited successfully; disposable disk checked clean.')


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        if sys.argv[1:2] == ['--isolated']:
            work, net, browser, boot, runner, *command = sys.argv[2:]
            asyncio.run(isolated(Path(work), net, Path(browser), int(boot), int(runner), command))
            return 0
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        parser.add_argument('image', type=Path, help='standalone trusted test release QCOW2 (always read-only)')
        parser.add_argument('run', type=Path, help='new owner-only directory; no existing site disk is accepted')
        parser.add_argument('--planka-notice', type=Path, required=True)
        parser.add_argument('--accept-disposable-qbt-notice', action='store_true')
        parser.add_argument('--browser', type=Path, required=True, help='explicit local Chromium executable')
        parser.add_argument('--cpus', type=int, default=8)
        parser.add_argument('--memory-mib', type=int, default=32768)
        parser.add_argument('--boot-seconds', type=int, default=1800)
        parser.add_argument('--runner-seconds', type=int, default=300)
        parser.add_argument('--shutdown-seconds', type=int, default=180)
        argv = sys.argv[1:]
        if '--' not in argv:
            if '-h' in argv or '--help' in argv:
                parser.parse_args(argv)
            parser.error('append -- followed by the absolute path to the trusted local runner executable and its arguments')
        cut = argv.index('--')
        args, command = parser.parse_args(argv[:cut]), argv[cut + 1:]
        require(command and Path(command[0]).is_absolute() and os.access(command[0], os.X_OK),
                'expected absolute executable path for the trusted local runner')
        signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
        launch(args, command)
        return 0
    except TransportError as exc:
        # TransportError here only carries fixed messages. Do not emit subprocess
        # exceptions with arguments, raw protocol values or browser diagnostics.
        print(f'private browser transport: {exc}', file=sys.stderr)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, asyncio.IncompleteReadError, KeyboardInterrupt):
        print('private browser transport: local setup, I/O or shutdown failure', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
