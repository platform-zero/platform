"""Disposable OVMF test transport. Never installed in the appliance."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import shlex
import shutil
import socket
import subprocess
import time

FIRMWARE = Path('/usr/share/OVMF')


def need(condition, error):
    if not condition:
        raise RuntimeError(error)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def call(args, *, failure=None, capture=False, timeout=120):
    args = list(map(str, args))
    print('+', shlex.join(args), flush=True)
    result = subprocess.run(args, capture_output=capture or failure is not None, text=True, timeout=timeout)
    if failure is None:
        result.check_returncode()
    else:
        need(result.returncode != 0 and failure in result.stderr, 'command did not fail for expected reason')
        print(result.stderr.strip(), flush=True)
    return result.stdout


def powerdown(path, *, deadline=None):
    with socket.socket(socket.AF_UNIX) as conn:
        def check_deadline():
            if deadline is not None:
                remaining = deadline - time.monotonic()
                need(remaining > 0, 'QMP timed out')
                conn.settimeout(min(4, remaining))

        conn.settimeout(4)
        check_deadline()
        conn.connect(str(path))
        with conn.makefile('rwb') as wire:
            pending = b''

            def receive():
                nonlocal pending
                if deadline is None:
                    return wire.readline()
                check_deadline()
                while b'\n' not in pending:
                    check_deadline()
                    block = wire.read1(4096)
                    need(block and len(pending) + len(block) <= 65536, 'invalid QMP framing')
                    pending += block
                line, pending = pending.split(b'\n', 1)
                return line

            receive()
            for command in ('qmp_capabilities', 'system_powerdown'):
                check_deadline()
                wire.write(json.dumps({'execute': command}).encode() + b'\n')
                wire.flush()
                while True:
                    reply = json.loads(receive())
                    need('error' not in reply, f'QMP {command} failed')
                    if 'return' in reply:
                        break


def diagnostics(phase, observer, seconds=60, observe_mount=False, *, observer_args=(),
                independent=False, public_credentials=None, import_credentials=(), observer_uart=False,
                hold_prepare=False):
    arguments = (phase, *map(str, observer_args))
    need(all(re.fullmatch(r'[a-zA-Z0-9_-]+', arg) for arg in arguments), 'invalid observer argument')
    public_credentials = public_credentials or {}
    # Only public, disposable test data may be encoded into QEMU argv/SMBIOS.
    need(all(re.fullmatch(r'p0-[a-z0-9-]+', key) and key not in ('p0-cold-script', 'p0-cold-body')
             for key in (*public_credentials, *import_credentials)), 'invalid test credential name')
    imports = ''.join(f'ImportCredential={key}\n' for key in import_credentials)
    if independent:
        ordering = 'Wants=var-lib-p0.mount\nAfter=var-lib-p0.mount'
    elif observe_mount:
        ordering = 'Requires=var-lib-p0.mount\nAfter=var-lib-p0.mount p0-site-prepare.service'
    else:
        ordering = 'Requires=p0-appliance.service\nAfter=p0-appliance.service'
    outputs = ('Environment=P0_OBSERVER_UART=1\nStandardOutput=null\nStandardError=null'
               if observer_uart else 'StandardOutput=journal+console\nStandardError=journal+console')
    unit = f'''[Unit]
Description=Disposable guest observer
ConditionPathExists=!/etc/initrd-release
{ordering}
[Service]
Type=oneshot
LoadCredential=p0-cold-script
{imports}ExecStart=/bin/bash %d/p0-cold-script {' '.join(arguments)}
SyslogIdentifier=p0-cold-observer
{outputs}
TimeoutStartSec={seconds}
'''
    values = {'systemd.extra-unit.p0-cold-observe.service': unit.encode(),
              'systemd.unit-dropin.multi-user.target': b'[Unit]\nWants=p0-cold-observe.service\n',
              'p0-cold-script': observer.read_bytes(), **public_credentials}
    if hold_prepare:
        # Component-only smoke on an empty, uncommissioned disk. Never satisfy
        # the readiness dependency of the regular application graph.
        need(independent and not public_credentials and not import_credentials, 'not an isolated component smoke')
        values['systemd.unit-dropin.p0-site-prepare.service'] = (
            b'[Service]\nExecStart=\nExecStart=/usr/bin/sleep 3600\nTimeoutStartSec=1800\n')
    # QEMU combines the strings into a single SMBIOS type 11 structure. Sizing
    # each credential independently misses a failed early boot on multi-helper cases.
    def oem_strings():
        return [f'io.systemd.credential.binary:{name}={base64.b64encode(value).decode("ascii")}'
                for name, value in values.items()]

    def footprint(rows):
        return 6 + sum(len(s) + 1 for s in rows)  # 5 header bytes + final NUL

    rows = oem_strings()
    if footprint(rows) > 16 * 1024:
        # Keep large observer credentials well below the firmware's SMBIOS table
        # limit. The separately supplied commission policy also uses type 11.
        # Compact only the *public observer*, not policy or handoff bytes. Unpack
        # fully and check the original hash before invoking Bash with the original argv.
        raw = values['p0-cold-script']
        # Keep the gzip stream in its own binary credential so it crosses
        # SMBIOS base64-encoded once, not twice inside a shell heredoc.
        values['p0-cold-body'] = gzip.compress(raw, mtime=0)
        values['systemd.extra-unit.p0-cold-observe.service'] = unit.replace(
            'LoadCredential=p0-cold-script\n', 'LoadCredential=p0-cold-script\nLoadCredential=p0-cold-body\n').encode()
        values['p0-cold-script'] = f'''#!/bin/bash
set -euo pipefail
umask 077
d=$(/usr/bin/mktemp -d)
trap '/usr/bin/rm -rf -- "$d"' EXIT
/usr/bin/gzip -dc < "$CREDENTIALS_DIRECTORY/p0-cold-body" > "$d/observer"
(cd "$d" && /usr/bin/sha256sum --check --status <<'P0_SHA'
{hashlib.sha256(raw).hexdigest()}  observer
P0_SHA
)
/bin/bash "$d/observer" "$@"
'''.encode('ascii')
        rows = oem_strings()
    need(footprint(rows) <= 65535, 'public observer credentials exceed SMBIOS table capacity')
    return [arg for row in rows for arg in ('-smbios', 'type=11,value=' + row)]


_UNMOUNT = re.compile(r'Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.')


def filtered_console(p, qmp, serial, marker, boot_seconds, shutdown_seconds, project):
    """Drain serial without ever writing unprojected guest console bytes to disk."""
    evidence = None
    unmounted = powered_off = False
    pending = b''
    overlong = False
    deadline = time.monotonic() + boot_seconds
    with serial.open('x', buffering=1) as log:
        while time.monotonic() < deadline:
            if not select.select([p.stdout], [], [], min(0.25, max(0, deadline - time.monotonic())))[0]:
                continue
            data = os.read(p.stdout.fileno(), 65536)
            if not data:
                break
            # Only complete, bounded records may match. Discard the rest of an
            # overlong line, not just its prefix.
            parts = data.split(b'\n')
            for part in parts[:-1]:
                if not overlong and len(pending) + len(part) <= 16384:
                    line = (pending + part).decode(errors='replace').rstrip('\r')
                    if _UNMOUNT.search(line):
                        log.write('P0-TRANSPORT site-unmounted\n'); unmounted = True
                    if 'System Power Off' in line:
                        log.write('P0-TRANSPORT system-power-off\n'); powered_off = True
                    projected = project(line)
                    if projected is not None:
                        log.write(projected + '\n')
                        if evidence is None and projected.startswith(marker):
                            evidence = projected
                            powerdown(qmp)
                            deadline = time.monotonic() + shutdown_seconds
                pending = b''
                overlong = False
            pending += parts[-1]
            if len(pending) > 16384:
                pending = b''
                overlong = True
    need(evidence is not None, f'guest exited or timed out before observation: {serial}')
    need(p.wait(timeout=max(1, deadline - time.monotonic())) == 0, 'unclean QEMU shutdown')
    # If the mount failed, there is nothing to unmount; the caller still rejects
    # the missing mount witness. Do not mistake a failed mount for a dirty disk.
    need(powered_off and (unmounted or evidence.endswith(' mount-error')), f'missing clean shutdown: {serial}')
    return evidence


class BoundedLines:
    """Frame LF records independently for each UART; never match a torn line."""

    def __init__(self):
        self.pending = b''
        self.overlong = False

    def feed(self, data):
        *complete, tail = data.split(b'\n')
        for part in complete:
            if not self.overlong and len(self.pending) + len(part) <= 16384:
                yield self.pending + part
            self.pending = b''
            self.overlong = False
        if not self.overlong and len(self.pending) + len(tail) <= 16384:
            self.pending += tail
        else:
            self.pending = b''
            self.overlong = True


def collect_observer(p, wire, qmp, records, console, marker, boot_seconds, shutdown_seconds, project,
                     unmount=_UNMOUNT):
    evidence = None
    unmounted = powered_off = False
    budget = 16 * 1024**2  # accommodates even per-unit trace projections for a full plan
    deadline = time.monotonic() + boot_seconds
    with selectors.DefaultSelector() as poll:
        poll.register(wire, selectors.EVENT_READ, BoundedLines())
        poll.register(p.stdout, selectors.EVENT_READ, BoundedLines())
        while poll.get_map():
            need(p.poll() in (None, 0), 'unclean QEMU shutdown')
            remaining = deadline - time.monotonic()
            need(remaining > 0, 'ACPI shutdown timed out' if evidence else 'observer timed out')
            for key, _ in poll.select(min(remaining, 0.25)):
                data = os.read(key.fd, 65536)
                observer = key.fileobj is wire
                if not data:
                    poll.unregister(key.fileobj)
                    need(not observer or not (key.data.pending or key.data.overlong), 'truncated observer frame')
                    continue
                if observer:
                    budget -= len(data)
                    need(budget >= 0, 'observer byte budget exceeded')
                for raw in key.data.feed(data):
                    line = raw.decode('ascii', errors='replace')
                    if not observer:
                        if not unmounted and unmount.search(line):
                            console.write('P0-TRANSPORT site-unmounted\n')
                            unmounted = True
                        if not powered_off and 'System Power Off' in line:
                            console.write('P0-TRANSPORT system-power-off\n')
                            powered_off = True
                        continue
                    projected = project(line)
                    if projected is not None:
                        records.write(projected + '\n')
                        if evidence is None and projected.startswith(marker):
                            try:
                                powerdown(qmp, deadline=min(deadline, time.monotonic() + 4))
                            except (OSError, ValueError, RuntimeError):
                                raise RuntimeError('ACPI powerdown request failed') from None
                            evidence = projected
                            deadline = time.monotonic() + shutdown_seconds
        try:
            need(p.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'unclean QEMU shutdown')
        except subprocess.TimeoutExpired:
            raise RuntimeError('ACPI shutdown timed out' if evidence else 'observer timed out') from None
        need(evidence is not None, 'guest exited before observation')
    need(powered_off and (unmounted or evidence.endswith(' mount-error')), 'missing clean shutdown')
    return evidence


def boot_observer(args, qmp, serial, console, marker, boot_seconds, shutdown_seconds, project,
                  unmount=_UNMOUNT):
    # An inherited write-only pipe is the second UART's output backend. No FIFO,
    # guest-input endpoint, raw output file or pathname for another peer to open.
    need(not qmp.exists() and not qmp.is_symlink(), 'QMP path already exists')
    with serial.open('x', buffering=1) as records, console.open('x', buffering=1) as shutdown:
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as wire, os.fdopen(write_fd, 'wb') as sender:
            args = [*args, '-chardev', f'file,id=observer,path=/proc/self/fd/{write_fd}',
                    '-serial', 'chardev:observer']
            try:
                p = subprocess.Popen(args, pass_fds=(write_fd,), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                with p.stdout:
                    try:
                        sender.close()  # host must not keep the write end alive
                        return collect_observer(p, wire, qmp, records, shutdown, marker,
                                                boot_seconds, shutdown_seconds, project, unmount)
                    finally:
                        if p.poll() is None and qmp.is_socket():
                            # A rejected observation is not license to cut power to
                            # a mounted site. Try ACPI and drain both UARTs (without
                            # publishing any records); never promote cleanup to a PASS.
                            end = time.monotonic() + shutdown_seconds
                            try:
                                powerdown(qmp, deadline=min(end, time.monotonic() + 4))
                                with selectors.DefaultSelector() as drain:
                                    for stream in (wire, p.stdout):
                                        drain.register(stream, selectors.EVENT_READ)
                                    while p.poll() is None and time.monotonic() < end:
                                        for key, _ in drain.select(min(0.25, max(0, end - time.monotonic()))):
                                            if not os.read(key.fd, 65536):
                                                drain.unregister(key.fileobj)
                            except (OSError, RuntimeError, ValueError):
                                pass
                        if p.poll() is None:
                            p.terminate()
                            try:
                                p.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                p.kill()
                                p.wait()
            finally:
                qmp.unlink(missing_ok=True)


def boot(w, root, disk, name, marker, phase=None, while_running=None, observer=None, memory_mib=2048,
         boot_seconds=150, observe_mount=False, *, cpus=2, observer_seconds=60, observer_args=(),
         independent=False, public_credentials=None, import_credentials=(), serial_project=None,
         shutdown_seconds=35, site_format='raw', observer_uart=False, hold_prepare=False,
         check_payload=None):
    # Report-only experiments may use a new private qcow2 overlay above an image-only cache.
    # Blank-disk and independent cold-restore witnesses always use standalone raw P0SITE.
    need(site_format in ('raw', 'qcow2'), 'unsupported disposable site format')
    if hold_prepare:
        need(phase and observer and site_format == 'raw' and not while_running, 'invalid component smoke')
    if observer_uart:
        need(phase and observer and serial_project and not while_running, 'invalid dedicated observer boot')
        need(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', name) and
             all(c not in str(path) for path in (w, root, disk) for c in ',\n\r'), 'unsafe observer boot path')
    qmp = w / (name + '.sock')
    need(len(os.fsencode(qmp)) < 108, 'run path too long for QMP socket')
    variables = w / (name + '.vars.fd')
    if observer_uart:
        with variables.open('xb') as dst, (FIRMWARE / 'OVMF_VARS_4M.fd').open('rb') as src:
            shutil.copyfileobj(src, dst)
    else:
        shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', variables)
    serial = w / (name + '.serial.log')
    args = ['qemu-system-x86_64', '-name', 'p0-canonical-' + name, '-nodefaults', '-machine', 'q35,accel=kvm',
            '-cpu', 'host', '-m', str(memory_mib), '-smp', str(cpus), '-display', 'none', '-monitor', 'none', '-nic', 'none',
            '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', 'stdio' if serial_project else f'file:{serial}',
            '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
            '-drive', f'if=pflash,format=raw,file={variables}',
            '-drive', f'if=virtio,format=qcow2,readonly=on,file={root}', '-drive', f'if=virtio,format={site_format},file={disk}']
    unmount = _UNMOUNT
    if check_payload is not None:
        need(observer_uart and independent and phase in ('services', 'workplace') and
             hold_prepare == (phase == 'services') and site_format == 'raw' and
             all(c not in str(check_payload) for c in ',\n\r'), 'invalid runtime check')
        if phase == 'workplace':
            unmount = re.compile(r'Unmounted .*work\.mount.* /work\.')
        args += ['-drive', f'if=virtio,format=raw,readonly=on,file={check_payload}']
    if phase:
        args += diagnostics(phase, observer, observer_seconds, observe_mount, observer_args=observer_args,
                            independent=independent, public_credentials=public_credentials,
                            import_credentials=import_credentials, observer_uart=observer_uart, hold_prepare=hold_prepare)
    need(not (serial_project and while_running), 'filtered boot does not support a live callback')
    recorded = ['='.join(arg.split('=', 3)[:3]) + '=<omitted>'
                if serial_project and arg.startswith('type=11,value=io.systemd.credential.')
                else arg for arg in args]
    if observer_uart:
        recorded += ['-chardev', 'file,id=observer,path=/proc/self/fd/<inherited-write-end>',
                     '-serial', 'chardev:observer']
    with (w / (name + '.command.json')).open('x' if observer_uart else 'w') as command:
        command.write(json.dumps(recorded, indent=2) + '\n')
    print(f'boot {name} ({"observer" if phase else "release only"}): {serial}', flush=True)
    if observer_uart:
        evidence = boot_observer(args, qmp, serial, w / (name + '.console.log'), marker,
                                 boot_seconds, shutdown_seconds, serial_project, unmount)
        print(evidence, flush=True)
        return evidence
    with (w / (name + '.qemu.log')).open('xb') as errors:
        p = subprocess.Popen(args, stdout=subprocess.PIPE if serial_project else errors, stderr=errors)
        try:
            if serial_project:
                evidence = filtered_console(p, qmp, serial, marker, boot_seconds, shutdown_seconds, serial_project)
                print(evidence, flush=True)
                return evidence
            deadline = time.monotonic() + boot_seconds
            while time.monotonic() < deadline:
                need(p.poll() is None, f'QEMU exited before observation: {serial}')
                if serial.exists():
                    lines = serial.read_bytes().decode(errors='replace').split('\n')[:-1]
                    need(not any('Canonical observer failed at line' in line for line in lines), f'guest observer failed: {serial}')
                    matches = [line for line in lines if marker in line]
                    if matches:
                        evidence = matches[-1].rstrip('\r')
                        break
                time.sleep(0.25)
            else:
                raise RuntimeError(f'guest {name} timed out; see {serial}')
            if while_running:
                while_running()
            powerdown(qmp)
            need(p.wait(timeout=shutdown_seconds) == 0, 'unclean QEMU shutdown')
            log = serial.read_text(errors='replace')
            need(_UNMOUNT.search(log) and 'System Power Off' in log,
                 f'missing clean site unmount and shutdown: {serial}')
        finally:
            if p.poll() is None:
                try:
                    powerdown(qmp)
                    if serial_project:
                        # Even on observation failure, drain the console (without
                        # saving it) so ACPI shutdown cannot block on a full pipe.
                        deadline = time.monotonic() + shutdown_seconds
                        while remaining := max(0, deadline - time.monotonic()):
                            if not select.select([p.stdout], [], [], remaining)[0] or not os.read(p.stdout.fileno(), 65536):
                                break
                        p.wait(timeout=max(0, deadline - time.monotonic()))
                    else:
                        p.wait(timeout=10)
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                    p.terminate()
                    try:
                        p.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
            if p.stdout is not None:
                p.stdout.close()
            qmp.unlink(missing_ok=True)
    print(evidence, flush=True)
    return evidence
