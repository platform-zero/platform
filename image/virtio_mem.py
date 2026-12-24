"""Grow-only virtio-mem policy and fixed QMP operations for disposable qualification."""
from dataclasses import dataclass
import json
import re
import socket
import time

MIB = 1024**2
GIB = 1024**3
DEVICE = 'p0-elastic'
QOM = '/machine/peripheral/' + DEVICE


@dataclass(frozen=True)
class GrowOnly:
    base: int = 6 * GIB
    ceiling: int = 12 * GIB
    step: int = 2 * GIB
    low: int = 2 * GIB

    def __post_init__(self):
        if not (0 < self.base < self.ceiling and 0 < self.low < self.ceiling
                and 0 < self.step <= self.ceiling
                and all(n % GIB == 0 for n in (self.base, self.ceiling, self.step))):
            raise ValueError('invalid whole-GiB grow-only bounds')

    def arguments(self, *, nested=False):
        # A swap-free Services guest starts at the same base as Workplace.
        # Do not charge both complete address ranges against its initial commit
        # limit. Only the nested test VM uses demand-backed base RAM. Both
        # controllers respond to guest pressure.
        backend = f'memory-backend-ram,id=p0-elastic-backend,size={self.ceiling - self.base}'
        args = ['-m', f'{self.base // MIB}M,maxmem={self.ceiling // MIB}M',
                '-object', backend+(',reserve=off' if nested else ''),
                '-device', f'virtio-mem-pci,id={DEVICE},memdev=p0-elastic-backend,requested-size=0,prealloc=off']
        if nested:
            args += ['-object', f'memory-backend-ram,id=p0-base,size={self.base},reserve=off',
                     '-machine', 'memory-backend=p0-base']
        return args

    def next(self, available, online, requested):
        """Return the target *device* size, not total VM RAM. Never shrink or queue growth."""
        if not 0 <= online <= requested <= self.ceiling - self.base:
            raise ValueError('unexpected virtio-mem size')
        if online != requested:
            return 'pending', None
        if available >= self.low:
            return 'healthy', None
        size = min(requested + self.step, self.ceiling - self.base)
        if size == requested:
            return 'ceiling', None
        return 'grow', size


class TelemetryEOF(RuntimeError):
    """Guest disconnected between records, not a malformed or partial sample."""


class Trial:
    """Fixed-purpose control channel; no arbitrary guest command or QMP passthrough."""
    def __init__(self, policy=GrowOnly()):
        self.policy = policy
        self.qmp = self.wire = None
        self.rx = b''

    def attach(self, qmp, wire):
        if self.wire is not None:
            raise RuntimeError('memory trial already attached')
        self.qmp, self.wire = qmp, wire
        wire.settimeout(15)

    def _qmp(self, command, **arguments):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(5)
            conn.connect(str(self.qmp))
            with conn.makefile('rwb') as stream:
                def receive():
                    raw = stream.readline(8193)
                    if not raw.endswith(b'\n') or len(raw) > 8192:
                        raise RuntimeError('bad memory QMP frame')
                    return json.loads(raw)

                if 'QMP' not in receive():
                    raise RuntimeError('missing memory QMP greeting')
                for i, (name, args) in enumerate((('qmp_capabilities', {}), (command, arguments))):
                    stream.write(json.dumps({'execute': name, 'arguments': args, 'id': i}).encode() + b'\n')
                    stream.flush()
                    for _ in range(32):
                        reply = receive()
                        if 'event' in reply:
                            continue
                        if reply.get('id') != i or 'return' not in reply:
                            raise RuntimeError(f'memory QMP {name} refused')
                        result = reply['return']
                        break
                    else:
                        raise RuntimeError('memory QMP event limit')
                return result

    def sizes(self):
        rows = [r['data'] for r in self._qmp('query-memory-devices') if r.get('type') == 'virtio-mem'
                and r.get('data', {}).get('id') == DEVICE]
        if len(rows) != 1:
            raise RuntimeError('expected one test virtio-mem device')
        row = rows[0]
        if row['max-size'] != self.policy.ceiling - self.policy.base:
            raise RuntimeError('unexpected virtio-mem backend maximum')
        return row['size'], row['requested-size']

    def consider(self, available):
        online, requested = self.sizes()
        decision, target = self.policy.next(available, online, requested)
        if target is not None:
            self._qmp('qom-set', path=QOM, property='requested-size', value=target)
        return decision, target

    def sample(self, action=b'S'):
        if action not in (b'S', b'P', b'R'):
            raise ValueError('invalid pressure control byte')
        self.wire.sendall(action)
        deadline = time.monotonic() + 15
        while b'\n' not in self.rx:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError('memory observer deadline')
            self.wire.settimeout(left)
            data = self.wire.recv(256)
            if not data and not self.rx:
                raise TelemetryEOF('memory observer disconnected')
            if not data or len(self.rx) + len(data) > 384:
                raise RuntimeError('invalid memory observer stream')
            self.rx += data
        line, self.rx = self.rx.split(b'\n', 1)
        m = re.fullmatch(rb'MEM (sample|held|released|guard) ((?:[0-9]{1,13} ){4}[0-9]{1,13})', line)
        if not m:
            raise RuntimeError('unrecognized guest memory record')
        total, avail, swap_used, oom, held = map(int, m[2].split())
        if not 0 < total * 1024 <= self.policy.ceiling or avail > total:
            raise RuntimeError('guest memory total outside profile')
        return dict(action=m[1].decode(), totalKiB=total, availableKiB=avail,
                    swapUsedKiB=swap_used, oomKills=oom, heldMiB=held)
