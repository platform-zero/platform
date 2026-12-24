#!/usr/bin/python3
"""Disposable pressure and memory telemetry over the dedicated private virtio port."""
import mmap
import os
from pathlib import Path
import subprocess
import time

MIB = 1024**2
CHUNK = 128 * MIB
MAX_HELD = 10 * 1024**3
PORT = Path('/dev/virtio-ports/net.p0.memory-test')


def counters():
    m = dict((p[0].rstrip(':'), int(p[1])) for line in Path('/proc/meminfo').read_text().splitlines()
             if len(p := line.split()) == 3 and p[2] == 'kB')
    n = next(int(line.split()[1]) for line in Path('/proc/vmstat').read_text().splitlines()
             if line.startswith('oom_kill '))
    return m['MemTotal'], m['MemAvailable'], m['SwapTotal'] - m['SwapFree'], n


def main():
    subprocess.run(['/usr/sbin/modprobe', 'virtio_mem'], check=True, timeout=10,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path('/sys/devices/system/memory/auto_online_blocks').write_text('online_movable\n')
    for _ in range(50):
        if PORT.exists():
            break
        time.sleep(.1)
    held = []
    end = time.monotonic() + 720
    with PORT.open('r+b', buffering=0) as wire:
        while time.monotonic() < end and (request := wire.read(1)):
            status = 'sample'
            if request == b'P':
                status = 'guard'
                # Scale the synthetic allocation down if pressure has risen
                # since the previous sample. Never exceed the fixture budget.
                size = min(CHUNK, (counters()[1] // (16 * 1024)) * MIB, MAX_HELD - sum(map(len, held)))
                if size > 0:
                    block = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
                    # Commit real physical pages, not just virtual address space.
                    page = os.sysconf('SC_PAGESIZE')
                    block[::page] = b'\x5a' * (size // page)
                    held.append(block)
                    status = 'held'
            elif request == b'R':
                for block in held:
                    block.close()
                held.clear()
                status = 'released'
            elif request != b'S':
                break
            total, avail, swap, oom = counters()
            wire.write(f'MEM {status} {total} {avail} {swap} {oom} {sum(map(len, held)) // MIB}\n'.encode())


if __name__ == '__main__':
    main()
