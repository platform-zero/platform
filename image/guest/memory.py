#!/usr/bin/python3
"""Enable movable virtio-mem blocks and report aggregate memory counters on a dedicated port."""
import os
from pathlib import Path
import socket
import subprocess
import time


def main():
    port=Path('/dev/virtio-ports/net.p0.full-memory')
    for _ in range(100):
        if port.exists():break
        time.sleep(.1)
    else:
        # Only the qualification unit requires a handshake.
        if 'NOTIFY_SOCKET' in os.environ:
            raise RuntimeError('missing memory transport')
        return
    subprocess.run(['/usr/sbin/modprobe','virtio_mem'],check=True,timeout=12,
                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    Path('/sys/devices/system/memory/auto_online_blocks').write_text('online_movable\n')
    with port.open('r+b',buffering=0) as wire:
        wire.write(b'P0MEM1\n')
        if address := os.environ.get('NOTIFY_SOCKET'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.sendto(b'READY=1', '\0'+address[1:] if address.startswith('@') else address)
        # The host cannot request pressure or execute a command on this channel.
        while wire.read(1)==b'S':
            m={p[0].rstrip(':'):int(p[1]) for line in Path('/proc/meminfo').read_text().splitlines()
               if len(p:=line.split())==3 and p[2]=='kB'}
            oom=next(int(l.split()[1]) for l in Path('/proc/vmstat').read_text().splitlines() if l.startswith('oom_kill '))
            wire.write(f"MEM sample {m['MemTotal']} {m['MemAvailable']} {m['SwapTotal']-m['SwapFree']} {oom} 0\n".encode())


if __name__=='__main__':main()
