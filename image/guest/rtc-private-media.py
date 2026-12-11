#!/usr/bin/python3
"""Opt-in private, point-to-point ICE/UDP. No NAT, default route, TURN, or HTTP port."""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

RUN = Path('/run/p0-rtc-media')
NETWORKS = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))


def policy(data):
    # A single dedicated private /30. The operator controls the peer, not the SFU's other NICs.
    m = re.fullmatch(r'v1 ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) ([0-9.]+/30)\n', data)
    if not m or int(m[1][:2],16) & 3 != 2:
        raise ValueError('need a locally administered unicast media NIC')
    addr = ipaddress.IPv4Interface(m[2]); net = addr.network
    if not any(net.subnet_of(n) for n in NETWORKS) or addr.ip not in net.hosts():
        raise ValueError('need an RFC1918 private point-to-point link')
    peer, = (ip for ip in net.hosts() if ip != addr.ip)
    return m[1], addr, peer


def interface(mac):
    matches = [p.parent.name for p in Path('/sys/class/net').glob('*/address') if p.read_text().strip() == mac]
    if len(matches) != 1 or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', matches[0]):
        raise ValueError('missing or ambiguous private media NIC')
    return matches[0]


def ip(*args):
    return sp.check_output(['busybox','ip',*args], text=True)


def prepare():
    os.umask(0o077); RUN.mkdir(mode=0o700,exist_ok=True)
    cred = Path(os.environ.get('CREDENTIALS_DIRECTORY','/run/credentials/p0-rtc-media-prepare.service'))/'p0-rtc-lan-v1'
    if cred.exists():
        text = cred.read_text(); mac, addr, peer = policy(text); nic = interface(mac)
        present = re.findall(r'\binet (\S+)', ip('-4','addr','show','dev',nic))
        if present and present != [str(addr)]:
            raise ValueError('media NIC already has a different address')
        if not present:
            for line in ip('-4','route','show').splitlines():
                first = line.split()[0]
                if first == 'default': continue
                try: net = ipaddress.ip_network(first,strict=False)
                except ValueError: continue
                if net.overlaps(addr.network): raise ValueError('private media link conflicts with an existing route')
            ip('link','set',nic,'up');ip('addr','add',str(addr),'dev',nic)
        # A single multiplexed UDP listener, not an advertised but unreachable port range.
        env = (f'NODE_IP={addr.ip}\nUDP_PORT=7882\nLIVEKIT_RTC_PORT_RANGE_START=0\n'
               'LIVEKIT_RTC_PORT_RANGE_END=0\nLIVEKIT_RTC_TCP_PORT=0\n')
    else:
        text = env = ''
    # Boot-scoped state, never rewrite a changed live binding on a restart.
    for name, content in (('policy',text),('sfu.env',env)):
        target = RUN/name
        try:
            with target.open('x') as f:f.write(content)
        except FileExistsError:
            if target.read_text() != content:raise ValueError('changed media policy within the same boot')


def serve(listener, peer, backend):
    # Preserve DTLS/SRTP datagrams and per-peer source ports. The destination is
    # fixed at startup; clients cannot use this as a TURN server or UDP forwarder.
    import selectors
    routes = {}; peer = str(peer); listener.setblocking(False)
    with selectors.DefaultSelector() as sel:
        sel.register(listener, selectors.EVENT_READ, None)
        while True:
            now = time.monotonic()
            for addr, (sock, seen) in list(routes.items()):
                if now-seen >= 90:
                    sel.unregister(sock); sock.close(); del routes[addr]
            for key, _ in sel.select(3):
                try:
                    if key.fileobj is listener:
                        data, addr = listener.recvfrom(65535)
                        if addr[0] != peer: continue
                        if addr not in routes:
                            if len(routes) >= 64: continue
                            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            upstream.setblocking(False); upstream.connect((str(backend),7882))
                            sel.register(upstream, selectors.EVENT_READ, addr)
                        else: upstream = routes[addr][0]
                        routes[addr] = (upstream, time.monotonic()); upstream.send(data)
                    else:
                        listener.sendto(key.fileobj.recv(65535), key.data)
                except (BlockingIOError, ConnectionRefusedError): continue


def sfu_address(network):
    # Only the selected SFU on its existing client-facing internal network; never its control plane.
    probe=['podman','inspect','--type','container','--format',
        '{{with index .NetworkSettings.Networks "p0v3-vm-net-qualification-web"}}{{.IPAddress}}{{end}}',
        'p0v3-vm-livekit']
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        try:
            raw=sp.check_output(probe,text=True,timeout=5,stderr=sp.DEVNULL).strip()
        except (sp.TimeoutExpired,sp.CalledProcessError):
            raw=''
        if raw:
            backend=ipaddress.IPv4Address(raw)
            if not any(backend in n for n in NETWORKS) or backend in network:
                raise ValueError('invalid private SFU address')
            return backend
        time.sleep(1)
    raise RuntimeError('private SFU address did not become ready')


def listen():
    text = (RUN/'policy').read_text()
    if not text:return
    mac, addr, peer = policy(text); nic = interface(mac)
    backend = sfu_address(addr.network)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,nic.encode()+b'\0')
        listener.bind((str(addr.ip),7882))
        os.setgroups([]);os.setgid(65534);os.setuid(65534)
        serve(listener,peer,backend)


if __name__ == '__main__':
    {'prepare':prepare,'listen':listen}[sys.argv[1]]()
