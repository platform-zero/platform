#!/usr/bin/env python3
"""Controlled, time-limited public HTTPS on a disposable domain image. No journey clients."""
import argparse
import asyncio
import ctypes
import ipaddress
import os
from pathlib import Path
import resource
import signal
import socket
import ssl
import threading
import time

from appliance import boot
from leaf_link import provision
from certificates import verified_leaf
from cloud import Cloud, Leases, require
from policy import PROFILES
from verify import verify_edge


def addresses(bind, public, allow):
    local = ipaddress.IPv4Address(bind)
    external = ipaddress.IPv4Address(public)
    permitted = {ipaddress.IPv4Address(source) for source in allow}
    require(any(local in ipaddress.ip_network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')),
            'bind only on the router-facing LAN address')
    require(external.is_global and not external.is_multicast and 1 <= len(permitted) <= 8
            and all(ip.is_global and not ip.is_multicast and ip != external for ip in permitted),
            'explicit external IPv4 test clients required')
    return {str(ip) for ip in permitted}


def reserve(sock, bind):
    require(os.getuid() != 0, 'use the unprivileged operator with CAP_NET_BIND_SERVICE')
    # A new window may follow a clean stop while old connections are in TIME_WAIT.
    # This does not permit sharing an active listener (SO_REUSEPORT is not set).
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, 443))  # Reserve only; listen after VM, TLS, discovery and DNS checks.
    # The socket itself keeps its binding. Shed even the effective/permitted
    # sets before ever loading Cloudflare, the TLS key or the guest process.
    cap = ctypes.CDLL('libcap.so.2', use_errno=True)
    cap.cap_init.restype = ctypes.c_void_p
    cap.cap_set_proc.argtypes = cap.cap_free.argtypes = [ctypes.c_void_p]
    empty = cap.cap_init()
    require(empty, 'cap_init failed')
    try:
        require(cap.cap_set_proc(empty) == 0, 'could not clear network capabilities')
    finally:
        cap.cap_free(empty)
    fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    require(not any(int(fields[name], 16) for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')),
            'unexpected residual capabilities')


async def pipe(reader, writer):
    while data := await asyncio.wait_for(reader.read(65536), timeout=300):
        writer.write(data)
        await asyncio.wait_for(writer.drain(), timeout=30)
    writer.write_eof()


class Relay:
    """Byte relay, not TLS termination. Admission uses the kernel peer, never a request header."""
    def __init__(self, allowed, port):
        self.allowed = allowed
        self.port = port
        self.active = set()
        self.closed = False

    async def client(self, reader, writer):
        peer = writer.get_extra_info('peername')
        if self.closed or not peer or peer[0] not in self.allowed or len(self.active) >= 128:
            writer.close()
            return
        current = asyncio.current_task()
        self.active.add(current)
        upstream = None
        try:
            source, upstream = await asyncio.wait_for(asyncio.open_connection('127.0.0.1', self.port), 5)
            async with asyncio.TaskGroup() as group:
                group.create_task(pipe(reader, upstream))
                group.create_task(pipe(source, writer))
        except* (OSError, TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            if upstream:
                upstream.close()
            self.active.discard(current)

    async def close(self):
        self.closed = True
        tasks = list(self.active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def refresh(link, port, last, *, profile='sso'):
    chain, key, fingerprint = verified_leaf(profile=profile)
    if last != fingerprint:
        provision(link, chain, key)
    verify_edge(port, ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'), fingerprint, profile=profile)
    if last != fingerprint:
        print('Verified guest leaf SHA-256:', fingerprint.hex(), flush=True)
    return fingerprint


async def window(sock, allowed, port, link, fingerprint, duration, stopped, *, profile='sso'):
    relay = Relay(allowed, port)
    server = await asyncio.start_server(relay.client, sock=sock, backlog=64)
    print('Public TLS window open for the approved sources only.', flush=True)
    until = time.monotonic()+duration

    async def monitor():
        last = fingerprint
        while True:
            await asyncio.sleep(60)
            last = await asyncio.to_thread(refresh, link, port, last, profile=profile)

    # A slow reload or failed metadata request must not extend the access window.
    health = asyncio.create_task(monitor())
    try:
        while not stopped.is_set() and (remaining := until-time.monotonic()) > 0:
            await asyncio.wait([health], timeout=min(1, remaining))
            if health.done():
                health.result()
                raise RuntimeError('TLS monitoring stopped')
    finally:
        server.close()
        health.cancel()
        await relay.close()
        await server.wait_closed()
        await asyncio.gather(health, return_exceptions=True)
        print('Public TLS listener closed.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--profile', choices=PROFILES, default='sso')
    parser.add_argument('--publish', action='store_true', help='lease DNS-only A records and listen on port 443')
    parser.add_argument('--bind', help='LAN IPv4 receiving the router port forward')
    parser.add_argument('--public-ip')
    parser.add_argument('--allow', action='append', default=[], help='one authorized external IPv4 address; repeat up to eight times')
    parser.add_argument('--minutes', type=int, default=30)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(not os.environ.get('SSLKEYLOGFILE'), 'TLS key logging is not allowed')
    require(os.getuid() != 0 and 1 <= args.minutes <= 180, 'non-root and 1–180 minute window required')
    stopped = threading.Event()
    # Never interrupt a partially completed DNS transaction or guest teardown.
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if args.publish:
            allowed = addresses(args.bind, args.public_ip, args.allow)
            reserve(listener, args.bind)
            leases = Leases(Cloud(), profile=args.profile)
            leases.preflight(args.public_ip)
        elif args.bind or args.public_ip or args.allow:
            parser.error('use --publish explicitly to request external access')
        verified_leaf(profile=args.profile)
        if stopped.is_set():
            return
        with boot(args.image, args.sha256, args.scratch, profile=args.profile) as (port, link):
            if stopped.is_set():
                return
            fingerprint = refresh(link, port, None, profile=args.profile)
            if not args.publish:
                print('Trusted TLS and profile verified on loopback only.')
                return
            if stopped.is_set():
                return
            with leases.published(args.public_ip, stopped=stopped):
                if not stopped.is_set():
                    asyncio.run(window(listener, allowed, port, link, fingerprint, args.minutes*60, stopped,
                                       profile=args.profile))


if __name__ == '__main__':
    main()
