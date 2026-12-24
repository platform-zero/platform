"""A private virtio port for SearXNG, not a guest IP route or DNS server.

Only the app's network namespace gets a loopback CONNECT endpoint. The other
end routes by the actual TLS ClientHello, resolves only catalogued names
and forwards ciphertext. No inbound host socket, termination or CA injection.
"""
import argparse
import asyncio
import contextlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

PORT = 'net.p0.search'
HERE = Path(__file__).resolve().parent
RESOURCES = HERE if HERE == Path('/usr/libexec/p0') else HERE.parent/'compiler/src/main/resources/runtime'
CATALOG = json.loads((RESOURCES/'searxng-engines.json').read_bytes())
SEARCH = frozenset(host for group in CATALOG['tabs'].values() for host in group.values())
PREVIEWS = frozenset(CATALOG['thumbnails'])
HOSTS = SEARCH | PREVIEWS
if SEARCH & PREVIEWS or not all(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]+', h) for h in HOSTS):
    raise ValueError('invalid search authority catalog')
CONNECT = {f'CONNECT {name}:443 HTTP/1.1'.encode() for name in HOSTS}
HEADER = struct.Struct('!IH')  # stream id, payload bytes (zero = close)
MAX_STREAMS = 48  # Multiple tabs can have idle keep-alives; bound queues separately.
BLOCK = 16384


def hello_name(record):
    """Accept a single complete TLS ClientHello and exactly one DNS SNI."""
    pos = 0

    def take(size):
        nonlocal pos
        pos += size
        if pos > len(record):
            raise ValueError('short hello')
        return record[pos-size:pos]

    def number(width=2):
        return int.from_bytes(take(width), 'big')

    if (take(2) != b'\x16\x03' or number(1) not in (1, 3) or number() != len(record)-5
            or number(1) != 1 or number(3) != len(record)-9):
        raise ValueError('unexpected TLS record')
    take(34)
    take(number(1))
    take(number())
    take(number(1))
    if number() != len(record)-pos:
        raise ValueError('bad extensions')
    host = None
    while pos < len(record):
        kind = number()
        field = take(number())
        if kind == 0:
            if (host is not None or len(field) < 6 or field[2] != 0
                    or int.from_bytes(field[:2], 'big') != len(field)-2
                    or int.from_bytes(field[3:5], 'big') != len(field)-5):
                raise ValueError('ambiguous SNI')
            host = field[5:].decode('ascii')
    if host not in HOSTS:
        raise ValueError('not a search authority')
    return host


async def connect(host):
    if host not in HOSTS:
        raise ValueError('not a search engine')
    # Absolute DNS name, no search suffix or second resolution at connect time.
    addresses = await asyncio.get_running_loop().getaddrinfo(host+'.', 443, family=socket.AF_INET,
                                                             type=socket.SOCK_STREAM)
    ip = ipaddress.IPv4Address(addresses[0][4][0])
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError('not a public unicast address')
    return await asyncio.open_connection(str(ip), 443, family=socket.AF_INET, flags=socket.AI_NUMERICHOST)


class Link:
    def __init__(self, reader, writer, *, host=False, witness=None):
        self.reader, self.writer = reader, writer
        self.host, self.witness = host, witness
        self.streams = {}
        self.active = set()
        self.ids = itertools.count(1)
        # One endpoint can serve several adapters. Never invent per-engine counts.
        self.received = dict.fromkeys(sorted(SEARCH), 0)

    def count(self, host, size):
        # Optional disposable diagnostic: totals only, never queries, bodies or addresses.
        if self.witness and host in SEARCH:
            self.received[host] += size
            tmp = self.witness.with_suffix('.next')
            tmp.write_text(json.dumps(self.received))
            tmp.replace(self.witness)

    async def send(self, key, data):
        self.writer.write(HEADER.pack(key, len(data)) + data)
        await asyncio.wait_for(self.writer.drain(), 5)

    async def exchange(self, key, queue, incoming, outgoing, host):
        server_hello = client_followup = False

        async def to_link():
            nonlocal server_hello, client_followup
            budget = (8 << 20) if self.host else (256 << 10)
            prefix = b''
            while block := await incoming.read(BLOCK):
                budget -= len(block)
                if budget < 0:
                    return
                if self.host and not server_hello:
                    prefix += block[:6-len(prefix)]
                    if len(prefix) == 6:
                        if prefix[:2] != b'\x16\x03' or prefix[5] != 2:
                            return
                        server_hello = True
                elif self.host and client_followup:
                    # A ServerHello and certificate flight alone do not count.
                    self.count(host, len(block))
                if not self.host and server_hello:
                    client_followup = True
                await self.send(key, block)

        async def from_link():
            nonlocal client_followup, server_hello
            prefix = b''
            while block := await queue.get():
                if self.host and server_hello:
                    client_followup = True
                elif not self.host and self.witness:
                    if not server_hello:
                        prefix += block[:6-len(prefix)]
                        if len(prefix)==6:
                            if prefix[:2]!=b'\x16\x03' or prefix[5]!=2: return
                            server_hello=True
                    elif client_followup:
                        self.count(host,len(block))
                outgoing.write(block)
                await outgoing.drain()

        tasks = [asyncio.create_task(fn()) for fn in (to_link, from_link)]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def tunnel(self, key, queue, incoming=None, outgoing=None):
        host = None
        try:
            async with asyncio.timeout(45):
                async with asyncio.timeout(6):
                    if self.host:
                        data = bytearray()
                        while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], 'big'):
                            chunk = await queue.get()
                            if not chunk or len(data) > BLOCK:
                                return
                            data.extend(chunk)
                        size = 5 + int.from_bytes(data[3:5], 'big')
                        host = hello_name(data[:size])
                        incoming, outgoing = await connect(host)
                        outgoing.write(data)
                    else:
                        request = await incoming.readuntil(b'\r\n\r\n')
                        line = request.split(b'\r\n', 1)[0]
                        if line not in CONNECT:
                            outgoing.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
                            return
                        if self.witness:
                            host=line.split()[1].split(b':')[0].decode('ascii')
                        outgoing.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                    await outgoing.drain()
                await self.exchange(key, queue, incoming, outgoing, host)
        except (OSError, ValueError, asyncio.LimitOverrunError):
            pass  # close just this stream, with no request or error-body logs
        finally:
            if outgoing:
                outgoing.close()
            self.streams.pop(key, None)
            await self.send(key, b'')

    def start(self, key, *peers):
        queue = self.streams[key] = asyncio.Queue(12)
        task = asyncio.create_task(self.tunnel(key, queue, *peers))
        self.active.add(task)
        task.add_done_callback(self.active.discard)

    def accept(self, reader, writer):
        if len(self.streams) >= MAX_STREAMS:
            writer.close()
            return
        self.start(next(self.ids), reader, writer)

    async def run(self):
        while True:
            key, size = HEADER.unpack(await self.reader.readexactly(HEADER.size))
            if not key or size > BLOCK:
                raise ValueError('bad search frame')
            data = await self.reader.readexactly(size)
            if key not in self.streams:
                if not size or not self.host:
                    continue
                if len(self.streams) >= MAX_STREAMS:
                    raise ValueError('search stream limit')
                self.start(key)
            await asyncio.wait_for(self.streams[key].put(data), 5)


@contextlib.contextmanager
def diagnostic(sock, directory):
    """Run the host end only for the explicitly selected disposable browser case."""
    witness = directory / 'search-counts.json'
    fd = sock.fileno()
    with subprocess.Popen([sys.executable, '-IB', __file__, '--host-fd', str(fd), '--witness', witness],
                          stdin=subprocess.DEVNULL, pass_fds=(fd,)) as proc:
        sock.close()
        try:
            deadline = time.monotonic() + 5
            while not witness.exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('search connector did not start')
                time.sleep(0.05)
            yield
            if proc.poll() is not None:
                raise RuntimeError('search connector stopped unexpectedly')
        finally:
            proc.terminate()
            proc.wait(timeout=5)


async def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--host-fd', type=int)
    mode.add_argument('--guest', action='store_true')
    parser.add_argument('--witness', type=Path)
    args = parser.parse_args()
    if args.guest:
        # FD 3 is the sole virtio character device, opened before dropping UID.
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), os.fdopen(os.dup(3), 'rb', 0))
        transport, protocol = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, os.fdopen(3, 'wb', 0))
        link = Link(reader, asyncio.StreamWriter(transport, protocol, None, loop),witness=args.witness)
        if args.witness:
            if args.witness!=Path('/run/p0-ca-search/search-counts.json'): raise ValueError('unexpected witness')
            os.umask(0o027)
            args.witness.write_text(json.dumps(link.received))
        async with await asyncio.start_server(link.accept, '127.0.0.1', 17891, limit=8192):
            await link.run()
    else:
        reader, writer = await asyncio.open_connection(sock=socket.socket(fileno=args.host_fd))
        link = Link(reader, writer, host=True, witness=args.witness)
        if args.witness:
            args.witness.write_text(json.dumps(link.received))
        await link.run()


if __name__ == '__main__':
    os.umask(0o077)
    with contextlib.suppress(asyncio.IncompleteReadError):
        asyncio.run(main())
