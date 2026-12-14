"""Bounded messages for the two-field VM leaf delivery channel."""
import struct


def exchange(link, expected):
    line = bytearray()
    while len(line) < 16:
        block = link.recv(1)
        if not block or block == b'\n':
            break
        line.extend(block)
    if bytes(line) in (b'ROOTS', b'NETWORK', b'FRAME', b'LEAF', b'START', b'RELOAD', b'FORWARD'):
        raise RuntimeError('guest refused edge provisioning: '+line.decode('ascii'))
    if block != b'\n' or line != expected:
        raise RuntimeError('invalid edge handshake')


def provision(link, chain, key):
    if not (0 < len(chain) <= 32768 and 0 < len(key) <= 8192):
        raise RuntimeError('bad leaf dimensions')
    # No firmware strings, command line, site disk, credential-bearing logs or API keys.
    link.sendall(struct.pack('!II', len(chain), len(key)) + chain + key)
    exchange(link, b'LOADED')
