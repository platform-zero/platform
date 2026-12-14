#!/usr/bin/python3
"""Ephemeral, egress-only LAN interface in the disposable RTC network namespace.

Run via sudo -n python3 -IB. No host routes, sysctls, firewall edits or DHCP hooks.
Only the kernel sees outgoing connections. No TLS inspection, proxy or packet log.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess as sp
import sys
import time

DEV = 'p0hp0'
BIND, ORIGIN, ROUTER = '192.168.0.11', '125.253.33.105', '192.168.0.1'
NET = ipaddress.IPv4Network('192.168.0.0/24')
TABLE = 'p0_hairpin'
CRL_HOST = 'ye1.c.lencr.org'


def check(condition):
    if not condition:
        raise RuntimeError('unexpected disposable LAN environment')


def command(*args):
    return sp.check_output(args, timeout=5, stdin=sp.DEVNULL, text=True)


def resolve_crl():
    addresses = sorted({r[4][0] for r in socket.getaddrinfo(CRL_HOST, 80, socket.AF_INET, socket.SOCK_STREAM)})
    check(0 < len(addresses) <= 8 and all(ipaddress.IPv4Address(a).is_global and a != ORIGIN for a in addresses))
    return addresses


def rules(uid, crl):
    # Match the *first* packet of this namespace's own ordinary TCP connections.
    # Two independent kernel fields survive the router's IP/port rewriting.
    # Entries are bounded, one-use and short-lived. Nothing from TLS is stored.
    return f'''table inet {TABLE} {{
 set pending {{ typeof tcp sequence . tcp option timestamp tsval; flags dynamic,timeout; timeout 8s; size 2048; }}
 chain in {{ type filter hook input priority filter; policy accept;
  iifname "{DEV}" ip saddr {ROUTER} udp sport 67 udp dport 68 accept
  iifname "{DEV}" ct state established,related accept
  iifname "{DEV}" drop
 }}
 chain forward {{ type filter hook forward priority filter; policy drop; }}
 chain out {{ type filter hook output priority filter; policy accept;
  oifname "{DEV}" udp sport 68 udp dport 67 accept
  oifname "{DEV}" meta skuid {uid} ip daddr {ROUTER} udp dport 53 accept
  oifname "{DEV}" meta skuid {uid} ip daddr {ROUTER} tcp dport 53 accept
  oifname "{DEV}" meta skuid {uid} ip daddr {{ {', '.join(crl)} }} tcp dport 80 accept
  oifname "{DEV}" meta skuid {uid} ip daddr {ORIGIN} tcp dport 443 tcp flags & (syn|ack) == syn add @pending {{ tcp sequence . tcp option timestamp tsval }} accept
  oifname "{DEV}" ip daddr {ORIGIN} tcp dport 443 ct state established accept
  oifname "{DEV}" drop
 }}
}}'''


def consume(sequence, timestamp):
    # Atomic removal: a missing, expired or already-used entry must fail closed.
    check(0 <= sequence < 2**32 and 0 <= timestamp < 2**32)
    return sp.run(['nft', 'delete', 'element', 'inet', TABLE, 'pending',
                   '{', str(sequence), '.', str(timestamp), '}'],
                  stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=3).returncode == 0


def lease(proc, timeout):
    check(select.select([proc.stdout], [], [], timeout)[0])
    row = proc.stdout.readline(128).split()
    check(len(row) == 5)
    addr, mask, router, server, seconds = row
    check(ipaddress.IPv4Address(addr) in NET and addr not in (BIND, ROUTER, str(NET.network_address), str(NET.broadcast_address)))
    check(mask == '255.255.255.0' and router == server == ROUTER and int(seconds) >= 300)
    return addr, time.monotonic() + int(seconds)


def serve(uid, crl):
    # The new interface does not exist in the host network namespace at any point.
    command('nsenter','--target','1','--net','--','ip','link','add','link','br0','name',DEV,
            'netns',str(os.getpid()),'type','macvlan','mode','private')
    try:
        command('sysctl','-qw',f'net.ipv6.conf.{DEV}.disable_ipv6=1')
        command('ip','link','set',DEV,'up')
        hook = Path(__file__).resolve().with_name('hairpin-dhcp.sh')
        proc = sp.Popen(['busybox','udhcpc','-f','-n','-R','-a500','-i',DEV,'-s',hook,'-t','4','-T','3'],
                        stdin=sp.DEVNULL, stdout=sp.PIPE, bufsize=0, text=True)
        try:
            addr, expires = lease(proc, 20)
            command('ip','addr','add',addr+'/24','dev',DEV)
            for ip in (ORIGIN, *crl):
                command('ip','route','add',ip+'/32','via',ROUTER,'dev',DEV)
            check(not command('ip','route','show','default').strip())
            print('ready', flush=True)
            until = time.monotonic() + 3*3600
            while time.monotonic() < min(until,expires):
                readable = select.select([sys.stdin,proc.stdout], [], [], 2)[0]
                if proc.stdout in readable:
                    renewed, expires = lease(proc, 1)
                    check(renewed == addr)
                if sys.stdin in readable:
                    line = sys.stdin.readline(32)
                    if not line:
                        return
                    check(re.fullmatch(r'[0-9]{1,10} [0-9]{1,10}\n', line))
                    print('yes' if consume(*map(int,line.split())) else 'no', flush=True)
            raise RuntimeError('client address lease expired')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)
    finally:
        command('ip','link','del',DEV)


def main():
    uid = int(os.environ['SUDO_UID'])
    check(os.getuid() == 0 and uid > 0 and len(sys.argv) == 1)
    os.environ.clear()
    os.environ['PATH'] = '/usr/sbin:/usr/bin'
    check(os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'))
    links = json.loads(command('ip','-j','address','show'))
    check({row['ifname'] for row in links} == {'lo','rtcpeer'})
    check(not command('ip','route','show','default').strip())
    check(not command('nft','list','tables').strip())
    check(command('nsenter','--target','1','--net','--','ip','route','get',ORIGIN).startswith(
        f'{ORIGIN} via {ROUTER} dev br0 src {BIND} '))
    # Resolve the public CA's CRL endpoint with the LAN resolver, not a test zone.
    ips = sorted({r.split()[0] for r in command('nsenter','--target','1','--net','--','getent','ahostsv4',CRL_HOST).splitlines()})
    check(0 < len(ips) <= 8 and all(ipaddress.IPv4Address(a).is_global and a != ORIGIN for a in ips))
    def stop(*_):
        raise InterruptedError('LAN window stopped')
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,stop)
    sp.run(['nft','-f','-'],input=rules(uid,ips),text=True,check=True,timeout=5)
    try:
        serve(uid,ips)
    finally:
        command('nft','delete','table','inet',TABLE)


if __name__ == '__main__':
    main()
