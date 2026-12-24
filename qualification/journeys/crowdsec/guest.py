"""Run in Services on a synthetic-only guard; no traffic to either fixture IP."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time

GUARD='p0v3-vm-guard'
IP1,IP2='192.0.2.81','198.51.100.82'
REASON='p0-private-decision-check'

def cs(*args):
    return subprocess.check_output(['podman','exec','--user','1000',GUARD,'/usr/local/bin/cscli','-c','/run/secrets/crowdsec.yaml',*args],stderr=subprocess.DEVNULL,timeout=25)

def listed(ip):
    rows=json.loads(cs('decisions','list','--ip',ip,'-o','json')) or []
    assert isinstance(rows,list)
    decisions=[]
    for row in rows:
        for d in row.get('decisions',[row]):
            assert d['value']==ip and d['scope'].lower()=='ip'
            decisions.append(d)
    return decisions

def observed(ip):
    [d]=listed(ip)
    assert d['type']=='ban' and d['scenario']==REASON and int(d['id'])>0
    return int(d['id'])

def denial():
    addr=subprocess.check_output(['podman','inspect','--format','{{with index .NetworkSettings.Networks "p0v3-vm-net-guard-data"}}{{.IPAddress}}{{end}}',GUARD],text=True).strip()
    assert ipaddress.ip_address(addr).is_private
    tls=ssl.create_default_context(cafile='/var/lib/p0/inputs/crowdsec-ca.pem')
    with socket.create_connection((addr,8443),timeout=7) as raw, tls.wrap_socket(raw,server_hostname='guard') as conn:
        conn.sendall(b'GET /v1/decisions?ip=192.0.2.81 HTTP/1.1\r\nHost: guard:8443\r\nConnection: close\r\n\r\n')
        res=http.client.HTTPResponse(conn);res.begin();assert res.status in (401,403);return res.status

def run():
    global stage
    stage='initial'; cs('lapi','status'); assert not listed(IP1) and not listed(IP2)
    # Place the long ban first. Give the short ban enough time for independent
    # reads even on a loaded test worker, without simulating time or expiry.
    stage='create'; cs('decisions','add','--ip',IP2,'--type','ban','--duration','30m','--reason',REASON)
    cs('decisions','add','--ip',IP1,'--type','ban','--duration','45s','--reason',REASON)
    stage='read'; a,b=observed(IP1),observed(IP2);assert a!=b
    stage='tls'; status=denial()
    stage='expiry'; deadline=time.monotonic()+110
    while time.monotonic()<deadline:
        if not listed(IP1):break
        time.sleep(1)
    else:raise RuntimeError('fixture decision did not expire')
    stage='remove'; assert observed(IP2)==b
    cs('decisions','delete','--id',str(b));assert not listed(IP2) and not listed(IP1)
    print(f'P0-DECISION passed {a} {b} {status}',flush=True)

if __name__=='__main__':
    # A commissioned assessment pins all native operations to the exact
    # container admitted before the write. The scoped fixture uses its name.
    if not __debug__:
        raise SystemExit(2)
    if len(sys.argv)>1:
        if len(sys.argv)!=3 or sys.argv[1]!='--pinned' or not re.fullmatch('[0-9a-f]{64}',sys.argv[2]):
            raise SystemExit(2)
        GUARD=sys.argv[2]
    stage='initial'
    try:
        run()
    except (AssertionError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        print('P0-DECISION rejected '+stage,flush=True)
        raise SystemExit(1)
