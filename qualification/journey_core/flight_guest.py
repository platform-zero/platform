"""Private development telemetry only. No MESSAGE, argv, environment or payload fields."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import time

PORT=Path('/dev/virtio-ports/net.p0.flight')
LOCAL='/run/p0-flight.sock'
# Stable systemd lifecycle message IDs, not locale-dependent text.
LIFECYCLE=['7d4958e842da4a758f6c1cdc7b36dcc5','39f53479d3a045ac8e11786248231fbf',
           'de5b426a63be47a7b6ac3eaac82e2f6f','9d1aaa27d60140bd96365438aad20286',
           'be02cf6855d2428ba40df7e9d022f03d','98e322203f7a4ed290d09fe03c09fe15',
           'd34d037fff1847e6ae669a370e694725','641257a8c1e0471a9b1ed95ecabac1fc']


def unit_id(name):
    if not isinstance(name,str) or not re.fullmatch(r'[a-zA-Z0-9_.:+@-]{1,180}',name):return 0
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:7],'big')


def project(row):
    msg=row.get('MESSAGE_ID')
    level=row.get('PRIORITY')
    unit=row.get('UNIT') if row.get('_PID')=='1' else None
    return (3,int(row['__MONOTONIC_TIMESTAMP']),unit_id(unit or row.get('_SYSTEMD_UNIT')),
            LIFECYCLE.index(msg)+1 if msg in LIFECYCLE else 0,
            int(level) if level in tuple('01234567') else 8,
            unit_id(row.get('_SYSTEMD_UNIT')),int(row.get('_PID','0')))


def resources(send):
    mem={s.split(':')[0]:int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines()}
    cpu=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    send(4,mem['MemAvailable'],mem['SwapFree'],sum(cpu),cpu[3],cpu[4])
    for text in Path('/proc/diskstats').read_text().splitlines():
        row=text.split()
        if re.fullmatch('vd[a-z]',row[2]):send(5,ord(row[2][-1]),*(int(row[i]) for i in (5,9,11,12)))
    for n,what in enumerate(('cpu','memory','io')):
        for line in Path('/proc/pressure',what).read_text().splitlines():
            parts=line.split()
            send(6,n,int(parts[0]=='full'),int(parts[-1].split('=')[1]),0,0)


    for folder in Path('/sys/fs/cgroup/system.slice').glob('*.service'):
        try:
            memory=int((folder/'memory.current').read_text())
            cpu={k:int(v) for k,v in (line.split() for line in (folder/'cpu.stat').read_text().splitlines())}
            reads=writes=0
            for line in (folder/'io.stat').read_text().splitlines():
                io=dict(pair.split('=') for pair in line.split()[1:])
                reads+=int(io.get('rbytes',0));writes+=int(io.get('wbytes',0))
            send(10,unit_id(folder.name),memory,cpu['usage_usec'],reads,writes)
        except FileNotFoundError:continue # systemd reclaimed a stopped unit
        except OSError:send(13,8,unit_id(folder.name),0,0,0)


BRIDGE_TAGS=tuple('mastodon-bridge-'+group+'-'+name for group,names in (
    ('refusal',('request','auth','hello','policy','provider')),
    ('policy',('script','client','queue','process','other'))) for name in names)


def bridge_record(line):
    return 19,1+BRIDGE_TAGS.index(line.decode('ascii'))


def rss_record(line):
    match=re.fullmatch(rb'P0_RSS ([1-7]) ([0-9]|[1-3][0-9]|4[0-7]) ([0-9]|1[0-7])',line)
    if not match:raise ValueError
    stage,ordinal,error=map(int,match.groups())
    if (stage in (3,4)) != bool(ordinal):raise ValueError
    return 15,stage,ordinal,error


def main():
    stopping=False
    def stop(*_):
        nonlocal stopping
        stopping=True
    signal.signal(signal.SIGTERM,stop)
    while not PORT.exists() and not stopping:time.sleep(.1)
    if stopping:return
    fd=os.open(PORT,os.O_WRONLY|os.O_NONBLOCK|os.O_NOCTTY)
    seq=0
    totals={3:0,4:0,5:0,6:0,10:0,15:0,19:0}
    def send(kind,*values):
        nonlocal seq
        if kind in totals:totals[kind]+=1
        seq+=1
        data=(json.dumps([seq,time.monotonic_ns(),kind,*values],separators=(',',':'))+'\n').encode()
        try:
            if os.write(fd,data)!=len(data):raise OSError('short flight write')
        except BlockingIOError:pass # sequence discontinuity is explicit on the host
    send(1)
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as client:
        os.umask(0o177);client.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1<<20);client.bind(LOCAL)
        args=['journalctl','--no-pager','-b','-f','-n','all','-o','json',
              '--output-fields=_PID,_SYSTEMD_UNIT,UNIT,PRIORITY,MESSAGE_ID']
        # Filter inside journalctl. The main stream never requests MESSAGE.
        # Podman forwards stderr to the unit stream as well as its journal
        # driver. Select the unit's stream at collection, not by deduplicating
        # ordinals (which would hide a repeated bootstrap).
        rss_args=['journalctl','--no-pager','-b','-f','-n','all','-o','cat',
                  '--case-sensitive=yes',r'--grep=^P0_RSS [1-7] [0-9]{1,2} [0-9]{1,2}\z',
                  '_SYSTEMD_UNIT=p0v3-vm-mastodon-rss-feature.service','_TRANSPORT=stdout']
        bridge_args=['journalctl','--no-pager','-b','-f','-n','all','-o','cat',
                     '--case-sensitive=yes',r'--grep=\A(?:'+'|'.join(BRIDGE_TAGS)+r')\z',
                     '_SYSTEMD_UNIT=p0v3-vm-mastodon-redis-bridge.service']
        with (subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as journal,
              subprocess.Popen(bridge_args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as bridge,
              subprocess.Popen(rss_args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as rss):
            try:
                due=0;buffer=b'';partials={rss.stdout:b'',bridge.stdout:b''}
                sources=[client,journal.stdout,*partials];seen={};live=set()
                for kind in totals:send(16,kind,0,0)
                drain_until=None
                while True:
                    now=time.monotonic()
                    if stopping:
                        if drain_until is None:drain_until=now+1
                        if now>=drain_until:
                            send(13,15,0,0,0,0);break
                    if not stopping and now>=due:
                        if due and now-due>1:send(13,12,int((now-due)*1000),0,0,0)
                        try:resources(send)
                        except (OSError,ValueError,KeyError):send(13,1,0,0,0,0)
                        due=now+1
                    ready=select.select(sources,[],[],.1 if stopping else max(0,due-time.monotonic()))[0]
                    if drain_until is not None and not ready:break
                    for source in ready:
                        if source is client:
                            try:
                                row=json.loads(client.recv(257))
                                if (type(row) is not list or len(row)!=9 or not all(type(v) is int and 0<=v<1<<63 for v in row)
                                        or row[3] not in (7,8,9,11,12,13,14,17,18)):raise ValueError
                                origin,count,stamp,kind,*payload=row
                                if count!=seen.get(origin,0)+1:send(13,9,origin,count,seen.get(origin,0),0)
                                seen[origin]=count
                                if kind==18:
                                    ident,end,total,dropped,reserved=payload
                                    if ident!=origin or reserved or end not in (0,1):raise ValueError
                                    if end:
                                        if origin not in live or count!=total+2 or dropped:
                                            send(13,20,origin,count,total,dropped)
                                        live.discard(origin)
                                    else:
                                        if count!=1 or total or dropped:raise ValueError
                                        live.add(origin)
                                elif kind==14:
                                    # Each ExecStartPost trace has a fresh process.
                                    if count!=1 or origin in live:raise ValueError
                                elif origin not in live:send(13,21,origin,count,0,0)
                                # Keep provenance in the archive, not just in volatile
                                # receiver state. Readiness is a one-shot sender; kind
                                # 18 already carries its identity and final count.
                                if kind in (7,8,9,11,12,13,17):send(kind,*payload,stamp,origin,count)
                                else:send(kind,*payload,stamp)
                            except (ValueError,RecursionError):send(13,2,0,0,0,0)
                        elif source in partials:
                            chunk=os.read(source.fileno(),4096)
                            group,parse=(15,rss_record) if source is rss.stdout else (19,bridge_record)
                            if not chunk:
                                send(13,13,group,0,0,0);sources.remove(source);continue
                            *lines,partials[source]=(partials[source]+chunk).split(b'\n')
                            if len(partials[source])>48:send(13,14,group,0,0,0);partials[source]=b''
                            for line in lines:
                                try:send(*parse(line))
                                except ValueError:send(13,14,group,0,0,0)
                        else:
                            chunk=os.read(source.fileno(),65536)
                            if not chunk:
                                send(13,3,0,0,0,0);sources.remove(source);continue
                            *lines,buffer=(buffer+chunk).split(b'\n')
                            if len(buffer)>16384:send(13,4,0,0,0,0);buffer=b''
                            for line in lines:
                                try:send(*project(json.loads(line)))
                                except (ValueError,KeyError,TypeError):send(13,5,0,0,0,0)
            finally:
                for proc in (journal,rss,bridge):
                    if proc.poll() is None:proc.terminate()
                if buffer or any(partials.values()):
                    send(13,15,0,0,0,0)
                for origin in live:send(13,22,origin,seen[origin],0,0)
                for kind,total in totals.items():send(16,kind,1,total)
                send(2);os.close(fd);os.unlink(LOCAL)


if __name__=='__main__':main()
