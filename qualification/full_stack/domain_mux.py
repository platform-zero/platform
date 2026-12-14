"""Bounded byte-forwarding for the shared real-domain fixture. No TLS termination."""
import asyncio
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
import sys
import threading

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'image/domain'))
from policy import HOSTS, PRIVATE, ZONE

PUBLIC=frozenset(HOSTS)
LOCAL=frozenset(f'{name}.{ZONE}' for name in PRIVATE)
# A public issuer connection alone cannot stand in for the application's route.
PRIMARY={
    'crowdsec':('decisions',), 'donetick':('donetick',), 'erpnext':('erp',),
    'forgejo':('forgejo',), 'grafana':('grafana',), 'homeassistant':('home',),
    'jellyfin':('jellyfin',), 'jupyter-notebook':('notebooks',), 'jupyterhub':('notebooks',),
    'keycloak':('prometheus',), 'kopia':('kopia',), 'mastodon':('social',),
    'onlyoffice':('files','office'), 'planka':('planka',), 'prometheus':('prometheus',),
    'seafile':('files',), 'searxng':('websearch',), 'sogo':('groupware',), 'wikijs':('wiki',),
    'livekit':('matrix-rtc',), 'mailserver':('groupware',), 'node-exporter':('prometheus',),
}


def required_hosts(case):
    journey,client=case
    if journey=='qbittorrent': return frozenset()  # Separate NIC-free witness.
    if journey=='element': labels=('matrix-auth',) if client=='stock-android' else ('chat','matrix-auth')
    elif journey=='firefly-iii': labels=('firefly','firefly-importer') if client=='web-importer' else ('firefly',)
    else: labels=PRIMARY[journey]
    hosts=frozenset(f'{label}.{ZONE}' for label in ('auth',*labels))
    if not hosts<=PUBLIC|LOCAL:raise ValueError('unreviewed scored authority')
    return hosts


def witnessed_hosts(case, before, after):
    """Require fresh return flights for this case, not earlier preflight traffic."""
    used = {name for name in after if after[name] > before.get(name, 0)}
    return used if required_hosts(case) <= used <= PUBLIC | LOCAL else None


def hello_host(record):
    """Read only SNI from one bounded ClientHello; no default route on ambiguity."""
    if len(record)<9 or record[:2]!=b'\x16\x03' or len(record)!=5+int.from_bytes(record[3:5],'big') or record[5]!=1:
        raise ValueError('unexpected TLS record')
    hello=record[9:]
    if len(hello)!=int.from_bytes(record[6:9],'big') or not 40<=len(hello)<=16380:
        raise ValueError('fragmented or unexpected ClientHello')
    i=34  # legacy_version + opaque random
    def blob(n):
        nonlocal i
        if i+n>len(hello): raise ValueError('short ClientHello')
        out=hello[i:i+n]; i+=n; return out
    def num(n): return int.from_bytes(blob(n),'big')
    blob(num(1)); blob(num(2)); blob(num(1))
    count=num(2)
    if i+count!=len(hello): raise ValueError('incorrect extension lengths')
    sni=None
    while i<len(hello):
        typ=num(2); value=blob(num(2))
        if typ!=0: continue
        if sni is not None or len(value)<6 or int.from_bytes(value[:2],'big')!=len(value)-2 or value[2]!=0 or int.from_bytes(value[3:5],'big')!=len(value)-5:
            raise ValueError('bad or ambiguous SNI')
        sni=value[5:].decode('ascii')
    if sni not in PUBLIC|LOCAL: raise ValueError('not a selected domain route')
    return sni


async def first_record(reader):
    async with asyncio.timeout(6):
        h=await reader.readexactly(5)
        size=int.from_bytes(h[3:5],'big')
        if h[:2]!=b'\x16\x03' or not 64<=size<=16384: raise ValueError('not a bounded TLS handshake record')
        return h+await reader.readexactly(size)


async def pipe(source,target,*,server_hello=None):
    prefix=b''
    try:
        while data:=await asyncio.wait_for(source.read(65536),180):
            target.write(data)
            await asyncio.wait_for(target.drain(),15)
            if server_hello is not None:
                prefix+=data[:6-len(prefix)]
                if len(prefix)>=6:
                    # A forwarded ClientHello or a server fatal alert is not
                    # transport proof. Require a ServerHello in the return flight;
                    # the client action asserts negotiation and authorization.
                    if prefix[:2]==b'\x16\x03' and prefix[5]==2:
                        server_hello()
                    server_hello=None
        target.write_eof()
    except (OSError,TimeoutError): pass


@contextmanager
def split(public, private, *, ingress=None):
    """With direct ingress, loopback refuses public names and vice versa."""
    box={}
    ready=threading.Event()
    events=Counter()
    active=set()
    let=threading.Lock()
    async def call(reader,writer,*,reflected=False):
        if len(active)>=128:
            writer.close(); return
        task=asyncio.current_task();active.add(task)
        upstream=None
        try:
            if reflected and not await ingress.admit(writer):return
            record=await first_record(reader)
            name=hello_host(record)
            if ingress is not None and reflected != (name in PUBLIC):return
            if name in LOCAL: dest=asyncio.open_connection('127.0.0.1', private)
            elif isinstance(public,Path): dest=asyncio.open_unix_connection(public)
            else: dest=asyncio.open_connection('127.0.0.1',public)
            r,upstream=await asyncio.wait_for(dest,7)
            upstream.write(record)
            await asyncio.wait_for(upstream.drain(),7)
            def received():
                with let: events[name]+=1
            async with asyncio.TaskGroup() as group:
                group.create_task(pipe(reader,upstream));group.create_task(pipe(r,writer,server_hello=received))
        except (OSError,TimeoutError,ValueError,asyncio.IncompleteReadError): pass
        finally:
            writer.close()
            if upstream is not None: upstream.close()
            active.discard(task)
    async def main():
        stopped=asyncio.Event()
        box['stop']=lambda:loop.call_soon_threadsafe(stopped.set)
        loop=asyncio.get_running_loop()
        from contextlib import AsyncExitStack
        async with AsyncExitStack() as stack:
            server=await stack.enter_async_context(await asyncio.start_server(call,'127.0.0.1',443 if ingress else 0))
            if ingress is not None:
                edge=await stack.enter_async_context(await asyncio.start_server(
                    lambda r,w:call(r,w,reflected=True),sock=ingress.listener,backlog=64))
            box['port']=server.sockets[0].getsockname()[1]; ready.set()
            await stopped.wait()
            server.close()
            if ingress is not None:edge.close()
            for task in tuple(active):task.cancel()
            await asyncio.gather(*tuple(active),return_exceptions=True)
    def serve():
        try:asyncio.run(main())
        finally:ready.set()
    thread=threading.Thread(target=serve,daemon=True)
    thread.start()
    if not ready.wait(8) or 'port' not in box: raise RuntimeError('domain split listener did not start')
    def snapshot():
        if ingress is not None:ingress.check()
        with let:return dict(events)
    try:
        yield box['port'],snapshot,box['stop']
    finally:
        if thread.is_alive():box['stop']();thread.join(8)
        if thread.is_alive():raise RuntimeError('domain split relay did not close')
