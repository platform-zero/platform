import asyncio
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from catalog import required_cases
from domain_gateway import Window
from domain_mux import PUBLIC, LOCAL, hello_host, required_hosts, split


def hello(host):
    inp,out=ssl.MemoryBIO(),ssl.MemoryBIO()
    client=ssl.create_default_context().wrap_bio(inp,out,server_hostname=host)
    with_retry=False
    try:client.do_handshake()
    except ssl.SSLWantReadError:with_retry=True
    assert with_retry
    return out.read()


class DomainMux(unittest.TestCase):
    def test_all_32_cases_have_explicit_expected_authorities(self):
        cases=required_cases(True)
        self.assertEqual(len(cases),32)
        for case in cases:
            targets=required_hosts(case)
            if case==('qbittorrent','web'): self.assertEqual(targets,frozenset())
            else:
                self.assertIn('auth.datamancy.net',targets)
                self.assertTrue(targets<=PUBLIC|LOCAL)
                self.assertGreaterEqual(len(targets),2)

    def test_exact_real_routes(self):
        for host in ('auth.datamancy.net','api.matrix.datamancy.net','qbittorrent.datamancy.net'):
            self.assertEqual(hello_host(hello(host)),host)

    def test_incomplete_or_unapproved_client_hello_is_refused(self):
        for data in (hello('auth.p0.home.arpa'),hello('auth.datamancy.net.invalid'),hello('example.org'),
                     hello('mail.datamancy.net'),hello('auth.datamancy.net')[:-1],b'CONNECT host:443'):
            with self.subTest(size=len(data)),self.assertRaises(ValueError):hello_host(data)


class SplitProof(unittest.IsolatedAsyncioTestCase):
    async def test_tls_alert_does_not_count_as_bidirectional_handshake(self):
        offer=hello('auth.datamancy.net')
        alert=b'\x15\x03\x03\x00\x02\x02\x28'
        async def refuse(reader,writer):
            await reader.readexactly(len(offer))
            writer.write(alert); await writer.drain()
            writer.close(); await writer.wait_closed()
        async with await asyncio.start_server(refuse,'127.0.0.1',0) as host:
            with split(host.sockets[0].getsockname()[1],0) as (port,read,_):
                reader, writer=await asyncio.open_connection('127.0.0.1',port)
                try:
                    writer.write(offer); await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(len(alert)),3),alert)
                    self.assertEqual(read(),{})
                finally:
                    writer.close(); await writer.wait_closed()

    async def test_tls_preserves_sni_trust_and_separate_ingress(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory(dir='/dev/shm')))
        cert,key=root/'cert',root/'key'
        subprocess.run(['openssl','req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                        '-noenc','-days','1','-subj','/CN=auth.datamancy.net',
                        '-addext','subjectAltName=DNS:auth.datamancy.net,DNS:kopia.datamancy.net',
                        '-keyout',key,'-out',cert],check=True,capture_output=True)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        expected=ssl.create_default_context(cafile=cert)
        hits=[]
        def leaf(kind):
            async def serve(r,w):
                hits.append(kind);w.write(kind.encode());await w.drain();w.close();await w.wait_closed()
            return serve
        async with (await asyncio.start_unix_server(leaf('WAN-TLS'),root/'guest',ssl=tls) as public,
                    await asyncio.start_server(leaf('SITE-TLS'),'127.0.0.1',0,ssl=tls) as local):
            window=Window(root,'127.0.0.1','127.0.0.1','127.0.0.1')
            async with await asyncio.start_server(lambda r,w:window.work(r,w,internet=True),'127.0.0.1',0) as upstream:
                window.tcp_port=upstream.sockets[0].getsockname()[1]
                async with await asyncio.start_unix_server(lambda r,w:window.work(r,w,internet=False),root/'out'):
                    # A router peer sending a TLS ClientHello is not sufficient without the one-use ticket.
                    r,w=await asyncio.open_connection('127.0.0.1',window.tcp_port)
                    w.write(hello('auth.datamancy.net'));await w.drain()
                    self.assertEqual(await asyncio.wait_for(r.read(1),4),b'')
                    w.close();await w.wait_closed()
                    original=asyncio.get_running_loop().getaddrinfo
                    async def resolver(host,port,**kw):
                        if host=='auth.datamancy.net' and port==443:
                            return [(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]
                        return await original(host,port,**kw)
                    def connect(port,name):
                        with socket.create_connection(('127.0.0.1',port),3) as raw,expected.wrap_socket(raw,server_hostname=name) as tls_socket:
                            return tls_socket.recv(20)
                    with patch.object(asyncio.get_running_loop(),'getaddrinfo',side_effect=resolver):
                        with split(root/'out',local.sockets[0].getsockname()[1]) as (port,read,_):
                            self.assertEqual(await asyncio.to_thread(connect,port,'auth.datamancy.net'),b'WAN-TLS')
                            self.assertEqual(await asyncio.to_thread(connect,port,'kopia.datamancy.net'),b'SITE-TLS')
                            self.assertEqual(read(),{'auth.datamancy.net':1,'kopia.datamancy.net':1})
        self.assertEqual(hits,['WAN-TLS','SITE-TLS'])
        self.assertFalse(window.pending)
