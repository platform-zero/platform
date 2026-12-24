"""Stock Git with a disposable HTTPS ref advertisement, no Forgejo or WAN traffic."""
import base64
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import urlsplit

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'clients'))
from repository import AuthenticationRequired, head


class Git(unittest.TestCase):
    def test_reject_ambiguous_targets(self):
        for target in ('http://example.org','https://foo@site.invalid','https://site.invalid/path',
                       'https://site.invalid:8443','https://site.invalid?foo','https://site.invalid/../'):
            with self.assertRaises(ValueError): head(urlsplit(target),'peer','t'*40,'owner','repo')

    def test_private_transport(self):
        if sys.argv[1:]!=['--loopback']:
            subprocess.run(['unshare','--user','--map-root-user','--net','--','sh','-ec',
                'ip link set lo up; exec setpriv --no-new-privs "$@"','probe',sys.executable,'-IB',__file__,'--loopback'],
                check=True,timeout=45)
            return
        self.assertEqual([n for _,n in socket.if_nameindex()],['lo'])
        origin=urlsplit('https://forgejo.p0.home.arpa'); token=secrets.token_hex(20)
        expected='Basic '+base64.b64encode(('peer:'+token).encode()).decode()
        calls=[];oid=secrets.token_hex(20)
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                calls.append((self.path,self.headers.get('Authorization')==expected))
                if self.path.startswith('/owner/redirect.git/'):
                    self.send_response(302);self.send_header('Location','/other');self.send_header('Content-Length','0');self.end_headers();return
                if self.path.startswith('/owner/revoked.git/'):
                    self.send_response(401);self.send_header('WWW-Authenticate','Basic realm="disposable"')
                    self.send_header('Content-Length','0');self.end_headers();return
                if self.path.startswith('/owner/fault.git/'):
                    self.send_error(500);return
                if not calls[-1][1]: self.send_error(401);return
                line=oid.encode()+b' HEAD\0symref=HEAD:refs/heads/main\n'
                branch=oid.encode()+b' refs/heads/main\n'
                data=b'001e# service=git-upload-pack\n0000'+b''.join(f'{len(row)+4:04x}'.encode()+row for row in (line,branch))+b'0000'
                self.send_response(200);self.send_header('Content-Type','application/x-git-upload-pack-advertisement')
                self.send_header('Content-Length',str(len(data)));self.end_headers()
                self.wfile.write(data)
        with tempfile.TemporaryDirectory() as tmp,HTTPServer(('127.0.0.1',0),Fixture) as server:
            ca=Path(tmp)/'ca.pem';key=Path(tmp)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                '-noenc','-days','1','-subj','/CN='+origin.hostname,'-addext','subjectAltName=DNS:'+origin.hostname,
                '-keyout',key,'-out',ca],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(ca,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                def read(repo): return head(origin,'peer',token,'owner',repo,forward=server.server_port,ca=ca)
                self.assertEqual(read('repo'),{'head':oid})
                with self.assertRaises(AuthenticationRequired): read('revoked')
                for name in ('redirect','fault'):
                    with self.assertRaises(subprocess.CalledProcessError) as caught: read(name)
                    self.assertIsNone(caught.exception.stderr)
                    self.assertNotIn(token,str(caught.exception))
                self.assertEqual(calls,[(f'/owner/{r}.git/info/refs?service=git-upload-pack',True)
                                        for r in ('repo','revoked','redirect','fault')])
            finally: server.shutdown();thread.join()


if __name__=='__main__': unittest.main(argv=[__file__])
