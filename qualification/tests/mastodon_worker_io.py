"""Child of the offline control ONLY: replace OS namespace, NSS and TLS device I/O.
Run the selected isolated worker argv itself. No DNS, socket, real Chromium or real certificates.
"""
import io
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import sys
from unittest.mock import patch

CA = b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
LEAF = b'not a certificate: mastodon offline TLS boundary'


def local(args, **kwargs):
    assert kwargs['check'] is True
    if args == ('/usr/bin/ip','-j','link','show'):
        out=b'[{"ifname":"lo","flags":["LOOPBACK","UP"]}]'
    elif args[0] == '/usr/bin/openssl':
        assert args[1] in ('x509','verify') and any(Path(v).is_file() and Path(v).read_bytes()==CA for v in args[2:] if str(v).endswith('.pem'))
        out=b'CA:TRUE'
    else:
        assert args[0]=='/usr/bin/certutil' and args[1] in ('-N','-A')
        if args[1]=='-A':
            assert Path(args[-1]).read_bytes()==CA
            (Path(args[3].removeprefix('sql:'))/'social.trusted').touch(exist_ok=False)
        out=b''
    return subprocess.CompletedProcess(args,0,out)


class TLS:
    def __init__(self,protocol): assert protocol==ssl.PROTOCOL_TLS_CLIENT
    def load_verify_locations(self,cafile): assert Path(cafile).read_bytes()==CA
    def cert_store_stats(self): return {'x509':1,'crl':0,'x509_ca':1}
    def wrap_socket(self,sock,server_hostname):
        assert server_hostname=='social.p0.home.arpa'; return self
    def getpeercert(self,binary_form=False):
        return LEAF if binary_form else {'subjectAltName':(('DNS','social.p0.home.arpa'),)}
    def __enter__(self): return self
    def __exit__(self,*exc): pass
    def close(self): pass


def loopback(addr,timeout):
    assert addr==('127.0.0.1',443) and timeout==8
    return io.BytesIO()   # file-like external stream; no socket


if __name__=='__main__':
    assert sys.flags.isolated and sys.flags.dont_write_bytecode
    sys.argv = sys.argv[1:]; assert Path(sys.argv[0]).name=='guest_mastodon_worker.py'
    with patch.object(subprocess,'run',local), patch.object(socket,'create_connection',loopback), patch.object(ssl,'SSLContext',TLS):
        runpy.run_path(sys.argv[0],run_name='__main__')
