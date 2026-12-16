#!/usr/bin/python3
"""Allow stock TLS to fetch one CA-signed CRL without giving the AVD Internet access."""
import http.server
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

MAX_CRL = 4 * 1024 * 1024
DP = re.compile(r'(?P<host>(?:e[5-8]|r1[0-3]|y[er][1-3])\.c\.lencr\.org)(?P<path>/[1-9][0-9]{0,3}\.crl)\Z')


def read_crl(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or not 64<=info.st_size<=MAX_CRL:
            raise ValueError('expected one bounded DER CRL file')
        body=f.read(MAX_CRL+1)
        if len(body)!=info.st_size or body[:1]!=b'\x30':raise ValueError('invalid DER CRL body')
        return body


def checked_snapshot(root, chain, incoming, *, profile='sso'):
    """Verify signature, time, revocation status and hostname with the real served chain."""
    names={'sso':'matrix.datamancy.net','direct':'donetick-native.datamancy.net'}
    if profile not in names:raise ValueError('unreviewed revocation profile')
    body=read_crl(incoming)
    leaf,sep,rest=chain.partition(b'-----END CERTIFICATE-----')
    if not sep or not rest.strip():raise ValueError('expected full production chain')
    leaf+=sep+b'\n'
    with tempfile.TemporaryDirectory(dir=root) as d:
        tmp=Path(d); (tmp/'leaf').write_bytes(leaf);(tmp/'chain').write_bytes(rest.lstrip())
        (tmp/'der').write_bytes(body)
        def openssl(*args):
            result=subprocess.run(['/usr/bin/openssl',*args],cwd=tmp,stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL,timeout=6,check=False)
            if result.returncode:raise ValueError('production leaf CRL validation refused')
            return result.stdout
        uris=re.findall(rb'URI:([^\s,]+)',openssl('x509','-in','leaf','-noout','-ext','crlDistributionPoints'))
        match=DP.fullmatch(uris[0].decode('ascii').removeprefix('http://')) if len(uris)==1 and uris[0].startswith(b'http://') else None
        if match is None:raise ValueError('expected exactly one reviewed leaf CRL endpoint')
        openssl('crl','-inform','DER','-in','der','-out','crl')
        openssl('verify','-CAfile','/etc/ssl/certs/ca-certificates.crt','-untrusted','chain','-CRLfile','crl',
                '-crl_check','-purpose','sslserver','-verify_hostname',names[profile],'leaf')
    (root/'issuer-crl.der').write_bytes(body)
    (root/'issuer-crl.json').write_text(json.dumps(match.groupdict()))
    return root/'issuer-crl.json'


def endpoint(manifest):
    obj=json.loads(manifest.read_text())
    if set(obj)!={'host','path'} or not DP.fullmatch(obj['host']+obj['path']):
        raise ValueError('invalid leaf CRL dispatch endpoint')
    return obj['host'],obj['path']


def serve(manifest):
    host,path=endpoint(manifest)
    body=read_crl(manifest.with_suffix('.der'))
    class FixedHttp(http.server.HTTPServer):
        request_queue_size=32
        def get_request(self):
            conn,peer=super().get_request();conn.settimeout(3);return conn,peer
        def handle_error(self,*_):pass
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_GET(self):
            if self.path!=path or self.headers.get_all('Host')!=[host] or any(h in self.headers for h in ('Transfer-Encoding','Content-Length')):
                self.send_error(404);return
            self.send_response(200)
            self.send_header('Content-Type','application/pkix-crl')
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','no-cache')
            self.end_headers();self.wfile.write(body)
    with FixedHttp(('127.0.0.1',80),Handler) as server:server.serve_forever()


if __name__=='__main__':
    mode,filename=sys.argv[1:];p=Path(filename)
    if mode=='host':print(endpoint(p)[0])
    elif mode=='serve':serve(p)
    else:raise SystemExit(2)
