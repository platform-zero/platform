"""Check the native service's topic ACL independently of the browser edge's 403."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
from publisher import HOST, TOPIC


def verify():
    site = Path(os.environ['PW_SITE'])
    grant = re.fullmatch(r'issuer-login=ntfyvisitor\nnative-login=ntfy-visitor\npersonal-token=(tk_[A-Za-z0-9]{29})\n', (site/'visitor-token').read_text())
    if not grant: raise ValueError('invalid visitor grant')
    ctx = ssl.create_default_context(cafile=str(site/'edge-ca.pem'))
    for headers, expected in (({},401), ({'Authorization':'Bearer '+grant[1]},403)):
        c = http.client.HTTPSConnection(HOST,context=ctx,timeout=10)
        try:
            c.sock = ctx.wrap_socket(socket.create_connection(('127.0.0.1',int(os.environ['PW_WEB_PORT'])),10),server_hostname=HOST)
            c.request('GET','/'+TOPIC+'/json?poll=1',headers=headers); r=c.getresponse(); body=r.read(2048)
            if r.status!=expected: raise RuntimeError('unexpected native refusal status')
            if expected==403:
                error=json.loads(body)
                if (error.get('code'),error.get('http'),error.get('error'))!=(40301,403,'forbidden'): raise RuntimeError('not a native topic denial')
        finally: c.close()

if __name__=='__main__': verify()
