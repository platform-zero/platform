"""Publish once with the commissioned write-only principal. Never log a grant or retry an uncertain write."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import sys

HOST = 'ntfy-native.p0.home.arpa'
TOPIC = 'webservices-alerts'


def publish():
    site = Path(os.environ['PW_SITE'])
    password = (site/'publisher').read_bytes()
    if not re.fullmatch(rb'[a-f0-9]{64}',password): raise ValueError('invalid original publisher')
    ctx = ssl.create_default_context(cafile=str(site/'edge-ca.pem'))
    c = http.client.HTTPSConnection(HOST, timeout=12, context=ctx)
    c.sock = ctx.wrap_socket(socket.create_connection(('127.0.0.1',int(os.environ['PW_WEB_PORT'])),12),server_hostname=HOST)
    suffix = secrets.token_hex(10); title='Site alert '+suffix; body='Review backup '+suffix
    try:
        c.request('POST','/'+TOPIC,body,headers={'Title':title,'Authorization':'Basic '+base64.b64encode(b'ntfy-publisher:'+password).decode()})
        response=c.getresponse()
        if response.status!=200: raise RuntimeError('publish refused: '+str(response.status))
        event=json.loads(response.read(8192))
        if not (event['topic']==TOPIC and event['message']==body and event['event']=='message' and event['title']==title and re.fullmatch('[a-zA-Z0-9]+',event['id'])): raise ValueError('publish acknowledgement mismatch')
        return {k:event[k] for k in ('topic','message','id','title')}
    finally: c.close()


if __name__=='__main__':
    try: print(json.dumps(publish()))
    except Exception as e: sys.exit('ntfy publish failed ('+type(e).__name__+'); not retried')
