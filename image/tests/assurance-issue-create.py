"""One-use synthetic publisher; injected only for disposable direct rehearsal."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl

home=Path(os.environ['PW_SITE'])
assert os.getuid()!=0 and os.environ['HOME']==str(home) and Path('/run/.containerenv').is_file()
tag,token=(home/'publisher').read_text().splitlines()
assert re.fullmatch('[0-9a-f]{16}',tag) and re.fullmatch('[A-Za-z0-9_-]{32,128}',token)
ctx=ssl.create_default_context(cafile=str(home/'edge-ca.pem'))
host='forgejo.p0.home.arpa'


def send(method,path,fields,expected):
    with socket.create_connection(('127.0.0.1',443),timeout=10) as raw:
        conn=http.client.HTTPSConnection(host,443,context=ctx,timeout=15)
        try:
            conn.sock=ctx.wrap_socket(raw,server_hostname=host)
            conn.request(method,'/api/v1/'+path,body=json.dumps(fields).encode(),
                         headers={'Authorization':'token '+token,'Content-Type':'application/json'})
            response=conn.getresponse();data=response.read(65537)
            if response.status!=expected:
                # Fixed diagnostics only. Never pass response text or token data.
                stage=40 if path=='user/repos' else 45 if method=='PUT' else 50
                raise SystemExit(stage+{401:1,403:2,404:3,422:4}.get(response.status,0))
            assert len(data)<=65536
            return json.loads(data) if data else None
        finally:conn.close()


name='ca-review-'+tag
repo=send('POST','user/repos',dict(name=name,private=True,auto_init=False),201)
assert repo['private'] is True and repo['full_name']=='cafjpublisher/'+name
base='repos/cafjpublisher/'+name
send('PUT',base+'/collaborators/cafjreader',dict(permission='read'),204)
issue=send('POST',base+'/issues',dict(title='P0 CA review '+tag,body=''),201)
assert issue['number']==1
with (home/'created').open('x') as f:f.write(f"{repo['id']}:{issue['id']}\n")
