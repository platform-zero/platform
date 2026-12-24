"""Restricted client: four fixed HTTPS GETs, no redirects, discovery or retries."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from journey_registry import unique

HOST='forgejo.p0.home.arpa'


def require(ok):
    if not ok:raise PermissionError('private issue read failed')


def get(ctx,path,token):
    with socket.create_connection(('127.0.0.1',443),timeout=10) as raw:
        client=http.client.HTTPSConnection(HOST,443,context=ctx,timeout=10)
        try:
            client.sock=ctx.wrap_socket(raw,server_hostname=HOST)
            client.request('GET','/api/v1/'+path,headers={'Authorization':'token '+token,'Accept':'application/json'})
            response=client.getresponse();data=response.read(65537)
            require(len(data)<=65536 and response.getheader('Content-Type','').split(';')[0]=='application/json')
            return response.status,json.loads(data,object_pairs_hook=unique)
        finally:client.close()


def exercise(grant,request,*,mark=lambda _:None):
    pin=grant['binding'];tag=pin['tag'];publisher,reader,outsider=pin['subjects']
    require(pin['journey']=='forgejo.read-issue' and re.fullmatch('[a-f0-9]{16}',tag))
    path='repos/cafjpublisher/ca-review-'+tag+'/issues/1'
    for role,login,subject in [('reader','cafjreader',reader),('outsider','cafjdenied',outsider)]:
        token=grant[role]
        mark(role+'identity')
        status,user=request('user',token)
        require(status==200 and user['login']==login and type(user['id']) is int and user['id']==subject
                and user['is_admin'] is False)
        mark(role+'request')
        status,item=request(path,token)
        mark(role+'response')
        if role=='outsider':
            # Forgejo 17 APINotFound includes an empty errors array. Never
            # accept repository-specific details in this denial.
            require(status==404 and isinstance(item,dict) and set(item)<={'message','url','errors'}
                    and item.get('errors',[])==[] and isinstance(item.get('url',''),str)
                    and isinstance(item['message'],str) and item['message']
                    and tag not in json.dumps(item) and 'P0 CA review' not in json.dumps(item))
        else:
            require(status==200 and type(item['id']) is int and item['id']==pin['issue'] and item['number']==1
                    and item['title']=='P0 CA review '+tag and item['body']=='' and item['state']=='open'
                    and item['comments']==0 and item['user']['login']=='cafjpublisher' and item['user']['id']==publisher
                    and item['repository']['id']==pin['repository'] and item['repository']['full_name']=='cafjpublisher/ca-review-'+tag)


if __name__=='__main__':
    require(len(sys.argv)==1 and os.getuid()!=0 and Path('/run/.containerenv').is_file())
    home=Path(os.environ['PW_SITE'])
    ctx=ssl.create_default_context(cafile=str(home/'edge-ca.pem'))
    stages=['readeridentity','readerrequest','readerresponse','outsideridentity','outsiderrequest','outsiderresponse']
    progress=[]
    try:
        exercise(json.loads((home/'grant.json').read_bytes(),object_pairs_hook=unique),
                 lambda path,token:get(ctx,path,token),mark=progress.append)
    except Exception:
        if progress:sys.exit(40+stages.index(progress[-1]))
        raise
    with (home/'observed').open('xb') as out:out.write(b'forgejo.read-issue\n')
