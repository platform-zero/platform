"""Seafile REST upload: one new plain text draft in the named library root."""
import http.client
import json
import re
import secrets
from urllib.parse import urlsplit


def draft(origin,context,headers,library,filename,fields):
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,94}\.txt',filename)
            or not isinstance(fields,dict) or set(fields)!={'text'} or not isinstance(fields['text'],str)
            or not fields['text'].strip() or '\0' in fields['text']):
        raise ValueError('invalid draft')
    content=fields['text'].encode()
    if len(content)>512*1024: raise ValueError('draft too large')
    conn=http.client.HTTPSConnection(origin.hostname,origin.port,timeout=20,context=context)
    try:
        conn.request('GET',f'/api2/repos/{library}/upload-link/?p=/',headers=headers)
        response=conn.getresponse()
        if response.status in (401,403,404): return {'error':'denied-or-absent','status':response.status}
        if response.status!=200 or response.headers.get_content_type()!='application/json':
            raise ValueError('upload link unavailable')
        raw=response.read(4097)
        if len(raw)>4096: raise ValueError('invalid upload link')
        link=urlsplit(json.loads(raw))
        if (link.scheme!='https' or link.netloc!=origin.netloc or link.query or link.fragment
                or not re.fullmatch(r'/seafhttp/upload-api/[A-Za-z0-9_-]{16,128}',link.path)):
            raise ValueError('unexpected upload target')
        boundary=secrets.token_hex(32)
        body=(f'--{boundary}\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n'
              f'--{boundary}\r\nContent-Disposition: form-data; name="replace"\r\n\r\n0\r\n'
              f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
              'Content-Type: text/plain\r\n\r\n').encode()+content+f'\r\n--{boundary}--\r\n'.encode()
        # The short-lived upload capability is sufficient; never forward the account token.
        conn.request('POST',link.path+'?ret-json=1',body,{'Content-Type':'multipart/form-data; boundary='+boundary})
        reply=conn.getresponse()
        if reply.status!=200: return {'error':'write-uncertain','status':reply.status}
        raw=reply.read(8193)
        if len(raw)>8192: raise ValueError('invalid upload response')
        item,=json.loads(raw)
        if item['name']!=filename or item['size']!=len(content) or not re.fullmatch('[a-f0-9]{40}',item['id']):
            raise ValueError('unconfirmed draft')
        return {'result':{'name':item['name'],'size':item['size'],'id':item['id']}}
    finally:
        conn.close()
