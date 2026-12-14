"""One explicit Python cell on the caller's running Jupyter server. Never spawn or stop a server."""
import asyncio
from datetime import datetime, timezone
import http.client
import json
import re
from uuid import uuid4, UUID


def reply(messages, parent):
    """Accept only bounded, plain text output paired with the original shell acknowledgement."""
    outputs=[]
    idle=False
    count=None
    size=0
    for m in messages:
        if m.get('parent_header',{}).get('msg_id')!=parent: continue
        channel=m['channel']
        kind=m['header']['msg_type']
        data=m['content']
        if channel=='shell' and kind=='execute_reply':
            if data.get('status')!='ok' or count is not None or type(data.get('execution_count')) is not int:
                raise RuntimeError('execution failed or ambiguous')
            count=data['execution_count']
        if channel!='iopub': continue
        if kind=='status' and data['execution_state']=='idle': idle=True
        elif kind=='stream':
            if data['name'] not in ('stdout','stderr') or not isinstance(data['text'],str):
                raise ValueError('unsupported stream')
            size+=len(data['text'].encode())
            if size>262144: raise ValueError('output too large')
            outputs.append({'output_type':'stream','name':data['name'],'text':data['text']})
        elif kind not in ('status','execute_input'):
            raise ValueError('only plain text stream output is supported')
    return (count,outputs) if idle and count is not None else None


async def execute(origin,context,path,authorization,code):
    import aiohttp
    async def no_redirect(*_): raise PermissionError('unexpected kernel redirect')
    trace=aiohttp.TraceConfig()
    trace.on_request_redirect.append(no_redirect)
    session=str(uuid4())
    parent=str(uuid4())
    header=dict(msg_id=parent,session=session,username='client',version='5.3',msg_type='execute_request',
                date=datetime.now(timezone.utc).isoformat())
    message=dict(header=header,parent_header={},channel='shell',metadata={},buffers=[],
                 content=dict(code=code,silent=False,store_history=True,allow_stdin=False,stop_on_error=True,user_expressions={}))
    async with asyncio.timeout(90), aiohttp.ClientSession(trace_configs=[trace],trust_env=False) as client:
        async with client.ws_connect('wss://'+origin.netloc+path+'/channels?session_id='+session,
                headers={'Authorization':authorization},ssl=context,max_msg_size=524288) as socket:
            await socket.send_json(message)
            received=[]
            for _ in range(128):
                row=await socket.receive_json()
                if row.get('parent_header',{}).get('msg_id')!=parent: continue
                received.append(row)
                result=reply(received,parent)
                if result is not None: return result
            raise RuntimeError('no complete execution witness')


def run(origin,context,headers,user,fields):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}',user): raise ValueError('invalid Hub user')
    if (not isinstance(fields,dict) or set(fields)!={'code'} or not isinstance(fields['code'],str)
            or not fields['code'].strip() or len(fields['code'].encode())>65536):
        raise ValueError('expected one explicit cell')
    def api(method,path,expected,body=None):
        conn=http.client.HTTPSConnection(origin.hostname,origin.port,context=context,timeout=30)
        try:
            conn.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers=headers)
            response=conn.getresponse()
            if response.status!=expected: raise RuntimeError('unexpected Jupyter response')
            if expected==204: return None
            if response.headers.get_content_type()!='application/json': raise ValueError('unexpected content')
            raw=response.read(1048577)
            if len(raw)>1048576: raise ValueError('oversized response')
            return json.loads(raw)
        finally:
            conn.close()
    if api('GET','/hub/api/user',200)['name']!=user: raise PermissionError('wrong Hub principal')
    root='/user/'+user+'/api/'
    kernel=api('POST',root+'kernels',201,{'name':'python3'})
    kernel_path=root+'kernels/'+str(UUID(kernel['id']))
    try:
        count,outputs=asyncio.run(execute(origin,context,kernel_path,headers['Authorization'],fields['code']))
    finally:
        # Exactly one close of the kernel just created, never a Hub server-stop request.
        api('DELETE',kernel_path,204)
    fresh=api('POST',root+'contents',201,{'type':'notebook'})
    name=fresh['path']
    if fresh['type']!='notebook' or not re.fullmatch(r'Untitled[0-9]*\.ipynb',name):
        raise RuntimeError('unexpected new notebook')
    cell=dict(cell_type='code',metadata={},source=fields['code'],outputs=outputs,execution_count=count,id=uuid4().hex)
    notebook=dict(cells=[cell],metadata={},nbformat=4,nbformat_minor=5)
    saved=api('PUT',root+'contents/'+name,200,dict(type='notebook',format='json',content=notebook))
    if saved['path']!=name: raise RuntimeError('unexpected saved path')
    return {'result':{'path':name,'executionCount':count,'outputs':outputs}}
