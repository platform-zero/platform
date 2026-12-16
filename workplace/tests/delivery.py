"""Guest control. Import the exact staged native module; publish only synthetic witness fields."""
import runpy
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
from pathlib import Path
import time


phase='input'


def main(addr,ca,handoff,private_mail):
    global phase
    if not ipaddress.IPv4Address(addr).is_private:
        raise ValueError('unexpected SMTP address')
    match=re.fullmatch(r'login=alice\ninitial-password=([a-f0-9]{64})\n',Path(handoff).read_text())
    if not match:
        raise ValueError('disposable account required')
    library=Path(__file__).with_name('p0-submission')
    module=runpy.run_path(str(library))
    context=ssl.create_default_context(cafile=ca)
    passwords={}
    for role,login in (('reader','bob'),('visitor','outsider')):
        record=(Path(private_mail)/role).read_text()
        credentials=re.fullmatch('login='+login+r'\ninitial-password=([a-f0-9]{64})\n',record)
        if not credentials: raise ValueError('disposable mailbox required')
        passwords[login]=credentials[1]
    connect=socket.create_connection
    def private(endpoint,*args,**kwargs):
        if endpoint not in (('mail',2465),('mail',2993)):
            raise ValueError('unexpected endpoint')
        return connect((addr,endpoint[1]),*args,**kwargs)
    socket.create_connection=private
    def inbox(name,mid=None):
        return module['inbox']('mail',2993,name+'@p0.home.arpa',passwords[name],context,mid)['result']
    def submit(**fields):
        return module['submit']('mail',2465,'alice@p0.home.arpa',match[1],context,**fields)
    print(json.dumps(deliver(inbox,submit,'outsider')))


def deliver(inbox,submit,other,reader='bob'):
    global phase
    tag=secrets.token_hex(8)
    phase='baseline'
    initial=inbox(reader)
    phase='submit'
    receipt=submit(recipient=reader+'@p0.home.arpa',subject='Research handoff '+tag,text='Meeting confirmed '+tag)
    mid=receipt['result']['messageId']
    phase='receipt'
    # SMTP acceptance can precede local queue delivery. Do not submit again.
    deadline=time.monotonic()+60
    for attempt in range(31):
        status=inbox(reader,mid)
        if status['matched']: break
        if attempt==30 or time.monotonic()>=deadline:
            if status['messages']==initial['messages']: phase='queued'
            raise RuntimeError('delivery not observed')
        time.sleep(2)
    phase='unread'
    if inbox(reader)!={k:v+1 for k,v in initial.items()}:
        raise RuntimeError('unexpected mailbox state')
    phase='exclusion'
    if inbox(other,mid)['matched']: raise RuntimeError('unexpected other mailbox receipt')
    return {'tag':tag,**receipt['result'],'unseen':True,'otherAbsent':True}


if __name__=='__main__':
    try:
        main(*sys.argv[1:])
    except Exception as error:
        import traceback
        frames=traceback.extract_tb(error.__traceback__)
        line=next((f.lineno for f in reversed(frames) if Path(f.filename).name=='p0-submission'),0)
        kind=type(error).__name__.lower()
        if kind not in ('permissionerror','valueerror','error','runtimeerror','timeouterror','oserror','sslerror'):
            kind='other'
        raise SystemExit(f'{phase}-{kind}-{line}') from None
