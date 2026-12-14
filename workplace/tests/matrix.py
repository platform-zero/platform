#!/usr/bin/python3 -IB
"""Private Matrix test. Native SDK and device store run outside the Element browser."""
import asyncio
import json
import logging
import os
from pathlib import Path
import socket
import ssl
import sys

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'clients')]


async def client(grant,action,fields):
    from messaging import command
    site=Path(os.environ['PW_SITE']).resolve(strict=True)
    if not site.is_relative_to('/dev/shm') or os.environ['PW_JOURNEY_SITE']!='scoped-arpa':
        raise ValueError('not a disposable VM')
    hs='matrix.p0.home.arpa'
    ctx=ssl.create_default_context(cafile=str(site/'edge-ca.pem'))
    loop=asyncio.get_running_loop()
    resolve=loop.getaddrinfo
    async def scoped(host,port,*args,**kwargs):
        if (host,port)!=(hs,443):
            raise ValueError('unexpected endpoint')
        return await resolve('127.0.0.1',int(os.environ['PW_WEB_PORT']),*args,**kwargs)
    loop.getaddrinfo=scoped
    actor={**grant,'origin':'https://'+hs,'username':'@chatbob:'+hs}
    actor.setdefault('peer',{'user':'@chatalice:'+hs})
    if actor['peer']['user']!='@chatalice:'+hs:
        raise PermissionError('unexpected Matrix sender')
    if action=='first-device':
        from matrix_signing import commission
        return await commission(site,actor,ctx)
    result=await command(site/'device',actor,'read' if action=='restore' else action,fields,ssl=ctx)
    if action=='restore':
        return {'restored':result['text']==fields['expected']}
    return result


if __name__=='__main__':
    if sys.argv[1]=='--client':
        os.umask(0o077)
        logging.disable(logging.CRITICAL)
        try:
            with os.fdopen(3) as channel:
                grant=json.load(channel)
            print(json.dumps(asyncio.run(client(grant,**json.load(sys.stdin)))))
        except Exception as exc:
            import traceback
            trace=traceback.extract_tb(exc.__traceback__)
            print(json.dumps({'error':type(exc).__name__,'lines':[f.lineno for f in trace]}))
            sys.exit(1)
    else:
        from native import exercise
        exercise(Path(sys.argv[1]).resolve(strict=True),'matrix')
