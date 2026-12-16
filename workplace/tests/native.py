#!/usr/bin/python3 -IB
"""Disposable native clients. No credentials in paths, argv, logs or a saved grant file."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent


def client():
    # Scoped VM only: equivalent to the browser's private forward. No TLS termination here.
    # Keep the application hostname for SNI, Host and certificate verification.
    site=Path(os.environ['PW_SITE']).resolve(strict=True)
    if not site.is_relative_to('/dev/shm') or os.environ['PW_JOURNEY_SITE']!='scoped-arpa':
        raise ValueError('not a disposable VM')
    app=sys.argv[2]
    ca={'seafile':'seafile-ca.pem','sogo':'sogo-ca.pem','firefly-iii':'finance-ingress-ca.pem'}.get(app,'edge-ca.pem')
    os.environ['SSL_CERT_FILE']=str(site/ca)
    host={'homeassistant':'home.p0.home.arpa','seafile':'files.p0.home.arpa','forgejo':'forgejo.p0.home.arpa',
          'planka':'planka.p0.home.arpa','jupyterhub':'notebooks.p0.home.arpa','sogo':'groupware.p0.home.arpa',
          'mastodon':'social.p0.home.arpa','jellyfin':'jellyfin.p0.home.arpa','wikijs':'wiki.p0.home.arpa',
          'grafana':'grafana.p0.home.arpa','searxng':'websearch.p0.home.arpa',
          'firefly-iii':'firefly.p0.home.arpa','donetick':'donetick-native.p0.home.arpa'}[app]
    local=socket.create_connection
    def connect(address,*args,**kwargs):
        if address!=(host,443):
            raise ValueError('unexpected endpoint')
        return local(('127.0.0.1',int(os.environ['PW_WEB_PORT'])),*args,**kwargs)
    socket.create_connection=connect
    if app=='jupyterhub':
        # The SDK opens its own WebSocket through asyncio, not http.client.
        resolve=socket.getaddrinfo
        def scoped(name,port,*args,**kwargs):
            target=('127.0.0.1',int(os.environ['PW_WEB_PORT']))
            if (name,port) not in ((host,443),target):
                raise ValueError('unexpected notebook address')
            return resolve(*target,*args,**kwargs)
        socket.getaddrinfo=scoped
    if app=='forgejo' and sys.argv[3]=='head':
        from functools import partial
        sys.path.insert(0,str(HERE.parent/'clients'))
        import repository
        repository.head=partial(repository.head,forward=int(os.environ['PW_WEB_PORT']),ca=site/ca)
    del sys.argv[1]
    runpy.run_path(str(HERE.parent/'clients/p0'),run_name='__main__')


def lane_client():
    # The driver inherits an anonymous socket, never a host path or shell command.
    with socket.socket(fileno=4) as channel, os.fdopen(3,'rb') as fd:
        if channel.family!=socket.AF_UNIX or channel.getsockname() or channel.getpeername():
            raise PermissionError('not a private lane link')
        grant=json.loads(fd.read(32769))
        if grant['service']!=sys.argv[2]: raise ValueError('grant mismatch')
        raw=sys.stdin.buffer.read(32769)
        line=json.dumps(dict(grant=grant,args=sys.argv[3:],body=json.loads(raw) if raw else None)).encode()+b'\n'
        if len(line)>60000: raise ValueError('oversize diagnostic')
        channel.sendall(line)
        with channel.makefile('rb') as stream:
            data=stream.readline(1048577)
        if not data.endswith(b'\n'): raise RuntimeError('lost lane reply')
        result=json.loads(data)
        sys.stdout.buffer.write(data)
        raise SystemExit(int('error' in result))


class ClientExit(RuntimeError):
    """A finished client did not establish its witness. Never repeat its actions."""


def lane_driver(app,env,access,binding,timeout):
    import time
    host,child=socket.socketpair()
    with host,child:
        fd=child.fileno()
        proc=subprocess.Popen(['node',HERE/(app+'.cjs')],pass_fds=(fd,),stdin=subprocess.DEVNULL,
                              env=dict(env,P0_NATIVE_LANE_FD=str(fd)))
        child.close()
        deadline=time.monotonic()+timeout
        count=0
        try:
            with host.makefile('rb') as stream:
                while True:
                    host.settimeout(max(.1,deadline-time.monotonic()))
                    line=stream.readline(60001)
                    if not line: break
                    if not line.endswith(b'\n') or count>=24: raise ValueError('invalid lane request')
                    item=json.loads(line)
                    if set(item)!={'grant','args','body'} or item['grant']['service']!=app:
                        raise PermissionError('wrong service')
                    tool=app=='mastodon' and count==0 and item['args']==['whoami']
                    chat=getattr(access,'cold_chat',None) if app=='matrix' else None
                    if chat: chat.provision(item)
                    reply=access.request('native-test',name='research',actor=binding['actor'],lane=binding['lane'],tool=tool,**item)
                    if chat and 'result' in reply: chat.witness(item,reply,Path.cwd()/'device.age')
                    if tool and 'result' in reply: print('Pi mastodon_whoami → lane CLI returned',flush=True)
                    if 'failure' in reply:
                        print('Guest adapter failed:',app,reply['failure'],flush=True)
                        raise ClientExit('guest client failed')
                    if reply.get('error')=='enrollment-stopped' and app=='matrix':
                        print('Matrix enrollment stopped:',reply['kind'],reply['lines'],flush=True)
                    if reply.get('error')=='empty-client-response':
                        print('No CLI output:',app,int(reply['exit']),flush=True)
                    count+=1
                    host.sendall(json.dumps(reply).encode()+b'\n')
            if proc.wait(timeout=max(.1,deadline-time.monotonic())) or not count:
                raise ClientExit('missing lane evidence')
            print(app,'Worklane CLI replies:',count,flush=True)
        finally:
            if proc.poll() is None:
                proc.kill(); proc.wait()


def exercise(image, app):
    sys.path.insert(0,str(HERE))
    from workplace_plan import SCOPED,manifest
    joint=app=='review-commission'
    suite=SCOPED['matrix' if joint else app]
    from disposable_vm import fixture
    from review import collect
    os.umask(0o077)
    out=Path.cwd()
    if (not out.is_relative_to('/mnt/stack') or not os.path.ismount('/mnt/stack') or list(out.iterdir())
            or os.geteuid()==0 or out.stat().st_mode & 0o077 or shutil.disk_usage(out).free<178*1024**3
            or any(k.startswith(('PW_','DEBUG','PLAYWRIGHT_')) or k in ('SSLKEYLOGFILE','NODE_OPTIONS') for k in os.environ)):
        raise SystemExit('expected clean environment and new private /mnt/stack directory')
    plan=manifest()
    with image.open('rb') as stream:
        image_hash=hashlib.file_digest(stream,'sha256').hexdigest()
    print(app,'native test image',image_hash,flush=True)
    print('development plan',plan['planSha256'],'runner',plan['runnerSha256'],flush=True)
    search=app=='searxng'
    workplace=search and sys.argv[3:-2]==['--real-search','--workplace-site']
    accounts=workplace or (search and sys.argv[3:-2]==['--real-search','--workload-accounts'])
    (out/'attempt.json').write_text(json.dumps({'control':'workplace-site-search-only' if workplace else 'searxng-accounts' if accounts else app,
                                                'imageSha256':image_hash,'plan':plan},indent=2))
    site=SimpleNamespace(review_dir=out/'screenshots',review_image=None)
    site.review_dir.mkdir(mode=0o700)
    search_connector=None
    if search:
        if sys.argv[-2]!='--isolated-search' or not (accounts or sys.argv[3:-2]==['--real-search']):
            raise SystemExit('real upstream traffic requires explicit --real-search in isolation')
        from search_isolation import admission,connector
        search_connector=connector(int(sys.argv[-1]))
        admission()
    with fixture(image,out,suite,workplace_client=not search,search_web=search,search_connector=search_connector,
                 social_trace=app=='mastodon',search_accounts=accounts,lane_review=joint,workplace_site=workplace) as env:
        if accounts: env['PW_SEARCH_ACCOUNTS']='disposable-v1'
        env.update(PW_JOURNEY_SITE='scoped-arpa', PW_REVIEW_KIND='web', P0_NATIVE_PYTHON=sys.executable)
        # Same Services installation; separate actor inputs and fresh browsers.
        # This checks roster coexistence, not a lane-to-lane collaboration.
        for index,client in enumerate(('forgejo','matrix') if joint else (app,)):
            current=env.copy()
            if joint and client=='forgejo': current['PW_SITE']=str(Path(env['PW_SITE'])/'forgejo')
            run_client(client,current,site,index,collect)


def run_client(app,env,site,index,collect,*,lane=None):
    modes={'firefly-iii':'FINANCE','grafana':'GRAFANA','wikijs':'WIKI','jellyfin':'JELLYFIN',
           'mastodon':'SOCIAL','planka':'BOARD','forgejo':'FORGEJO','homeassistant':'HA','jupyterhub':'HUB'}
    if app in modes:
        env[f'PW_{modes[app]}_MODE']='direct' if app in ('firefly-iii','grafana') else 'sso'
    # Two clients may share a private handoff (SMTP/IMAP and DAV). The
    # capture helper creates review.png exclusively; never adopt an earlier PNG.
    checkpoint=Path(env['PW_SITE'])/'review.png'
    if os.path.lexists(checkpoint): raise RuntimeError('stale client checkpoint')
    timeout=600 if app=='jupyterhub' else 480
    if lane is not None:
        lane_driver(app,env,*lane,timeout)
    else:
        subprocess.run(['node',HERE/(app+'.cjs')],check=True,timeout=timeout,env=env)
    site.review_image=None
    collect(site,(app,'native'),index,env['PW_SITE'])
    if not site.review_image:
        raise RuntimeError('no safe member readback')
    # Only release the temporary slot once the original is in the run gallery.
    checkpoint.unlink()
    print(site.review_image,flush=True)


if __name__=='__main__':
    if sys.argv[1]=='--lane-client': lane_client()
    elif sys.argv[1]=='--client': client()
    elif sys.argv[1]=='searxng' and sys.argv[3:] in (['--real-search'],['--real-search','--workload-accounts'],['--real-search','--workplace-site']):
        sys.path.insert(0,str(HERE))
        from search_isolation import launch
        launch([str(HERE/'native.py'),*sys.argv[1:]])
    else: exercise(Path(sys.argv[2]).resolve(strict=True),sys.argv[1])
