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
    accounts=search and sys.argv[3:-2]==['--real-search','--workload-accounts']
    (out/'attempt.json').write_text(json.dumps({'control':'searxng-accounts' if accounts else app,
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
                 social_trace=app=='mastodon',search_accounts=accounts,lane_review=joint) as env:
        if accounts: env['PW_SEARCH_ACCOUNTS']='disposable-v1'
        env.update(PW_JOURNEY_SITE='scoped-arpa', PW_REVIEW_KIND='web', P0_NATIVE_PYTHON=sys.executable)
        # Same Services installation; separate actor inputs and fresh browsers.
        # This checks roster coexistence, not a lane-to-lane collaboration.
        for index,client in enumerate(('forgejo','matrix') if joint else (app,)):
            current=env.copy()
            if joint and client=='forgejo': current['PW_SITE']=str(Path(env['PW_SITE'])/'forgejo')
            run_client(client,current,site,index,collect)


def run_client(app,env,site,index,collect):
    modes={'firefly-iii':'FINANCE','grafana':'GRAFANA','wikijs':'WIKI','jellyfin':'JELLYFIN',
           'mastodon':'SOCIAL','planka':'BOARD','forgejo':'FORGEJO','homeassistant':'HA','jupyterhub':'HUB'}
    if app in modes:
        env[f'PW_{modes[app]}_MODE']='direct' if app in ('firefly-iii','grafana') else 'sso'
    subprocess.run(['node',HERE/(app+'.cjs')],check=True,timeout=600 if app=='jupyterhub' else 480,env=env)
    site.review_image=None
    collect(site,(app,'native'),index,env['PW_SITE'])
    if not site.review_image:
        raise RuntimeError('no safe member readback')
    print(site.review_image,flush=True)


if __name__=='__main__':
    if sys.argv[1]=='--client': client()
    elif sys.argv[1]=='searxng' and sys.argv[3:] in (['--real-search'],['--real-search','--workload-accounts']):
        sys.path.insert(0,str(HERE))
        from search_isolation import launch
        launch([str(HERE/'native.py'),*sys.argv[1:]])
    else: exercise(Path(sys.argv[2]).resolve(strict=True),sys.argv[1])
