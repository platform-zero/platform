#!/usr/bin/python3 -IB
"""Two disposable sibling VMs, isolated Unix socket Ethernet. No DNS writes or host bridge. Real search requires explicit isolation."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path[:0]=[str(HERE),str(ROOT/'workplace'),str(ROOT/'qualification/journey_core')]
from diagnostic import seed, boot
from disposable_vm import fixture


def verify_services(env, ca):
    # Independent host witness via the existing scoped management forward.
    u='https://auth.p0.home.arpa/realms/p0v3'
    response=subprocess.run(['curl','--fail','--silent','--noproxy','*','--max-time','10','--cacert',str(ca),
                             '--connect-to','auth.p0.home.arpa:443:127.0.0.1:'+env['PW_WEB_PORT'],
                             u+'/.well-known/openid-configuration'],check=True,capture_output=True)
    if json.loads(response.stdout)['issuer']!=u:
        raise RuntimeError('wrong issuer on independent read')


def main(services, workplace, keycloak=None, *, search_connector=None):
    search=search_connector is not None
    if search and not keycloak: raise ValueError('paired search requires signed workload bindings')
    os.umask(0o077)
    if (os.getuid()==0 or [name for _,name in socket.if_nameindex()]!=['lo'] or list(Path.cwd().iterdir())
            or not Path.cwd().is_relative_to('/mnt/stack') or not os.path.ismount('/mnt/stack')
            or shutil.disk_usage('.').free<178*1024**3):
        raise RuntimeError('need empty private disposable /mnt/stack directory and isolated loopback namespace')
    from workplace_plan import manifest
    images={}
    for role, path in (('services',services),('workplace',workplace)):
        if any(c in str(path) for c in ',\n\r'):
            raise ValueError('unsafe disk path')
        with path.open('rb') as f:
            images[role]=hashlib.file_digest(f,'sha256').hexdigest()
            print(role,images[role],flush=True)
    plan=manifest()
    Path('attempt.json').write_text(json.dumps({'control':'paired-search' if search else 'paired-board' if keycloak else 'paired-link',
                                                'images':images,'plan':plan},indent=2))
    print('development plan',plan['planSha256'],'runner',plan['runnerSha256'],flush=True)
    shutil.copyfile('/usr/share/OVMF/OVMF_VARS_4M.fd','vars.fd')
    service_end, workplace_end=socket.socketpair()
    board=keycloak is not None and not search
    channels=[]
    if keycloak and any(k.startswith(('PW_','PLAYWRIGHT_','DEBUG')) or k in ('SSLKEYLOGFILE','NODE_OPTIONS') for k in os.environ):
        raise RuntimeError('expected clean disposable browser environment')
    if search:
        from search_isolation import admission
        admission()
    with service_end, workplace_end, fixture(services,Path.cwd(),'planka-sso' if board else 'searxng',
            search_web=not board,workplace_client=board,workplace_peer=service_end,
            search_connector=search_connector,search_accounts=search,
            search_channel=channels.append if search else None) as env:
        public=Path(env['PW_SITE'])
        ca=Path('peer-ca.pem')
        ca.write_bytes(b'\n'.join((public/name).read_bytes() for name in ('edge-ca.pem','identity-ca.pem')))
        verify_services(env,ca)
        if keycloak:
            from bound_ssh import Access
            from issuer import fixture as issuer
            if search:
                from paired_search import exercise
            else:
                from paired_board import exercise
            with issuer(keycloak,actors=True) as (policy,prove,service):
                seed(policy,peer_ca=ca)
                access=Access(policy,prove)
                access.service=service
                boot(workplace,'install',access,workplace_end,board=lambda a:exercise(a,env,*channels))
        else:
            seed(peer_ca=ca)
            boot(workplace,'install',peer=workplace_end)
        verify_services(env,ca)
        print('Services still available after Workplace shutdown',flush=True)


if __name__=='__main__':
    args=sys.argv[1:]
    if len(args)==4 and args[3]=='--real-search':
        from search_isolation import launch
        launch([str(HERE/'paired.py'),*args])
    elif len(args)==6 and args[3:5]==['--real-search','--isolated-search']:
        from search_isolation import connector
        main(*(Path(x).resolve(strict=True) for x in args[:3]),search_connector=connector(int(args[-1])))
    elif len(args) in (2,3):
        main(*(Path(x).resolve(strict=True) for x in args))
    else: raise SystemExit('expected SERVICES WORKPLACE [KEYCLOAK [--real-search]]')
