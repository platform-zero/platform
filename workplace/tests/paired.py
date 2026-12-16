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


def main(services, workplace, keycloak=None, *, search_connector=None, integrated=False, cold_cut=False):
    if cold_cut and not integrated: raise ValueError('cold cut requires integrated pair')
    if integrated and not search_connector: raise ValueError('explicit real search required')
    search=search_connector is not None
    if search and not keycloak: raise ValueError('paired search requires signed workload bindings')
    os.umask(0o077)
    from search_isolation import isolated
    if (os.getuid()==0 or not isolated(integrated) or list(Path.cwd().iterdir())
            or not Path.cwd().is_relative_to('/mnt/stack') or not os.path.ismount('/mnt/stack')
            or shutil.disk_usage('.').free<178*1024**3):
        raise RuntimeError('need empty private disposable /mnt/stack directory and isolated local namespace')
    from workplace_plan import manifest
    images={}
    for role, path in (('services',services),('workplace',workplace)):
        if any(c in str(path) for c in ',\n\r'):
            raise ValueError('unsafe disk path')
        with path.open('rb') as f:
            images[role]=hashlib.file_digest(f,'sha256').hexdigest()
            print(role,images[role],flush=True)
    plan=manifest()
    Path('attempt.json').write_text(json.dumps({'control':'integrated-native' if integrated else 'paired-search' if search else 'paired-board' if keycloak else 'paired-link',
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
            search_channel=channels.append if search else None,workplace_site=integrated,
            workplace_session=channels.append if integrated else None,retain_workplace_site=cold_cut) as env:
        public=Path(env['PW_SITE'])
        ca=Path('peer-ca.pem')
        roots=['edge-ca.pem','identity-ca.pem']
        if integrated: roots.extend(['seafile-ca.pem','finance-ingress-ca.pem','sogo-ca.pem','mail-ca.pem'])
        ca.write_bytes(b'\n'.join((public/name).read_bytes() for name in roots))
        verify_services(env,ca)
        if keycloak:
            from bound_ssh import Access
            from issuer import fixture as issuer
            if integrated:
                from paired_native import exercise
            elif search:
                from paired_search import exercise
            else:
                from paired_board import exercise
            with issuer(keycloak,actors=True,local_link=integrated) as (policy,prove,service):
                seed(policy,peer_ca=ca,native_services=integrated)
                access=Access(policy,prove)
                access.service=service
                if cold_cut and 'P0_DISPOSABLE_RECIPIENT' in os.environ:
                    sys.path.insert(0,str(ROOT/'qualification/integrity'))
                    from chat import Fixture
                    access.cold_chat=Fixture(os.environ['P0_DISPOSABLE_RECIPIENT'])
                boot(workplace,'install',access,workplace_end,board=lambda a:exercise(a,env,*channels),native=integrated)
                if hasattr(access,'cold_chat') and not access.cold_chat.sealed:
                    raise RuntimeError('missing sealed synthetic chat input')
        else:
            seed(peer_ca=ca)
            boot(workplace,'install',peer=workplace_end)
        verify_services(env,ca)
        print('Services still available after Workplace shutdown',flush=True)


if __name__=='__main__':
    args=sys.argv[1:]
    modes=(['--real-search'],['--real-search','--integrated'],['--real-search','--integrated','--cold-cut'])
    if args[3:] in modes:
        from search_isolation import launch
        launch([str(HERE/'paired.py'),*args],integrated='--integrated' in args)
        if '--cold-cut' in args:
            sys.path.insert(0, str(ROOT/'qualification/integrity'))
            from generation import seal_inputs
            seal_inputs(Path.cwd())
    elif args[3:-2] in modes and args[-2]=='--isolated-search':
        from search_isolation import connector
        main(*(Path(x).resolve(strict=True) for x in args[:3]),search_connector=connector(int(args[-1]),integrated='--integrated' in args),
             integrated='--integrated' in args,cold_cut='--cold-cut' in args)
    elif len(args) in (2,3):
        main(*(Path(x).resolve(strict=True) for x in args))
    else: raise SystemExit('expected SERVICES WORKPLACE [KEYCLOAK [--real-search [--integrated [--cold-cut]]]]')
