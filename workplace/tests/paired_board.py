"""One synthetic board controller. Witnesses go to stdout, grants only to private sockets."""
import json
from pathlib import Path
import socket
import subprocess
import time
from types import SimpleNamespace


def verify_services(env,ca):
    # Independent of the Worklane and of browser state. Preserve SNI and the
    # real authority, using just the private forward and verified public CA.
    import ssl
    from search_grants import HOST, REALM, LocalIssuer
    connection=LocalIssuer(HOST,context=ssl.create_default_context(cafile=str(ca)),timeout=10)
    connection.edge='127.0.0.1'
    connection.forward=int(env['PW_WEB_PORT'])
    try:
        connection.request('GET',REALM+'/.well-known/openid-configuration')
        response=connection.getresponse()
        data=response.read(65537)
        if response.status!=200 or len(data)>65536 or json.loads(data)['issuer']!='https://'+HOST+REALM:
            raise RuntimeError('wrong issuer on independent read')
    finally:
        connection.close()


def finish(host, proc, deadline):
    # Node's readable half otherwise holds the event loop open after the last assertion.
    host.shutdown(socket.SHUT_WR)
    if proc.wait(timeout=max(.1,deadline-time.monotonic())):
        raise RuntimeError('board assertions failed')


def lane_bindings(access):
    root=Path.cwd()
    bindings={}
    for name,record in [('research','lane.id'),('parked','parked.id')]:
        lane=Path(record).read_text()
        bound=json.loads((root/'bindings'/(lane+'.json')).read_bytes())
        if bound['lane']!=lane or bound['owner']!=dict(zip(('issuer','sub'),access.actors['alice'])):
            raise RuntimeError('unexpected workload binding')
        bindings[name]=bound
    return bindings


def exercise(access, env, *, integrated=False, sibling=None):
    from review import collect
    from principals import initialize,provision,lookup
    root=Path.cwd()
    site=SimpleNamespace(review_dir=root/'screenshots',review_image=None)
    site.review_dir.mkdir(mode=0o700,exist_ok=True)
    if sibling is None:
        bindings=lane_bindings(access)
    else:
        if integrated or set(sibling)!={'research','parked'} or sibling['research']['lane']==sibling['parked']['lane']:
            raise PermissionError('two scoped sibling lanes required')
        bindings=sibling
    expected=[('research','show'),('parked','show'),('research','comment'),('research','move'),
              ('research','show'),('research','show'),('research','show')]
    # Setup is the only phase allowed to create a registry or a board account.
    registry=root/'bindings'
    if not integrated: initialize(registry)
    origin='https://planka.p0.home.arpa'
    host,client=socket.socketpair()
    with host,client:
        fd=client.fileno()
        config=dict(env,PW_JOURNEY_SITE='scoped-arpa',PW_BOARD_MODE='sso',PW_BOARD_LANES='paired-disposable',
                    PW_BOARD_WIRE=str(fd),PW_REVIEW_KIND='web')
        proc=subprocess.Popen(['node',Path(__file__).with_name('planka.cjs')],env=config,pass_fds=(fd,),stdin=subprocess.DEVNULL)
        client.close()
        deadline=time.monotonic()+480
        try:
            with host.makefile('rwb',buffering=0) as pipe:
                def create(name):
                    host.settimeout(max(.1,deadline-time.monotonic()))
                    host.sendall(json.dumps({'name':name,'lane':bindings[name]['lane']}).encode()+b'\n')
                    data=pipe.readline(512)
                    if not data.endswith(b'\n'): raise RuntimeError('account creation not confirmed')
                    receipt=json.loads(data)
                    if set(receipt)!={'name','id'} or receipt['name']!=name or not receipt['id'].isdigit():
                        raise PermissionError('wrong board account receipt')
                    return receipt['id']
                for name in ('research','parked'):
                    provision(registry,'planka',origin,bindings[name]['actor'],lambda name=name:create(name))
                for name,verb in expected:
                    host.settimeout(max(.1,deadline-time.monotonic()))
                    data=pipe.readline(8193)
                    if not data.endswith(b'\n') or len(data)>8192: raise RuntimeError('board client disconnected')
                    req=json.loads(data)
                    if set(req)!={'name','args','account','token'} or req['name']!=name or req['args'][0]!=verb:
                        raise PermissionError('unexpected board operation')
                    bound=bindings[name]
                    if lookup(registry,'planka',origin,bound['actor'])!=req['account']:
                        raise PermissionError('native principal mismatch')
                    result=access.request('board-test',**req,lane=bound['lane'],actor=bound['actor'])
                    if 'failure' in result: raise RuntimeError('lane client failed: '+result['failure'])
                    host.sendall(json.dumps(result).encode()+b'\n')
                    print('paired board',name,verb,result.get('status','acknowledged'),flush=True)
                finish(host,proc,deadline)
        finally:
            if proc.poll() is None:
                proc.kill();proc.wait()
    collect(site,('planka','lane'),int(integrated),env['PW_SITE'])
    if not site.review_image: raise RuntimeError('missing independent viewer screenshot')
    print(site.review_image,flush=True)
