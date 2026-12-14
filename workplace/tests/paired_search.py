"""Fixed disposable lane search. The controller, not a lane, selects requests and bindings."""
import json
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace


def require(value):
    if not value: raise PermissionError('paired search check failed')


def exercise(access,env,broker):
    from review import collect
    from paired_board import lane_bindings
    from principals import initialize,provision,lookup
    bindings=lane_bindings(access)
    require(bindings['parked']['actor']!=bindings['research']['actor'])
    registry=Path.cwd()/'bindings'
    initialize(registry)
    origin='https://websearch.p0.home.arpa'
    counters=Path(env['PW_SITE'])/'search-counts.json'
    def counts(): return json.loads(counters.read_bytes())
    config=dict(env,PW_JOURNEY_SITE='scoped-arpa',PW_REVIEW_KIND='web')
    def query(name,pair,expected):
        bound=bindings[name]
        require(lookup(registry,'searxng',origin,bound['actor'])==pair[name]['sub'])
        before=counts()
        response=access.request('search-test',name=name,lane=bound['lane'],actor=bound['actor'],
                                token=pair[name]['token'],account=pair[name]['sub'],args=['Debian documentation'])
        after=counts()
        if expected!=200:
            require(response=={'status':expected} and before==after)
        else:
            require(set(response)=={'result'})
            evidence={'before':before,'after':after,'body':response['result']}
            subprocess.run(['node',Path(__file__).with_name('search-lane.cjs'),'results'],env=config,
                           input=json.dumps(evidence).encode(),check=True,timeout=20)
        print('paired search',name,expected,flush=True)
    broker.settimeout(40)
    with broker.makefile('rb') as pipe:
        def issue(op):
            broker.sendall(op)
            line=pipe.readline(40000)
            require(line.endswith(b'\n'))
            accounts=json.loads(line)
            require(set(accounts)==set(bindings) and accounts['research']['sub']!=accounts['parked']['sub'])
            return accounts
        initial=issue(b'I')
        deadline=time.monotonic()+125
        for name,bound in bindings.items():
            provision(registry,'searxng',origin,bound['actor'],lambda name=name:initial[name]['sub'])
        query('parked',initial,403)
        query('research',initial,200)
        subprocess.run(['node',Path(__file__).with_name('search-lane.cjs'),'reader'],env=config,
                       stdin=subprocess.DEVNULL,check=True,timeout=180)
        time.sleep(max(0,deadline-time.monotonic()))
        query('research',initial,401)
        fresh=issue(b'R')
        require(all(fresh[n]['token']!=initial[n]['token'] for n in bindings))
        query('parked',fresh,403)
        query('research',fresh,200)
    site=SimpleNamespace(review_dir=Path.cwd()/'screenshots',review_image=None)
    site.review_dir.mkdir(mode=0o700,exist_ok=True)
    collect(site,('search','lane'),0,env['PW_SITE'])
    require(site.review_image)
    print(site.review_image,flush=True)
    access.ensure_time('alice',120)
