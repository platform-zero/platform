"""Fixed disposable lane search. The controller, not a lane, selects requests and bindings."""
import json
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace


def require(value):
    if not value: raise PermissionError('paired search check failed')


# Minimum remaining seconds at each transition, not renewed timeouts. The
# initial reader runs during the expiry interval. Its overrun must still leave
# time for the expired-token denial, rotation, final pair and independent proof.
EXPIRY=125
VERIFY=10
FINAL=VERIFY+25
PARKED=FINAL+5
RENEW=PARKED+35
EXPIRED=RENEW+5
INITIAL=EXPIRED+EXPIRY+20
SETUP=INITIAL+20


def admit_search(home,remaining):
    # Snapshot before reading the supervisor's budget so crossing the OCI
    # boundary can only consume time. Both clocks are shared with Services.
    wall,tick=time.time(),time.monotonic()
    seconds=remaining()
    if seconds<SETUP:raise PermissionError('inadequate issued search time')
    with (home/'search-time').open('x') as out:json.dump([wall,tick,seconds],out)


def search_budget(home):
    start,begin,seconds=json.loads((home/'search-time').read_bytes())
    require(type(seconds) is int and SETUP<=seconds<=300)
    wall,tick=start,begin
    def check(minimum):
        nonlocal wall,tick
        now,steady=time.time(),time.monotonic()
        require(now>=wall and steady>=tick and max(now-start,steady-begin)+minimum<=seconds)
        wall,tick=now,steady
    return check


def exercise(access,env,broker,*,counters=None,sibling=None,subjects=None,budget=None):
    from review import collect
    from paired_board import lane_bindings
    from principals import initialize,provision,lookup
    def reserve(seconds):
        if budget is not None:budget(seconds)
    bindings=lane_bindings(access) if sibling is None else sibling
    require(set(bindings)=={'research','parked'} and bindings['parked']['actor']!=bindings['research']['actor']
            and bindings['parked']['lane']!=bindings['research']['lane'])
    if sibling is not None:
        require(set(subjects)==set(bindings) and len(set(subjects.values()))==2 and counters is not None)
    registry=Path.cwd()/'bindings'
    initialize(registry)
    origin='https://websearch.p0.home.arpa'
    if counters is None: counters=Path(env['PW_SITE'])/'search-counts.json'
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
        if sibling is not None:
            for name,bound in bindings.items():
                provision(registry,'searxng',origin,bound['actor'],lambda name=name:subjects[name])
        reserve(INITIAL)
        initial=issue(b'I')
        deadline=time.monotonic()+EXPIRY
        def before_expiry():reserve(EXPIRED+max(0,deadline-time.monotonic()))
        if sibling is None:
            for name,bound in bindings.items():
                provision(registry,'searxng',origin,bound['actor'],lambda name=name:initial[name]['sub'])
        else:require(all(initial[n]['sub']==subjects[n] for n in bindings))
        before_expiry()
        query('parked',initial,403)
        before_expiry()
        query('research',initial,200)
        before_expiry()
        subprocess.run(['node',Path(__file__).with_name('search-lane.cjs'),'reader'],env=config,
                       stdin=subprocess.DEVNULL,check=True,timeout=180)
        before_expiry()
        time.sleep(max(0,deadline-time.monotonic()))
        reserve(EXPIRED)
        query('research',initial,401)
        reserve(RENEW)
        fresh=issue(b'R')
        require(len({p[n]['token'] for p in (initial,fresh) for n in bindings})==4)
        require(all(fresh[n]['sub']==initial[n]['sub'] for n in bindings))
        reserve(PARKED)
        query('parked',fresh,403)
        reserve(FINAL)
        query('research',fresh,200)
        reserve(VERIFY)
    site=SimpleNamespace(review_dir=Path.cwd()/'screenshots',review_image=None)
    site.review_dir.mkdir(mode=0o700,exist_ok=True)
    collect(site,('search','lane'),0,env['PW_SITE'])
    require(site.review_image)
    print(site.review_image,flush=True)
    if sibling is None:access.ensure_time('alice',120)
