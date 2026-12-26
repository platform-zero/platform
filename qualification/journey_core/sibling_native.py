"""One scoped, disposable native application across independent appliances.

Services owns browser setup, grant custody, operation order and independent
readback. SSH carries only the current native operation, never browser state.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'workplace/tests')]
import progress
from journey_registry import unique
from lane_peer import LANE, ssh
from native import advance, lane_driver, sequences
from sibling_client import PAIRED, validate
from workplace_plan import (RW_MATRIX, HANDOFFS, INTEGRATED_CYCLE, INTEGRATED_HANDOFFS, LANE_SETUP, LANE_FIXTURES, MATRIX_CUTS,
                            PRIVATE_CYCLE, PRIVATE_NATIVE, PRIVATE_POLICY, SIBLING_POLICIES,
                            SEARCH, SEARCH_JOURNEY, SEARCH_POLICY, sibling_authority, sibling_suite)

DIRECT={'donetick','firefly-iii','grafana','sogo','stalwart'}
MODES={'jupyterhub':'HUB','homeassistant':'HA','wikijs':'WIKI','jellyfin':'JELLYFIN','seafile':'FILES',
       'forgejo':'FORGEJO','mastodon':'SOCIAL','firefly-iii':'FINANCE','grafana':'GRAFANA'}


def root_ca(home,app):
    name={'seafile':'seafile-ca.pem','firefly-iii':'finance-ingress-ca.pem',
          'stalwart':'mail-ca.pem','sogo':'sogo-ca.pem'}.get(app,'edge-ca.pem')
    return (home/name).read_text('ascii')

RULES=b'''table inet sibling {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname lo accept
  iifname ca-peer ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp sport 22 ct state established accept
  iifname ca-peer ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp dport 443 accept
 }
 chain output {
  type filter hook output priority 0; policy drop;
  oifname lo accept
  oifname ca-peer ip saddr 10.77.0.1 ip daddr 10.77.0.2 tcp dport 22 accept
  oifname ca-peer ip saddr 10.77.0.1 ip daddr 10.77.0.2 tcp sport 443 ct state established accept
 }
 chain forward { type filter hook forward priority 0; policy drop; }
}
'''


def network(nic,app):
    if app==RW_MATRIX:app='matrix'
    if app in (PRIVATE_CYCLE,INTEGRATED_CYCLE):app=PRIVATE_NATIVE
    if app not in (*SIBLING_POLICIES,PRIVATE_NATIVE,SEARCH,*MATRIX_CUTS):raise PermissionError('unknown private service')
    # SMTP/IMAP replace HTTPS on the lane side for this one fixture only.
    rules=RULES.replace(b'port 443',b'port { 2465, 2993 }') if app=='stalwart' else RULES
    if app==PRIVATE_NATIVE:rules=RULES.replace(b'port 443',b'port { 443, 2465, 2993 }')
    sp.run(['ip','-n','p0-ca','link','set',nic,'name','ca-peer'],check=True,timeout=10)
    sp.run(['ip','netns','exec','p0-ca','nft','-f','-'],input=rules,check=True,timeout=10)
    return 'ca-peer'


def token_routes(app,template):
    # Browser-only direct graphs have the same roster and auth mode. Before
    # first use, require the compiler's opt-in native routes, without opening
    # rendered site secrets. This compatibility check never grants authority.
    if app not in ('grafana','firefly-iii',PRIVATE_NATIVE):return
    def matches(obj):
        if isinstance(obj,list):
            for item in obj:yield from matches(item)
        elif isinstance(obj,dict):
            if 'match' in obj:yield from obj['match']
            for value in obj.values():yield from matches(value)
    rules=list(matches(json.loads(template.read_bytes(),object_pairs_hook=unique)))
    if app in ('grafana',PRIVATE_NATIVE):
        token=dict(name='dashboard_token',pattern='^Bearer glsa_[A-Za-z0-9_-]{20,256}$')
        for verb,paths in [('GET',['/api/search','/api/dashboards/uid/*']),('POST',['/api/dashboards/db','/api/ds/query'])]:
            if rules.count(dict(method=[verb],path=paths,header_regexp=dict(Authorization=token)))!=1:
                raise PermissionError('requires native dashboard fixture')
    if app in ('firefly-iii',PRIVATE_NATIVE):
        path='/oauth/personal-access-tokens'
        same=dict(Origin=['https://firefly.p0.home.arpa'])
        delete=dict(name='personal_delete',pattern='^'+path+'/[A-Za-z0-9-]{1,128}$')
        if any(rules.count(rule)!=1 for rule in [dict(method=['GET'],path=[path]),
                dict(method=['POST'],path=[path],header=same),dict(method=['DELETE'],path_regexp=delete,header=same)]):
            raise PermissionError('requires native finance fixture')


def wait_for_site(app):
    from fresh import RUN
    cred=Path(os.environ['CREDENTIALS_DIRECTORY'])
    returning=app==RW_MATRIX
    if returning:
        from workplace_plan import sibling_site
        fields=('p0-ca-sibling','p0-ca-disruptive','p0-commission-v1')
        if (os.getuid() or any(Path('/sys/class/net').glob('*/device')) or os.path.lexists('/usr/share/p0/domain.json') or
                os.path.lexists(cred/'p0-ca-disposable') or not sibling_site(app,{k:(cred/k).read_bytes() for k in fields})):
            raise PermissionError('returning device authority missing')
    elif (os.getuid() or any(Path('/sys/class/net').glob('*/device')) or
            os.path.lexists('/usr/share/p0/domain.json') or (cred/'p0-ca-disposable').read_bytes()!=b'fresh-v1' or
            (cred/'p0-ca-sibling').read_bytes()!=sibling_authority(app)):
        raise PermissionError('missing private pairing authority')
    if app in (PRIVATE_CYCLE,INTEGRATED_CYCLE):app=PRIVATE_NATIVE
    guarded=os.environ.get('P0_ACTIVITY_FD')=='3'
    deadline=time.monotonic()+(2200 if app==PRIVATE_NATIVE else 1050)
    activated=set()
    imported=0
    while guarded or time.monotonic()<deadline:
        if guarded:
            marker=Path('/run/p0-import-count')
            if marker.exists():
                count=int(marker.read_text())
                if imported<count<1000:
                    os.write(3,f'P0_ACTIVITY imported {count}\n'.encode());imported=count
            rows=sp.check_output(['systemctl','list-units','--state=active','--plain','--no-legend','--no-pager','p0*.service'],timeout=10)
            for row in rows.splitlines():
                fields=row.split()
                if fields[1:3]!=[b'loaded',b'active']:continue
                unit=fields[0]
                if unit not in activated and re.fullmatch(rb'(p0-site-prepare|p0v3-vm-[a-z0-9-]+)\.service',unit):
                    os.write(3,b'P0_ACTIVITY active '+unit+b'\n');activated.add(unit)
        if not sp.run(['systemctl','is-active','--quiet','p0-appliance.service'],timeout=5).returncode:break
        if not sp.run(['systemctl','is-failed','--quiet','p0-site-prepare.service'],timeout=5).returncode:
            raise RuntimeError('site preparation failed')
        time.sleep(2)
    else:raise TimeoutError('site startup')
    if app in MATRIX_CUTS:
        from workplace_plan import sibling_site
        fields=('p0-ca-sibling','p0-ca-disruptive','p0-ca-disposable','p0-commission-v1')
        if not sibling_site(app,{key:(cred/key).read_bytes() for key in fields}):raise PermissionError('unauthorized device cut')
        app='matrix'
    if app==SEARCH:
        from workplace_plan import sibling_site
        from search_case import approved
        keys=('p0-ca-disposable','p0-ca-sibling','p0-ca-disruptive','p0-ca-journey','p0-ca-search','p0-commission-v1')
        if not sibling_site(app,{k:(cred/k).read_bytes() for k in keys}) or not approved():
            raise PermissionError('unexpected search deployment')
    if returning:
        if (os.path.lexists('/run/p0-ca-first-boot') or (cred/'p0-commission-v1').read_bytes()!=Path('/var/lib/p0/commission.policy').read_bytes()):
            raise PermissionError('returning private site required')
        app='matrix'
    else:policy=SEARCH_POLICY if app==SEARCH else PRIVATE_POLICY if app==PRIVATE_NATIVE else SIBLING_POLICIES[app]
    if not returning and (Path('/run/p0-ca-first-boot').read_bytes()!=Path('/var/lib/p0/site-id').read_bytes() or
            hashlib.sha256(Path('/var/lib/p0/commission.policy').read_bytes()).hexdigest()!=policy):
        raise PermissionError('not the disposable first boot')
    token_routes(app,Path('/usr/share/p0/site-templates/caddy.json'))
    RUN.mkdir(mode=0o700)
    (RUN/'claimed').touch(exist_ok=False)
    # No TLS termination. Only the Services browser may use its issuer mailbox.
    endpoints={'127.0.0.1:443':'127.0.0.1:443'}
    if app in ('stalwart',PRIVATE_NATIVE):
        from installed import address
        target=address(True)
        endpoints.update({f'10.77.0.1:{p}':f'{target}:{p}' for p in (2465,2993)})
    if app!='stalwart':
        endpoints['10.77.0.1:443']='127.0.0.1:443'
    if app not in DIRECT:endpoints['127.0.0.1:2993']='127.0.0.1:2993'
    units=[]
    for i,(endpoint,target) in enumerate(endpoints.items()):
        unit=f'p0-ca-sibling-{i}.service'
        sp.run(['systemd-run','--quiet','--unit='+unit,'-p','NetworkNamespacePath=/run/netns/p0-ca',
                '/usr/bin/systemd-socket-activate','-l',endpoint,'/usr/bin/nsenter','--net=/proc/1/ns/net',
                '/usr/lib/systemd/systemd-socket-proxyd',target],check=True,timeout=10)
        units.append(unit)
    return units


@contextmanager
def returning_matrix(stage=lambda _:None):
    from fresh import RUN,channel,CUMULATIVE,observer,suites,required_cases,observer_credentials
    from actions import case_suite
    stage('fixture-render')
    fixtures=suites(True)
    script=RUN/'operators'
    observer(script,fixtures,installed_sso=True,**CUMULATIVE)
    stage('fixture-inputs')
    credentials,_=observer_credentials(fixtures,True,False)
    stage('fixture-channel')
    with channel(script,credentials) as session:
        stage('fixture-ready')
        session.ready()
        for index,case in enumerate(required_cases(True)):
            if case!=('element','web'):
                stage('fixture-skip')
                session.advance(index,False)
                continue
            stage('fixture-offer')
            with session.handoff(index,case_suite(case,'element-sso',True,True)) as env:
                stage('fixture-home')
                yield session,env
                stage('fixture-clean')
        stage('fixture-done')


@contextmanager
def context_for_home(env):
    home=Path(env['PW_SITE'])
    if not home.is_dir() or home.is_symlink():raise PermissionError('invalid native home')
    yield home


@contextmanager
def scoped_native(spec,credentials,app):
    from fresh import channel,scoped_script
    with channel(scoped_script(spec),credentials) as session:
        with session.handoff(0,spec.suite,scoped=True,workplace=app=='grafana') as env:
            yield session,env


def exercise(app,stage,*,editing=False):
    from fresh import PLAN,RUN,channel,launch,observer_credentials,resolve,scoped_script
    if editing and app not in SIBLING_POLICIES:raise PermissionError('private scoped client only')
    if app==PRIVATE_NATIVE:
        from sibling_group import exercise as group
        return group(stage)
    returning=app==RW_MATRIX
    retained='matrix-restore' if returning else app if app in MATRIX_CUTS else None
    if retained:app='matrix'
    from shared_vm import matches_receipt
    from task_case import verify
    fixture,=[key for name,key in LANE_FIXTURES.values() if name==app]
    mode='direct' if app in DIRECT else 'sso'
    inventory=json.loads(PLAN.read_bytes())['functional']
    if app==SEARCH:
        from journey_registry import binding
        from workplace_plan import inventory as native_cases
        expected,=[item for item in native_cases() if 'workplace.'+item['id']==fixture]
        if (fixture.encode()!=SEARCH_JOURNEY or [r for r in inventory if r['client']=='native']!=[
                dict(id=fixture,client='native',witnesses=expected['requires'])] or
                any(r['id']=='searxng.search-local' for r in inventory)):
            raise PermissionError('dedicated native search deployment required')
        case=('searxng','web');spec=binding(case,mode,integrated=False)
    else:
        row,=[r for r in inventory if r['id']==fixture and r.get('auth')==mode]
        case,spec=resolve(row,returning)
    if spec.suite!=sibling_suite(app):raise PermissionError('wrong native fixture')
    credentials,_=observer_credentials({case:spec.suite},False,False)
    if app=='grafana':
        from disposable_vm import workplace_case_inputs
        name='p0-commission-v1'
        credentials[name]=Path(os.environ['CREDENTIALS_DIRECTORY'],name).read_bytes()
        if hashlib.sha256(credentials[name]).hexdigest()!=SIBLING_POLICIES[app]:
            raise PermissionError('unrecognized dashboard policy')
        credentials['p0-dashboard-grants']=workplace_case_inputs()['p0-dashboard-grants']
    stage('fixture')
    with (returning_matrix(stage) if returning else scoped_native(spec,credentials,app)) as (session,env):
        if not env.get('PW_SITE'):raise PermissionError('missing native handoff')
        with context_for_home(env) as home:
            stage('handoff')
            files=['known','caowner','caowner-cert.pub']
            if app in PAIRED:files+=['capeer','capeer-cert.pub']
            if app=='stalwart':
                with (home/'mail-ca.pem').open('xb') as output:
                    output.write(Path('/var/lib/p0/inputs/mail-ca.pem').read_bytes())
            sp.run(['tar','-C',home,'-xf','/dev/vdc',*files],check=True,timeout=10)
            env['PW_JOURNEY_SITE']=session.origin_profile
            if app=='forgejo':
                import forgejo_case
                project=forgejo_case.prepare(home,mode)
            stage('launch')
            command=[sys.executable,'-IB',HERE/'sibling_native.py',app]
            if retained:command.append(retained)
            from contextlib import ExitStack
            with ExitStack() as stack:
                if app==SEARCH:
                    from search_case import broker
                    stack.enter_context(broker(home))
                patch={}
                if editing:
                    from development import request
                    patch=stack.enter_context(request(app,'native',RUN))
                result=launch(command,env=env,timeout=950,**patch,
                              stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            for name in ('owner','create','start','browser','before','write','after','stop','delete','clean','complete'):
                if matches_receipt(home/'phase',name.encode(),uid=session.client_uid()):
                    stage(name)
                    if name!='complete' or result.returncode:raise RuntimeError('incomplete native operation')
                    break
            else:raise RuntimeError('missing native evidence')
            stage('witness')
            if app=='donetick':verify(home,session.client_uid())
            if app=='forgejo':forgejo_case.verify(project,native=True)
            if app=='matrix':
                from mas_case import verify as subjects
                subjects()
                if retained:
                    from sibling_group import handback
                    from sibling_device import decode
                    original=handback(home/'original',session.client_uid(),limit=20000)
                    decode(original)
    stage('complete')
    if retained:return original


def send(home,account,item):
    payload=json.dumps(item).encode()
    if len(payload)>32768:raise ValueError('request too large')
    app=item['grant']['service']
    result=sp.run(ssh(home,account,'worklane client assurance '+item['lane']),input=payload,
                  stdout=sp.PIPE,stderr=sp.DEVNULL,check=True,timeout=progress.bound(160) if app=='matrix' else 190 if app=='jupyterhub' else 40)
    if len(result.stdout)>1000000:raise ValueError('oversized response')
    reply=json.loads(result.stdout,object_pairs_hook=unique)
    if not isinstance(reply,dict):raise ValueError('invalid lane reply')
    return reply


class Conversation:
    """Retain the original device, peer, subscription and exact incoming event."""
    def __init__(self):
        self.pins={}

    def check(self,verb,grant,body):
        def hold(name,value):
            if self.pins.setdefault(name,value)!=value:raise PermissionError('changed Matrix '+name)
        for name in ('device','key'):hold(name,grant[name])
        if verb=='read':
            if self.pins['token']==grant['token']:raise PermissionError('missing refreshed access')
        else:hold('token',grant['token'])
        if 'room' in body:hold('room',body['room'])
        if 'id' in grant['peer']:hold('peer',dict(grant['peer']))
        if verb=='poll' and body['cursor']!=self.pins['cursor']:raise PermissionError('different checkpoint')
        if verb in ('reply','react','read') and (body['event'],body['expected'])!=self.pins['incoming']:
            raise PermissionError('different encrypted question')

    def observe(self,verb,result):
        if verb=='subscribe':self.pins['cursor']=dict(result['cursor'])
        if verb=='poll':
            event,=result['events']
            self.pins['incoming']=(event['event'],event['text'])


# Each position corresponds to one already ordered native operation. A
# replacement must differ from every prior credential, and a refusal must
# exercise the specific credential that was retired, not an arbitrary one.
ROTATIONS={
    'jupyterhub':('AAABB',{2:(401,403),4:(401,403)}),
    'homeassistant':('AAABB',{2:(401,),4:(401,)}),
    'firefly-iii':('AAABB',{2:(401,),4:(401,)}),
    'wikijs':('AABB',{1:(401,403),3:(401,403)}),
    'forgejo':('AAABBCCCC',{2:(401,),4:(401,),7:(401,),8:('git',)}),
    'mastodon':('AAAA',{1:(403,),3:(401,)}),
}


class NativeLane:
    def __init__(self,home,lane,app,*,mixed=False):
        if app not in SIBLING_POLICIES or not re.fullmatch(LANE,lane.encode('ascii')):
            raise ValueError('bad application or Worklane UUID')
        self.home,self.lane,self.app=home,lane,app
        self.matrix_steps=None
        self.mixed=mixed
        self.options=sequences(app)
        self.tokens={}
        self.resources={}
        self.written=False
        self.ca=root_ca(home,app)
        self.count=0
        if app=='matrix':self.chat=Conversation()
        if app=='forgejo':
            tag=(home/'forgejo-run').read_text('ascii')
            if not re.fullmatch('[0-9a-f]{12}',tag):raise PermissionError('unbound repository')
            self.resources['repository']='handover-'+tag

    def authority(self,args,grant,body):
        app,verb=self.app,args[0]
        if app=='matrix':
            self.chat.check(verb,grant,body)
            return ()
        slot,denied='A',()
        if app in ROTATIONS:
            order,refusals=ROTATIONS[app]
            slot,denied=order[self.count],refusals.get(self.count,())
        elif app=='grafana' and verb=='search':slot,denied='retired',(401,)
        elif app=='jellyfin' and self.written:denied=(401,)
        token=hashlib.sha256(grant['token'].encode('ascii')).digest()
        if (slot in self.tokens and self.tokens[slot]!=token) or (slot not in self.tokens and token in self.tokens.values()):
            raise PermissionError('unexpected grant rotation')
        def hold(key,value):
            if self.resources.setdefault(key,value)!=value:raise PermissionError('changed native resource')
        if app=='donetick':hold('task',args[1])
        if app=='forgejo':
            hold('repository',args[2]);hold('project',tuple(args[1:3]))
            if verb=='head':hold('collaborator',grant['username'])
        if app=='wikijs':hold('article',(args[1],body['title'] if verb=='publish' else args[2]))
        if app=='homeassistant':
            helper='input_boolean.porch_lamp' if self.count==3 else 'input_boolean.hall_switch'
            if args[1]!=helper:raise PermissionError('wrong virtual helper')
        if app=='jellyfin':
            hold('device',grant['device'])
            if verb=='play' and self.resources.get('video')!=args[1]:raise PermissionError('wrong video')
        if app=='grafana':
            if verb=='search':hold('title',args[1])
            if verb=='create':hold('title',body['title'])
            if verb=='dashboard':hold('dashboard',args[1])
        if app=='seafile' and verb=='draft':
            title='Review '+args[2][6:-4]
            self.require_item('libraries',title,args[1]);hold('library',args[1])
        if app=='seafile' and verb=='files':hold('library',args[1])
        if app=='firefly-iii' and verb=='expense':
            self.require_item('assets','Household '+body['description'].removeprefix('Market visit '),args[1])
        self.tokens[slot]=token
        return denied

    def require_item(self,collection,title,identifier):
        match=[key for name,key in self.resources[collection] if name==title]
        if match!=[identifier]:raise PermissionError('unbound native write target')

    def observe(self,verb,result):
        if self.app=='matrix':
            self.chat.observe(verb,result)
            progress.verified('matrix',verb)
        if self.app=='seafile' and verb=='libraries':
            self.resources['libraries']=[(row['name'],row['id']) for row in result]
        if self.app=='firefly-iii' and verb=='accounts':
            self.resources['assets']=[(row['attributes']['name'],row['id']) for row in result['data']]
        if self.app=='jellyfin' and verb=='videos':
            matches=[row['Id'] for row in result['Items'] if row.get('Name')=='Field Clock' and row.get('MediaType')=='Video']
            if matches:self.resources['video'],=matches
        if self.app=='grafana' and verb=='create':self.resources['dashboard']=result['uid']

    def request(self,op,*,name,actor,lane,tool,args,grant,body):
        if self.matrix_steps is not None:
            if not isinstance(args,list) or len(args)!=1:raise PermissionError('unexpected Matrix operation')
            with self.matrix_steps.step(args[0]):
                return self._request(op,name=name,actor=actor,lane=lane,tool=tool,args=args,grant=grant,body=body)
        return self._request(op,name=name,actor=actor,lane=lane,tool=tool,args=args,grant=grant,body=body)

    def _request(self,op,*,name,actor,lane,tool,args,grant,body):
        if (op!='native-test' or name!='research' or actor!='caowner' or lane!=self.lane or
                tool is not (self.app=='mastodon' and self.count==0)):
            raise PermissionError('unexpected lane request')
        remaining=advance(self.options,args)
        returning=self.app=='matrix' and args==['read']
        if returning:
            recovery=self.device_recovery
            expected=dict(password=grant['key'],peer=grant['peer'],device=grant['device'],room=body['room'],
                          digest=hashlib.sha256(body['expected'].encode()).hexdigest())
            if (recovery['actor']!=actor or recovery['lane']!=lane or recovery['payload']['expected']!=expected):
                raise PermissionError('changed recovery witness')
            body=dict(body,cipher=recovery['payload']['event'])
        item=dict(lane=lane,args=args,grant=grant,ca=self.ca,body=body,tool=tool)
        validate(item,lane,self.app,mixed=self.mixed)
        denied=self.authority(args,grant,body)
        write=args[0] in ('do','execute','virtual','play','publish','draft','comment','direct','expense','create','event','contact')
        if self.app=='matrix':write=args[0] in ('init','first-device','join','reply','react','attach')
        self.options=[]  # No more operations unless this reply is complete.
        if returning:
            # This stops one disposable Worklane, not the sibling appliance.
            # Any ambiguity leaves the sequence closed, including a lost stop.
            for command,expected in [('stop',b'p0-lane-assurance\n'),('start',b'')]:
                (self.home/'phase').write_text(command)
                if sp.check_output(ssh(self.home,actor,'worklane '+command+' assurance'),stdin=sp.DEVNULL,
                                   stderr=sp.DEVNULL,timeout=progress.bound(15))!=expected:
                    raise RuntimeError('incomplete device transition')
        (self.home/'phase').write_text('write' if write else 'after' if self.written else 'before')
        reply=send(self.home,'caowner',item)
        if denied==('git',):
            if reply!={'error':'git-authentication-required'}:raise RuntimeError('expected revoked Git read')
        elif denied:
            if reply not in [{'error':'denied-or-absent','status':code} for code in denied]:raise RuntimeError('missing refusal')
        elif set(reply)!={'result'}:raise RuntimeError('invalid lane reply')
        else:self.observe(args[0],reply['result'])
        self.count+=1
        self.written|=write
        self.options=remaining
        return reply


def client(home,app,**options):
    if app=='matrix':
        with progress.operation('matrix'):return _client(home,app,**options)
    return _client(home,app,**options)


def _client(home,app,*,mixed=False,retained=False,cycle=False,upstream=False):
    if upstream and not cycle:raise PermissionError('issued search required')
    ordered=INTEGRATED_HANDOFFS if upstream else HANDOFFS
    if app==LANE_SETUP and not upstream:raise PermissionError('unauthorized lane setup')
    if cycle and (not mixed or app not in ordered):raise PermissionError('invalid private cycle')
    if retained and (app!='matrix' or mixed):raise PermissionError('separate device exercise required')
    if cycle:
        from sibling_agent import issued_owner
        import sibling_client
        raw=(home/'pins.json').read_bytes();rows=json.loads(raw,object_pairs_hook=unique)
        issued_owner(rows,rows[:2],raw)
        sibling_client.ISSUED={r['name']:(r['issuer'],r['sub']) for r in rows[:2]}
    os.chdir(home)
    budget=None
    if upstream and app==SEARCH:
        from paired_search import search_budget,INITIAL
        remaining=search_budget(home)
        def budget(minimum):
            try:remaining(minimum)
            except PermissionError:
                (home/'phase').write_text('budget')
                raise
    def call(account,stage,command,match=b'',data=b''):
        if budget:budget(INITIAL)
        (home/'phase').write_text(stage)
        out=sp.check_output(ssh(home,account,'worklane '+command),input=data,stderr=sp.DEVNULL,
                            timeout=progress.bound(200) if app=='matrix' else 200)
        if not re.fullmatch(match,out):raise RuntimeError('unexpected Worklane response')
        return out
    matrix=progress.Sequence(progress.STEPS['matrix'],lambda *_:None) if retained else None
    trust=None if app==LANE_SETUP else root_ca(home,app)
    lanes={}
    if mixed and app!=ordered[0]:
        from sibling_group import read_lanes
        lanes=read_lanes((home/'bindings.json').read_bytes())
    else:
        roots=(home/'anchors.pem').read_text('ascii') if mixed else trust
        for account in (('caowner','capeer') if app==LANE_SETUP or app in PAIRED else ('caowner',)):
            call(account,'owner','list')
            def create_lane():
                return call(account,'create','create-client assurance',rb'assurance '+LANE+rb'\n',roots.encode('ascii')).split()[1].decode('ascii')
            lane=matrix.once('created',create_lane) if matrix else create_lane()
            if lane in lanes.values():raise PermissionError('shared native lane')
            lanes[account]=lane
            if app=='matrix':progress.verified('matrix','created')
            if matrix:matrix.once('active',call,account,'start','start assurance')
            else:call(account,'start','start assurance')
            if app=='matrix':progress.verified('matrix','active')
        if mixed:
            with (home/'bindings.json').open('x') as output:json.dump(lanes,output)
        if app==LANE_SETUP:
            (home/'phase').write_text('complete')
            return
    (home/'phase').write_text('browser')
    env=dict(os.environ,P0_NATIVE_PYTHON=sys.executable)
    if app in MODES:
        env['PW_'+MODES[app]+'_MODE']='direct' if app in DIRECT else 'sso'
    if mixed:
        from sibling_group import ISSUER_RETURN
        if app=='planka':env['PW_WORKPLACE_OWNER']='enroll'
        if app in ISSUER_RETURN:env['PW_WORKPLACE_OWNER']='return'
        env['PW_REVIEW_KIND']='web'
    if app in PAIRED:
        from sibling_pair import paired
        paired(app,home,env,lanes,trust,send,mixed=mixed and app!=SEARCH,budget=budget)
    if app not in PAIRED or (mixed and app=='stalwart'):
        # Only the mixed local-mail handoff authorizes both submission and DAV.
        name='sogo' if app=='stalwart' else app
        access=NativeLane(home,lanes['caowner'],name,mixed=mixed)
        access.matrix_steps=matrix
        if name=='matrix':env['P0_MATRIX_RECOVERY']='1'
        binding=dict(actor='caowner',lane=access.lane)
        if mixed:
            from sibling_group import reviewed
            reviewed(name,env,lane=(access,binding))
        else:
            lane_driver(name,env,access,binding,progress.bound(600) if name=='matrix' else 600)
        if not access.written or [] not in access.options:raise RuntimeError('incomplete native sequence')
        if matrix:matrix.finish()
    if retained or (cycle and app=='matrix'):
        from sibling_device import decode
        raw=json.dumps(access.device_recovery).encode()
        original=decode(raw)
        if original['lane']!=lanes['caowner']:raise PermissionError('changed device lane')
        if retained:
            call('caowner','stop','stop assurance',rb'p0-lane-assurance\n')
            call('caowner','parked','list',rb'assurance\t(exited|stopped)\n')
        with (home/'original').open('xb') as out:out.write(raw)
        (home/'phase').write_text('complete')
        return
    if mixed and app!=HANDOFFS[-1]:
        (home/'phase').write_text('complete')
        return
    for account in lanes:
        call(account,'stop','stop assurance',rb'p0-lane-assurance\n')
        if cycle and account=='caowner':
            call(account,'parked','list',rb'assurance\t(exited|stopped)\n')
            continue
        call(account,'delete','delete assurance --confirm',rb'p0-lane-assurance\n')
        call(account,'clean','list')
    (home/'phase').write_text('complete')


if __name__=='__main__':
    if not os.getuid() or os.environ.get('PW_CA_FRESH')!='1' or sys.argv[1] not in (*SIBLING_POLICIES,SEARCH,LANE_SETUP):raise SystemExit(2)
    upstream=sys.argv[2:]==[INTEGRATED_CYCLE]
    cycle=upstream or sys.argv[2:]==[PRIVATE_CYCLE]
    mixed=cycle or sys.argv[2:]==[PRIVATE_NATIVE]
    retained=len(sys.argv)==3 and sys.argv[1]=='matrix' and sys.argv[2] in MATRIX_CUTS
    if sys.argv[2:] and not (retained or (mixed and sys.argv[1] in HANDOFFS) or (upstream and sys.argv[1] in (LANE_SETUP,SEARCH))):raise SystemExit(2)
    client(Path(os.environ['PW_SITE']),sys.argv[1],mixed=mixed,retained=retained,cycle=cycle,upstream=upstream)
