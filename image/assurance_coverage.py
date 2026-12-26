"""Offline diagnostic and supervision checks. Never issue a functional receipt."""
from collections import Counter,defaultdict
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from assurance_campaign import lanes, record, restored, runner_digest
from flight import decode
import provider_guard

WORK=('workplace-install','workplace-restart')
PHASES={'clients':('coordinated',),'recovery':('initial','returning'),'sibling':('peer',*WORK),'edge':('edge',)}
GLOBAL=('host','journal','resources','shutdown','sealed')
CLIENT=('watch-open','watch-close','browser','api','http','browser-owner')
GROUPS={3,4,5,6,10,15,19}
SECOND=10**9


def case_key(name):
    return int.from_bytes(hashlib.sha256(name.encode('ascii')).digest()[:7],'big')


def step_inventory(key):
    """Public labels and prerequisites only. Never emit fixture values."""
    from progress import STEPS
    if key in Steps.names:
        actor='phone' if case_key(key) in Steps.phones else 'browser'
        scopes=[('coordinated',actor,Steps.names[key])]
    elif key==GATEWAY:
        scopes=[('coordinated','gateway',('prometheus.query-window','node-exporter.scrape-exporter'))]
    elif key in ('provider.matrix-authentication-service','provider.synapse'):
        path='device' if key=='provider.synapse' else 'matrix'
        scopes=[('peer',path,STEPS[path])]
    else:
        name='rss' if key=='provider.mastodon-rss-publisher' else key.removeprefix('provider.')
        index=provider_guard.PROVIDERS.index(name)
        phases=('initial','returning') if index in (0,1,2,7) else ('edge',) if index==6 else ('coordinated',)
        scopes=[(phase,name,provider_guard.names(index,phase)) for phase in phases]
    result=[]
    for phase,actor,labels in scopes:
        for ordinal,label in enumerate(labels,1):
            result.append(dict(phase=phase,actor=actor,ordinal=ordinal,name=label.lstrip('?'),
                 requires=ordinal-1 if ordinal>1 else {'returning':'verified-cold-cut','peer':'restored-device' if actor=='device' else 'authorized-peer'}.get(phase,'verified-fixture'),
                 retry='pending-read-only' if label.startswith('?') else 'never'))
    return result


def matrix(plan):
    by_id={r['id']:r for r in plan['functional']}
    rows=[]
    for lane,ids in lanes(plan['functional']).items():
        for key in ids:
            spec=by_id[key];needs=list(GLOBAL)
            if 'auth' in spec:
                needs.extend(['case-open','case-close',*CLIENT])
                if spec['client']=='stock-android':needs.extend(['adb','ui','emulator-owner','phone-owner'])
            else:
                needs.append(key)
                if lane=='sibling':needs.extend([*CLIENT,'matrix-owner','device-owner'])
            rows.append(dict(id=key,lane=lane,phases=PHASES[lane],sources=needs,steps=step_inventory(key),
                             witnesses=spec.get('witnesses',[])))
    if (set(Steps.names)!={r['id'] for r in plan['functional'] if r['client']!='provider'} or
            len(rows)!=43 or len(plan['functional'])!=43 or len({case_key(r['id']) for r in rows})!=43
            or Counter(r['lane'] for r in rows)!=dict(clients=36,recovery=4,sibling=2,edge=1)):
        raise ValueError('incomplete or ambiguous contract')
    return rows


class BootWatch:
    """Replay decisions on the host monotonic clock, never on log arrival."""
    def __init__(self,phase):
        self.phase=phase;self.n=0;self.t=0;self.deadline=0;self.shutdown=0
        self.seen=set();self.high={};self.provider=Counter();self.proofs=set()
        self.client=0;self.cut=self.cold_high=0;self.imports=0;self.errors=Counter()
        self.edge_steps=[case_key('edge-domain'),case_key('edge-loaded')] if phase=='edge' else []
        self.units=(Path(__file__).resolve().parents[1]/'qualification/full_stack/boot-units.list').read_text().splitlines()

    def observe(self,row,received):
        if len(row)!=6 or any(type(x)!=int or not 0<=x<1<<63 for x in row):raise ValueError
        n,t,action,code,step,owner=row
        if n!=self.n+1 or not self.t<=t<=received or self.phase in WORK:raise ValueError
        self.n=n;self.t=t
        if action==0:
            if n!=1 or code!=int(self.phase=='peer') or step or owner:raise ValueError
            self.deadline=t+600*SECOND;return
        if not self.deadline:raise ValueError
        if action==11:
            self.errors['premature-boot-stall' if t<self.deadline else 'boot-stall']+=1;return
        at=owner if action==6 else t
        if at>=self.deadline:self.errors['late-boot-progress']+=1
        if self.shutdown and action!=self.shutdown+1:raise ValueError
        if action==1:
            if step or owner or not self.imports<code<=999 or self.client:raise ValueError
            self.imports=code
        elif action in (2,5):
            if owner or step or (action,code) in self.seen:raise ValueError
            if action==2 and (code>=len(self.units) or self.client):raise ValueError
            if action==5 and code in (case_key('edge-domain'),case_key('edge-loaded')):
                if not self.edge_steps or self.edge_steps[0]!=code:raise ValueError
                self.edge_steps.pop(0)
            self.seen.add((action,code))
        elif action==3:
            if owner or code>=8 or step!=self.provider[code]+1:raise ValueError
            self.provider[code]=step
        elif action==4:
            if not owner or owner<self.client or code>=5 or step>=Watches.sizes[code]:raise ValueError
            if step<=self.high.get((owner,code),-1):raise ValueError
            self.client=owner;self.high[owner,code]=step;self.proofs.add((owner,code,step))
        elif action==6:
            if self.phase!='peer' or step or not 0<owner<=t:raise ValueError
            if code>=1<<32:
                stage,blocks=divmod(code,1<<32)
                if stage!=self.cut+1 or stage not in (1,2,4,5,7) or blocks<=self.cold_high:raise ValueError
                self.cold_high=blocks
            else:
                if code!=self.cut+1 or code>7:raise ValueError
                self.cut=code;self.cold_high=0
        elif 7<=action<=10:
            if action!=max(7,self.shutdown+1) or code or step or owner:raise ValueError
            self.shutdown=action
        else:raise ValueError
        self.deadline=max(self.deadline,at+600*SECOND)


class Watches:
    """Replay decisions independently, from supervisor monotonic timestamps."""
    names=('emulator','browser','phone','matrix','device')
    sizes=(5,10,6,11,7)
    def __init__(self):
        self.pending={};self.closed=set();self.errors=Counter();self.milestones=set()

    def observe(self,v,case):
        run,action,path,step,actor,t=v
        bad=self.errors
        if action==0:
            if run in self.pending or run in self.closed or t<run:bad['duplicate-watch']+=1
            self.pending[run]=dict(case=case,root=run+600*SECOND,live={},high={},retired=set(),stamp=run)
            return 'watch-open'
        if run not in self.pending:
            bad['unknown-watch']+=1;return 'unknown'
        state=self.pending[run];live=state['live'];key=(path,actor)
        expires=min(live.values(),default=state['root'])
        if state['case']!=case:bad['foreign-case']+=1
        if t<state['stamp']:bad['clock-order']+=1
        state['stamp']=t
        if action==3:
            if live:bad['unclosed-owner']+=1
            if t>=expires:bad['late-close']+=1
            self.closed.add(run);del self.pending[run]
            return 'watch-close'
        if action==4:return 'rejected'
        if action==2:
            bad['stall' if t>=expires else 'premature-stall']+=1;return 'stall'
        if t>=expires:bad['late-transition']+=1
        if not 0<actor<1<<23:bad['invalid-owner']+=1
        if action==5:
            if key in live or key in state['retired']:bad['reused-owner']+=1
            live[key]=t+600*SECOND if live else state['root']
            return self.names[path]+'-owner'
        if key not in live:bad['unbound-proof']+=1;return 'unknown'
        if action==6:
            del live[key];state['retired'].add(key);return 'owner-end'
        if step>=self.sizes[path] or step<=state['high'].get(key,-1):
            bad['invalid-advance']+=1;return 'unknown'
        state['high'][key]=step;live[key]=state['root']=t+600*SECOND
        self.milestones.add((path,step));return 'advance'


GATEWAY='provider.keycloak-auth-gateway'
GATEWAY_ACTORS=frozenset(map(case_key,('prometheus.query-window','node-exporter.scrape-exporter')))


def provider_evidence(phase,shut,counts,watch,gateways=()):
    # A boot or generic activity cannot substitute for a named operation.
    events=shut.get('events',[])
    if not isinstance(events,list):raise ValueError
    if phase=='coordinated':
        if (events.count('P0_CA_CASE provider.keycloak-auth-gateway passed')==2 and
                len(gateways)==2 and set(gateways)==GATEWAY_ACTORS):
            counts[GATEWAY]=1
        for key in ('memcached','valkey','mastodon-rss-publisher'):
            if events.count('P0_COORD provider.'+key)==1:counts['provider.'+key]=1
    elif phase in ('initial','returning'):
        witness=shut.get('witness',{})
        for key in ('postgres','mariadb','opensearch','openbao'):
            field='oracle' if key=='openbao' else 'provider.'+key
            if re.fullmatch('[0-9a-f]{64}',witness.get(field,'')):counts['provider.'+key]=1
    elif phase=='edge':
        if events==['start','P0_COORD authorized','CA controlled observation provider.caddy reload']:
            counts['provider.caddy']=1
    elif phase=='peer' and events==['P0_COORD start '+shut['nonce']+' sibling','P0-RESTORE parked','P0-SIBLING passed']:
        if all((3,n) in watch.milestones for n in range(Watches.sizes[3])):
            counts['provider.matrix-authentication-service']=1
            if all((4,n) in watch.milestones for n in range(Watches.sizes[4])):
                counts['provider.synapse']=1


class ReadinessSequence:
    """Each guest-ready invocation restarts at one after verified success."""
    def __init__(self):self.next={}

    def observe(self,unit,action,rc,ordinal):
        if ordinal!=self.next.get(unit,1) or (ordinal%2==1)!=(action==1):
            raise ValueError('missing or out-of-order readiness attempts')
        if action in (2,3) and not rc:self.next.pop(unit,None)
        else:self.next[unit]=ordinal+1


def readiness_contract(plan,phase):
    if phase in WORK:return set()
    required={u['name'] for u in plan['units'] if u['readiness']}
    if phase=='edge':
        edge={'p0v3-vm-'+name for name in ('postgres','keycloak','caddy')}
        if not edge<=required:raise ValueError('edge readiness inventory')
        required=edge
    if not required:raise ValueError('empty readiness contract')
    return {case_key(name+'.service') for name in required}


class Steps:
    """A retry is an observation, never a successful mutation or proof."""
    names=json.loads((Path(__file__).resolve().parents[1]/'qualification/journey_core/journey-steps.json').read_bytes())
    contracts={case_key(name):tuple('read' if step.startswith('?') else 'once' for step in labels)
               for name,labels in names.items()}
    phones=frozenset(map(case_key,('element.phone-reply','mastodon.phone-mention','seafile.phone-transfer','livekit.phone-call')))

    def __init__(self):
        self.state={};self.retries=Counter();self.handoff={}

    def boundary(self,case,status,number):
        last=self.handoff.get(case,0)
        if last<0:raise ValueError
        if status==6 and number==last+1 and number<=6:self.handoff[case]=number
        elif status==7 and number==last:self.handoff[case]=-1
        else:raise ValueError

    def observe(self,case,actor,number,action):
        modes=self.contracts.get(case,())
        owner,expected,opened=self.state.get(case,(actor,1,False))
        if owner!=actor or number!=expected or not 1<=number<=len(modes):raise ValueError
        if action==0 and not opened:opened=True
        elif action==1 and opened and modes[number-1]=='read':self.retries[case,number]+=1
        elif action in (2,3) and opened:
            opened=False;expected=expected+1 if action==2 else -1
        else:raise ValueError
        self.state[case]=owner,expected,opened

    def complete(self,case):
        if case not in self.contracts:return False
        return self.state.get(case, (None,0,False))[1:]==(len(self.contracts[case])+1,False)


class ProviderSteps:
    """Proof checkpoints and the operations producing them are independent."""
    def __init__(self,phase,expected):
        self.limits={i:len(provider_guard.names(i,phase)) for i in expected}
        self.next={i:(1,False) for i in expected}

    def observe(self,index,number,state):
        if index not in self.next or number>self.limits[index]:raise ValueError
        wanted,opened=self.next[index]
        if number!=wanted:raise ValueError
        if not opened and state==1:self.next[index]=(wanted,True)
        elif opened and state in (3,4):self.next[index]=(wanted+1 if state==3 else -1,False)
        else:raise ValueError

    def complete(self):
        return all(self.next[i]==(limit+1,False) for i,limit in self.limits.items())


class HTTPWindows:
    """A real context closure is distinct from an HTTP terminal event."""
    def __init__(self):
        self.contexts={};self.closed=set();self.owner={};self.unfinished={};self.high={}

    def observe(self,actor,event,number,value):
        key=actor,number;scope=actor,value
        if event==13:
            if key in self.contexts or key in self.closed or value:raise ValueError
            self.contexts[key]=set()
        elif event==4:
            if number!=self.high.get(actor,0)+1:raise ValueError
            self.high[actor]=number;self.owner[key]=None
        elif event==14:
            if scope not in self.contexts or key not in self.owner or self.owner[key] is not None:raise ValueError
            self.owner[key]=scope;self.contexts[scope].add(key)
        elif event in (5,6,7):
            current=self.owner.get(key)
            if current not in self.contexts:raise ValueError
            if event!=5:
                self.contexts[current].remove(key);del self.owner[key]
        elif event==15:
            if key not in self.contexts or len(self.contexts[key])!=value:raise ValueError
            pending=self.contexts.pop(key);self.closed.add(key)
            if pending:self.unfinished[key]=pending
        elif event==16:
            if self.owner.get(key)!=scope or key not in self.unfinished.get(scope,()):raise ValueError
            self.unfinished[scope].remove(key);del self.owner[key]
            if not self.unfinished[scope]:del self.unfinished[scope]
        elif event==10 and number==1:
            if any(k[0]==actor for pool in (self.contexts,self.owner,self.unfinished) for k in pool):raise ValueError


class Producers:
    """Replay sender sequence per generation, even when global totals balance."""
    def __init__(self):
        self.live={}
        self.closed=set()
        self.owners={}

    def observe(self,k,v,t,bad):
        if k==18:
            origin,end,total,lost,_,sent=v
            if lost or sent>t or origin>sent:bad('producer-loss')
            if end:
                if origin not in self.live:bad('producer-close')
                else:
                    count,last=self.live.pop(origin)
                    if total!=count-1 or sent<last:bad('producer-tail')
                self.closed.add(origin)
            else:
                if origin in self.live or origin in self.closed:bad('producer-duplicate')
                self.live[origin]=(1,sent)
            return v
        # Receiver-local gaps have no sender. A producer-reported gap is
        # itself sequenced; keep the loss without inventing an extra omission.
        if k==13 and len(v)!=8:return v
        if k not in (7,8,9,11,12,13,17):return v
        if len(v)!=8:
            bad('producer-unattributed');return v
        *data,origin,count=v
        if origin not in self.live:bad('producer-absent')
        else:
            previous,stamp=self.live[origin]
            if count!=previous+1 or not stamp<=data[-1]<=t:bad('producer-order')
            self.live[origin]=(count,data[-1])
        # A single reader owns a run's diagnostics, another owns its proofs.
        # Likewise each counter engine has one worker throughout its window.
        if k==13:return data
        if k==8:key=('diagnostics',data[0])
        elif k==7:key=('watch' if data[1] in (0,2,3) else 'proof',data[0])
        elif k==11:key=('db',1 if data[0]<4 else 2)
        elif k==12:key=('db',data[0])
        elif k==17 and data[2]:key=('provider-operation',data[0])
        else:key=('case' if k==9 else 'provider',0)
        if self.owners.setdefault(key,origin)!=origin:bad('producer-swap')
        return data


def inspect(work,phase,nonce,*,expected_ready=None):
    counts=Counter();cases=defaultdict(set);gaps=Counter();calls=set();requests=set();watch=Watches()
    boot=BootWatch(phase);accepted=set();probes={};ready=set();starting={};readiness=ReadinessSequence()
    active=None;last=guest=stamp=last_host=guest_time=last_resource=0;closed=ended=False;seen=set();rss=0
    opened=set();sealed=set();groups=Counter();db={};cycles=Counter();windows={};last_db={}
    expected={'initial':{0:1,1:2,2:1,7:7},'returning':{0:1,1:1,2:1,7:7},'coordinated':{3:3,4:3,5:3},'edge':{6:2}}.get(phase,{})
    providers=Counter();adb=Counter();browsers=set();owners=set();producers=set();rss_path=[]
    sources=Producers();gateways=[];case_order=[];steps=Steps();http=HTTPWindows()
    operations=ProviderSteps(phase,expected);peer_steps=[]
    def bad(label):gaps[label]+=1
    def add(source):
        counts[source]+=1
        if active is not None:cases[active].add(source)
    try:
        with gzip.open(work/(phase+'.flight.jsonl.gz'),'rt') as stream:
            for line in stream:
                seq,clock,_,kind,*rest=json.loads(line)
                if ended or seq!=last+1 or clock<stamp:bad('host-order')
                last=seq;stamp=clock
                if seq==1:
                    last_host=clock
                    if kind!='start' or rest!=[nonce,phase]:bad('binding')
                if kind=='start':
                    if seq!=1:bad('duplicate-start')
                elif kind in ('host','end'):
                    if clock-last_host>2*SECOND:bad('host-cadence')
                    if kind=='host':last_host=clock;counts['host']+=1
                    else:
                        ended=True
                        if rest!=[0]:bad('declared-gaps')
                elif kind=='guard':boot.observe(rest,clock)
                elif kind!='guest':bad('recorder-gap')
                else:
                    n,t,k,*v=decode(json.dumps(rest[0]).encode())
                    if n!=guest+1 or closed or (k==1)!=(n==1) or t<guest_time:bad('guest-order')
                    guest=n;guest_time=t
                    if k==1:last_resource=t
                    if k in (2,4):
                        if t-last_resource>2*SECOND:bad('resource-cadence')
                        last_resource=t
                    if k==2:closed=True
                    v=sources.observe(k,v,t,bad)
                    if k==17 and v[2]:
                        try:operations.observe(*v[:3])
                        except ValueError:bad('provider-step-order')
                    elif k==17:
                        index,step=v[:2]
                        if step!=providers[index]+1 or step>expected.get(index,0):bad('provider-order')
                        providers[index]=step
                    if k==16:
                        group,end,total=v
                        if end:
                            if group not in opened or group in sealed or groups[group]!=total:bad('source-tail')
                            sealed.add(group)
                        else:
                            if group in opened:bad('source-restart')
                            opened.add(group)
                    if k in GROUPS:
                        if k not in opened or k in sealed:bad('source-window')
                        groups[k]+=1
                    if k in (3,4,14):counts[{3:'journal',4:'resources',14:'readiness'}[k]]+=1
                    if k==14:
                        unit,action,rc,elapsed,ordinal,emitted=v
                        if not unit or not ordinal or emitted>t or rc>255:bad('readiness-shape')
                        try:readiness.observe(unit,action,rc,ordinal)
                        except ValueError:bad('readiness-sequence')
                        if action==1:
                            if rc or unit in probes:bad('probe-overlap')
                            probes[unit]=emitted;starting.setdefault(unit,emitted)
                        elif action in (2,3):
                            if probes.pop(unit,emitted+1)>emitted:bad('probe-order')
                            if not rc:
                                if elapsed>=600 or emitted-starting.get(unit,emitted)>=600*SECOND:
                                    watch.errors['late-readiness']+=1
                                ready.add(unit);starting.pop(unit,None)
                        else:bad('readiness-stage')
                    if k==13:bad('source-loss')
                    if k==15:
                        stage,ordinal,error=v
                        rss_path.append((stage,ordinal))
                        if stage==3 and not error:
                            if ordinal!=rss+1:bad('feed-order')
                            rss=ordinal
                        if stage==7 and not error and rss==47:counts['rss-complete']+=1
                        if error:counts['rss-error']+=1
                    if k==12:
                        engine,state,total=v[:3]
                        if engine not in (1,2) or state not in (0,1,2,3):raise ValueError
                        if state==0:
                            if engine in windows:bad('db-restart')
                            windows[engine]=0
                        else:
                            if engine not in last_db or t-last_db[engine]>45*SECOND:bad('db-cadence')
                            if windows.get(engine)!=(1 if state==3 else 0):bad('db-window')
                            if state==3:
                                indices=(1,2,3) if engine==1 else (4,5)
                                if not total or any(cycles[i]!=total for i in indices):bad('db-tail')
                            if state!=2:windows[engine]=state
                        last_db[engine]=t
                    if k==11:
                        idx=v[0];engine=1 if idx<4 else 2
                        if windows.get(engine)!=1:bad('db-outside-window')
                        if t-last_db.get(engine,t)>45*SECOND or t-db.get(idx,t)>45*SECOND:bad('db-cadence')
                        db[idx]=last_db[engine]=t;cycles[idx]+=1
                    if k==9:
                        idx,status=v[:2]
                        if status in (6,7):
                            if idx!=active or any(v[3:5]):bad('handoff-attribution')
                            try:steps.boundary(idx,status,v[2])
                            except ValueError:bad('handoff-order')
                        elif status==5:
                            if (idx!=case_key(GATEWAY) or v[2]!=active or active not in GATEWAY_ACTORS or
                                    active in gateways or any(v[3:5])):bad('gateway-attribution')
                            else:gateways.append(active)
                        elif status==0:
                            if active is not None or idx in seen:bad('case-order')
                            case_order.append(idx)
                            active=idx;seen.add(idx);cases[idx].add('case-open')
                        else:
                            if active!=idx or status not in (1,2,3):bad('case-order')
                            if status==1 and (not steps.complete(idx) or steps.handoff.get(idx)!=6):bad('step-incomplete')
                            cases[idx].add('case-close');active=None
                    if k==7:
                        if v[1]==1:
                            accepted.add((v[0],v[2],v[3]))
                            if v[2] in (3,4):peer_steps.append((v[2],v[3],v[0],v[4]))
                        if v[1]==5:owners.add((v[0],v[4],v[2]))
                        add(watch.observe(v,active))
                    if k==8:
                        run,pid,event,number,value=v[:5];key=(run,pid,number)
                        if run not in watch.pending or watch.pending[run]['case']!=active:bad('unbound-client')
                        if event==10:
                            if number==0 and (run,pid) not in browsers:browsers.add((run,pid))
                            elif number==1 and (run,pid) in browsers:browsers.remove((run,pid))
                            else:bad('browser-window')
                        elif (event<10 or 13<=event<=16 or event==26) and (run,pid) not in browsers:bad('browser-outside-window')
                        try:http.observe((run,pid),event,number,value)
                        except (KeyError,ValueError):bad('http-context')
                        if event==12:
                            if steps.handoff.get(active)!=3:bad('step-outside-handoff')
                            if active in steps.phones:
                                producers.add((run,pid,12))
                                if (run,pid) in browsers:bad('step-wrong-owner')
                            elif (run,pid) not in browsers:bad('step-outside-browser')
                            try:steps.observe(active,(run,pid),number,value)
                            except ValueError:bad('step-order')
                        if event in (20,21):
                            adb[key]+=1 if event==20 else -1
                            if adb[key]<0:bad('adb-close')
                        if event in (1,4,20,22):producers.add((run,pid,event))
                        if event==5 and key not in requests:bad('http-response')
                        if event in (1,4):
                            pool=calls if event==1 else requests
                            if key in pool:bad('duplicate-open')
                            pool.add(key)
                        if event==3:
                            if key not in calls:bad('api-close')
                            calls.discard(key)
                        if event in (6,7,16):
                            if event==16:counts['http-unfinished-at-context-close']+=1
                            if key not in requests:bad('http-close')
                            requests.discard(key)
                        source={1:'api',4:'http',10:'browser',20:'adb',22:'ui'}.get(event)
                        if source:add(source)
        summary=json.loads((work/(phase+'.flight.summary')).read_text())
        if summary!={'records':last,'gaps':0}:bad('summary')
        shut=json.loads((work/(phase+'.shutdown')).read_text())
        if shut['nonce']==nonce and shut['phase']==phase and shut['terminal'] in ('done','failed','startup'):
            counts['shutdown']+=1;provider_evidence(phase,shut,counts,watch,gateways)
            if phase=='coordinated':
                ordered=[case_key(e.split()[1]) for e in shut.get('events',[]) if e.startswith('P0_CA_CASE ') and e.endswith(' running')]
                if ordered!=case_order:bad('case-witness-order')
        else:bad('shutdown-binding')
    except (OSError,EOFError,ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):bad('missing-or-invalid-evidence')
    if sources.live:bad('producer-tail')
    if probes or starting:bad('readiness-unclosed')
    if expected_ready is not None:
        if expected_ready-ready:gaps['readiness-missing']+=len(expected_ready-ready)
        if ready-expected_ready:gaps['readiness-unexpected']+=len(ready-expected_ready)
    if dict(providers)!=expected:bad('provider-boundary')
    if not operations.complete():bad('provider-steps-incomplete')
    if phase=='peer':
        if ([(path,n) for path,n,_,_ in peer_steps]!=[(p,n) for p in (3,4) for n in range(Watches.sizes[p])]
                or any(len({(run,owner) for path,_,run,owner in peer_steps if path==p})!=1 for p in (3,4))):
            bad('peer-step-order')
    if phase not in WORK:
        watch.errors.update(boot.errors)
        if boot.shutdown!=10 or boot.edge_steps or boot.cut!=(7 if phase=='peer' else 0):bad('boot-watch-incomplete')
        if dict(boot.provider)!=expected or not boot.proofs<=accepted:bad('boot-watch-attribution')
    if opened==sealed==GROUPS and all(groups[g] for g in (3,4,5,6,10)):counts['sealed']=1
    else:bad('source-incomplete')
    if not ended or not closed:bad('truncated')
    if watch.pending or requests or calls or active is not None or browsers or any(adb.values()) or http.contexts or http.owner or http.unfinished:bad('unpaired')
    for run,pid,kind in producers:
        if not any((run,pid,k) in owners for k in ((2,) if kind==12 else (1,) if kind<20 else (0,2))):bad('unowned-client-events')
    if phase=='coordinated':
        if set(db)!=set(range(1,6)) or windows!={1:3,2:3}:bad('database')
        if rss_path!=[(1,0),(2,0),*((3,i) for i in range(1,48)),(5,0),(6,0),(7,0)] or counts['rss-complete']!=1 or counts['rss-error']:bad('rss')
    return dict(counts=dict(counts),gaps=dict(gaps),supervision=dict(watch.errors),
                retries=[[case,step,n] for (case,step),n in steps.retries.items()],
                cases={k:sorted(v) for k,v in cases.items()})


def host_timeline(root,nonce):
    expected=[]
    for lane in range(4):
        expected.append((lane,0))
        if lane in (1,2):expected.extend((lane,step) for step in range(4,11))
        expected.extend([(lane,1),(lane,3)])
    last=stamp=last_host=last_action=high=0;seen=[];ended=False;sampled=False
    try:
        if (root/'host.flight.complete').read_text()!=nonce+'\n':return False
        with gzip.open(root/'host.flight.jsonl.gz','rt') as stream:
            for line in stream:
                n,t,kind,data=json.loads(line)
                if ended or n!=last+1 or t<stamp:return False
                if not last:
                    if kind!='start' or data!=nonce:return False
                    last_host=t
                elif kind=='lane':
                    lane,step,action=data
                    if not last_action<=action<=t:return False
                    last_action=action
                    if step>=1<<32:
                        stage,blocks=divmod(step-3,1<<32)
                        if (lane not in (1,2) or stage not in (1,2,4,5,7) or blocks<=high or
                                expected[len(seen):len(seen)+1]!=[(lane,stage+3)]):return False
                        high=blocks
                    else:
                        high=0;seen.append((lane,step))
                elif kind in ('host','end'):
                    if t-last_host>2*SECOND:return False
                    last_host=t
                    if kind=='end':
                        if data!=0:return False
                        ended=True
                    else:sampled=True
                else:return False
                last=n;stamp=t
    except (OSError,EOFError,TypeError,ValueError,RecursionError):return False
    return ended and sampled and seen==expected


def software_cut(contract,nonce,raw,pin):
    cut=json.loads(raw);release=contract['software'];inputs=contract['inputs']
    if (hashlib.sha256(raw).hexdigest()!=pin or cut['nonce']!=nonce or cut['software']!=release
            or set(release)!={'volume','receipt','table'} or release['volume']!=inputs['image_store']
            or release['receipt']!=inputs['image_receipt']
            or not all(re.fullmatch('[0-9a-f]{64}',v) for v in release.values())):
        raise ValueError('cold software generation mismatch')


def binding(root,plan):
    # Use the installed-plan projection and this candidate, never a digest
    # selected by the stream under review. Do not trust a copied shutdown.
    envelope=json.loads((root/'contract.json').read_bytes())
    contract=envelope['contract'];nonce=envelope['nonce']
    pin=hashlib.sha256(record(envelope)).hexdigest()
    projection=hashlib.sha256((json.dumps(plan,sort_keys=True)+'\n').encode()).hexdigest()
    if (not re.fullmatch('[0-9a-f]{64}',nonce) or contract['runner']!=runner_digest()
            or contract['lanes']!=lanes(plan['functional']) or contract['plans'][0]!=projection):raise ValueError
    for lane,phases in PHASES.items():
        folder=root/lane
        if json.loads((folder/'intent.json').read_bytes())!=dict(nonce=nonce,lane=lane,contract=pin):raise ValueError
        result=json.loads((folder/'result.json').read_bytes())
        if (result['nonce'],result['contract'],result['lane'])!=(nonce,pin,lane):raise ValueError
        if lane=='recovery' and ('software' in contract or 'image_store' in contract.get('inputs',{})):
            software_cut(contract,nonce,(folder/'cut.json').read_bytes(),result['evidence']['cut.json'])
        for phase in phases:
            key=phase+'.shutdown'
            if hashlib.sha256((folder/key).read_bytes()).hexdigest()!=result['evidence'][key]:raise ValueError
    cold=root/'recovery'
    restored(*(json.loads((cold/(phase+'.shutdown')).read_bytes())['witness'] for phase in PHASES['recovery']))
    return nonce


def recordings_match(folder,phase):
    try:
        pins=json.loads((folder/'result.json').read_bytes())['recordings']
        for suffix in ('.flight.summary','.flight.jsonl.gz'):
            path=folder/(phase+suffix)
            if not path.is_file() or path.is_symlink():return False
            with path.open('rb') as stream:
                if hashlib.file_digest(stream,'sha256').hexdigest()!=pins[path.name]:return False
        return True
    except (OSError,ValueError,TypeError,KeyError,RecursionError):return False


def functional_verdict(root,plan,nonce):
    """Check the coordinator's original functional receipt, not recorder output."""
    try:
        paths=[p for p in (root/'report.json',root/'partial.json') if p.exists()]
        if len(paths)!=1 or paths[0].is_symlink():return 'unknown'
        report=json.loads(paths[0].read_bytes())
        groups=lanes(plan['functional']);total=0
        if set(report['results'])!=set(groups):return 'unknown'
        for lane,expected in groups.items():
            row=json.loads((root/lane/'result.json').read_bytes())
            if (row!=report['results'][lane] or row['lane']!=lane or row['nonce']!=nonce or
                    row['passed'] not in (expected,[])):return 'unknown'
            total+=len(row['passed'])
        complete=total==43
        expected_mode='coordinated-development' if complete else 'diagnostic-only'
        if (report['nonce']!=nonce or report['mode']!=expected_mode or report['acceptance'] is not False or
                report['total']!=total or complete!=(paths[0].name=='report.json')):return 'unknown'
        return 'passed' if complete else 'failed'
    except (OSError,ValueError,KeyError,IndexError,TypeError,RuntimeError,RecursionError):return 'unknown'


def assess(root,plan):
    rows=matrix(plan);bound=True
    try:nonce=binding(root,plan)
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,IndexError,AttributeError,RecursionError):
        bound=False
        try:nonce=json.loads((root/'contract.json').read_bytes())['nonce']
        except (OSError,ValueError,TypeError,KeyError,RecursionError):nonce=''
        if not isinstance(nonce,str):nonce=''
    phases={phase:inspect(root/lane,phase,nonce,expected_ready=readiness_contract(plan,phase))
            for lane,boots in PHASES.items() for phase in boots}
    for lane,boots in PHASES.items():
        for phase in boots:
            if not recordings_match(root/lane,phase):phases[phase]['gaps']['recording-binding']=1
    for row in rows:
        absent=[]
        for phase in row['phases']:
            state=phases[phase]
            for source in GLOBAL if phase in WORK else row['sources']:
                observed=(state['cases'].get(case_key(row['id']),[]) if 'case-open' in row['sources'] and source not in GLOBAL else state['counts'])
                if source not in observed:absent.append(phase+':'+source)
        row['missing']=absent
    timeline=host_timeline(root,nonce)
    complete=bound and timeline and not any(row['missing'] for row in rows) and not any(obj['gaps'] for obj in phases.values())
    rejected=any(obj['supervision'] for obj in phases.values())
    functional=functional_verdict(root,plan,nonce) if bound else 'unknown'
    telemetry='unknown' if not bound else 'passed' if complete else 'failed'
    replay='unknown' if not bound else 'failed' if rejected else 'passed' if complete else 'unknown'
    return dict(functional=functional,telemetry=telemetry,bootAndClientReplay=replay,
                coverageComplete=complete,candidateBound=bound,hostTimeline=timeline,phases=phases,rows=rows)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan',type=Path);parser.add_argument('root',type=Path,nargs='?')
    args=parser.parse_args();plan=json.loads(args.plan.read_text())
    out=assess(args.root,plan) if args.root else matrix(plan)
    print(json.dumps(out,sort_keys=True,indent=2))
    sys.exit(0 if not args.root or out['coverageComplete'] and out['bootAndClientReplay']=='passed' else 1)
