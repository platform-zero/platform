"""Two separately authenticated Worklanes on a fresh, isolated application.

The native driver controls delivery order. Neither lane gets the other lane's
credentials. A lost SSH response terminates the entire conversation.
"""
import json
from pathlib import Path
import re
import subprocess as sp
import sys

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parents[1]/'workplace/tests'),str(HERE.parents[1]/'workplace')]
from sibling_client import PAIRED, UUID, identity, validate


class Pair:
    def __init__(self,app,home,lanes,ca,send,*,mixed=False):
        if (app not in PAIRED or set(lanes)!={'caowner','capeer'} or len(set(lanes.values()))!=2 or
                not all(re.fullmatch(UUID,lane) for lane in lanes.values())):
            raise PermissionError('distinct sibling lanes required')
        self.app,self.home,self.lanes,self.ca,self.send=app,home,dict(lanes),ca,send
        self.stopped=False
        self.mixed=mixed
        self.writes=[]
        self.card=None
        self.queries=[]
        self.bindings={}
        for name,account in [('research','caowner'),('parked','capeer')]:
            actor=identity(lanes[account],account)
            self.bindings[name]=dict(lane=actor.pop('lane'),actor=actor)

    def invoke(self,user,grant,args,body):
        if self.stopped:raise PermissionError('uncertain sibling operation')
        lane=self.lanes[user]
        item=dict(grant=grant,args=args,body=body,lane=lane,ca=self.ca,tool=False)
        validate(item,lane,self.app,user,mixed=self.mixed)
        verb=args[0]
        write=verb in ('send','move','comment')
        expected=['send'] if self.app=='stalwart' else ['comment','move']
        if write and (self.writes+[verb])!=expected[:len(self.writes)+1]:
            raise PermissionError('unexpected or repeated native effect')
        self.stopped=True
        (self.home/'phase').write_text('write' if write else 'after' if self.writes else 'before')
        reply=self.send(self.home,user,item)
        if self.app=='searxng':
            status=(403,200,401,403,200)[len(self.queries)]
            if not (set(reply)=={'result'} if status==200 else reply=={'status':status}):
                raise RuntimeError('unexpected search response')
        elif set(reply)!={'result'} and not (self.app=='planka' and verb=='show' and
                reply in [{'error':'denied-or-absent','status':n} for n in (401,403,404)]):
            raise RuntimeError('missing native acknowledgment')
        if write:self.writes.append(verb)
        self.stopped=False
        return reply

    def request(self,op,*,name,actor,lane,args,account,token):
        if self.app=='searxng':
            import hashlib
            order=('parked','research','research','parked','research')
            index=len(self.queries)
            if (op!='search-test' or self.mixed or index>=len(order) or name!=order[index] or
                    self.bindings.get(name)!=dict(actor=actor,lane=lane) or args!=['Debian documentation']):
                raise PermissionError('unexpected search request')
            pin=hashlib.sha256(token.encode()).digest()
            if (index==2 and pin!=self.queries[1]) or (index!=2 and pin in self.queries):
                raise PermissionError('wrong search credential transition')
            grant=dict(service='searxng',origin='https://websearch.p0.home.arpa',token=token)
            reply=self.invoke('caowner' if name=='research' else 'capeer',grant,['search',*args],dict(account=account))
            self.queries.append(pin)
            return reply
        # paired_board verifies the independently reserved native principal
        # for every request. The CLI also checks whoami and card assignment.
        if (op!='board-test' or self.app!='planka' or self.bindings.get(name)!=dict(actor=actor,lane=lane)
                or len(args)<2 or (self.card is not None and args[1]!=self.card)):
            raise PermissionError('changed native actor or card')
        self.card=args[1]
        grant=dict(service='planka',origin='https://planka.p0.home.arpa',token=token)
        return self.invoke('caowner' if name=='research' else 'capeer',grant,args,dict(account=account))


def mail(access):
    from delivery import deliver
    credentials={}
    owner,reader=('postwriter','postreader') if access.mixed else ('alice','bob')
    for role,user in [('owner',owner),('reader',reader)]:
        raw=(access.home/(role+'-native')).read_text('ascii')
        match=re.fullmatch('login='+user+r'\ninitial-password=([a-f0-9]{64})\n',raw)
        if not match:raise PermissionError('wrong mailbox')
        credentials[user]=match[1]
    if credentials[owner]==credentials[reader]:raise PermissionError('shared mailbox credential')
    def call(user,args,body=None):
        origin='smtps://mail:2465' if body else 'imaps://mail:2993'
        grant=dict(service='stalwart',username=user+'@p0.home.arpa',origin=origin,token=credentials[user])
        return access.invoke('caowner' if user==owner else 'capeer',grant,args,body)
    def inbox(user,mid=None):
        return call(user,['inbox']+(['--message-id',mid] if mid else []))['result']
    receipt=deliver(inbox,lambda **fields:call(owner,['send'],fields),owner,reader=reader)
    if access.writes!=['send']:raise RuntimeError('incomplete submission')
    with (access.home/'envelope-result').open('a') as output:
        print(json.dumps(receipt),file=output)


def paired(app,home,env,lanes,ca,send,*,mixed=False,budget=None):
    access=Pair(app,home,lanes,ca,send,mixed=mixed)
    if app=='searxng':
        import socket
        from paired_search import exercise
        from search_case import COUNTERS
        if mixed:raise PermissionError('separate search authority required')
        (home/'bindings').mkdir(mode=0o700)
        subjects=json.loads((home/'search-subjects').read_bytes())
        with socket.socket(socket.AF_UNIX) as broker:
            broker.connect(str(home/'search-broker'))
            exercise(access,env,broker,counters=COUNTERS,sibling=access.bindings,subjects=subjects,budget=budget)
        if len(access.queries)!=5:raise RuntimeError('incomplete search exercise')
    elif app=='stalwart':
        mail(access)
        if mixed:
            from sibling_group import reviewed
            reviewed(app,dict(env,PW_SOGO_DELIVERY='paired-native'))
        else:
            sp.run(['node',HERE.parents[1]/'workplace/tests/stalwart.cjs'],env=dict(env,PW_SOGO_DELIVERY='sibling-direct'),
                   stdin=sp.DEVNULL,check=True,timeout=480)
    else:
        from paired_board import exercise
        (home/'bindings').mkdir(mode=0o700)
        exercise(access,env,sibling=access.bindings)
        if access.writes!=['comment','move']:raise RuntimeError('incomplete board writes')
