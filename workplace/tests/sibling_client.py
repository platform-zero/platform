"""One application on one disposable lane. The boot credential appends entry(app).

No sender-controlled command, options, environment or executable. Recheck the
fixture-specific request here even though Services validates it before SSH.
"""
import json
import os
from pathlib import Path
import re
import ssl
import subprocess as sp
import sys
import time

ORIGINS={'donetick':'donetick-native','jupyterhub':'notebooks','homeassistant':'home',
         'jellyfin':'jellyfin','wikijs':'wiki','seafile':'files','forgejo':'forgejo',
         'mastodon':'social','firefly-iii':'firefly','grafana':'grafana',
         'stalwart':'mail','sogo':'groupware','planka':'planka','matrix':'matrix'}
SEARCH='searxng'
PAIRED=('stalwart','planka',SEARCH)
PRIVATE='private-native'
UUID=r'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}'


def dashboard(args,body):
    ds=dict(uid='p0-prometheus',type='prometheus')
    expr='process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}'
    if args[0] in ('search','dashboard'):
        pattern='Scrape readings [a-f0-9]{12}' if args[0]=='search' else '[a-zA-Z0-9_-]{1,40}'
        return len(args)==2 and re.fullmatch(pattern,args[1]) and body is None
    if not isinstance(body,dict):return False
    if args==['query',ds['uid']]:
        end=body.get('to')
        return (type(end) is int and type(body.get('from')) is int and abs(time.time()*1000-end)<60000
                and body=={'expression':expr,'from':end-300000,'to':end})
    if args!=['create','@root'] or not re.fullmatch('Scrape readings [a-f0-9]{12}',body.get('title','')):
        return False
    target=dict(refId='A',datasource=ds,expr=expr,instant=True,range=False,format='table')
    panel=dict(id=1,title='Self-scrape CPU',type='table',gridPos=dict(h=9,w=24,x=0,y=0),datasource=ds,targets=[target])
    return body==dict(title=body['title'],schemaVersion=39,tags=['private-journey'],
                      time={'from':'now-5m','to':'now'},timezone='utc',panels=[panel])


def matrix_request(grant,verb,body):
    if (set(grant)!={'username','device','key','peer'} or grant['username']!='@chatbob:matrix.p0.home.arpa'
            or not re.fullmatch('[0-9A-F]{16}',grant['device']) or not re.fullmatch('[A-Za-z0-9_-]{43}',grant['key'])
            or not isinstance(body,dict)):return False
    peer=grant['peer']
    if not isinstance(peer,dict) or peer.get('user')!='@chatalice:matrix.p0.home.arpa':return False
    if verb in ('init','first-device'):return set(peer)=={'user'} and not body
    room=body.get('room','')
    if not re.fullmatch(r'![A-Za-z0-9_-]{1,128}(?::matrix\.p0\.home\.arpa)?',room):return False
    if verb=='join':return set(peer)=={'user'} and set(body)=={'room'}
    if (set(peer)!={'user','id','curve','signing'} or not re.fullmatch('[A-Za-z0-9_-]{4,64}',peer['id'])
            or not all(re.fullmatch('[A-Za-z0-9+/]{43}',peer[k]) for k in ('signing','curve'))):return False
    if verb=='subscribe':return set(body)=={'room'}
    if verb=='poll':
        cursor=body.get('cursor')
        return (set(body)=={'room','cursor'} and isinstance(cursor,dict) and re.fullmatch(r'[!-~]{1,4096}',cursor.get('since',''))
                and cursor==dict(user=grant['username'],origin='https://matrix.p0.home.arpa',device=grant['device'],
                                 room=room,peer=peer['user'],curve=peer['curve'],since=cursor['since']))
    if verb=='attach':
        import base64
        return (set(body)=={'room','filename','base64'} and re.fullmatch(r'review-[0-9a-f]{8}\.bin',body['filename'])
                and len(base64.b64decode(body['base64'],validate=True))==256)
    if (not re.fullmatch(r'\$[A-Za-z0-9_-]{1,128}',body.get('event',''))
            or not re.fullmatch('Review requested [0-9a-f]{20}',body.get('expected',''))):return False
    base={'room','event','expected'}
    if verb=='reply':return set(body)==base|{'text'} and re.fullmatch('Native reply [0-9a-f]{20}',body['text'])
    if verb=='react':return set(body)==base|{'key','visibleMetadata'} and body['key']=='👍' and body['visibleMetadata'] is True
    if verb!='read' or set(body)!=base|{'cipher'}:return False
    row=body['cipher']
    return (isinstance(row,dict) and set(row)=={'room_id','sender','type','content'} and row['room_id']==room
            and row['sender']==peer['user'] and row['type']=='m.room.encrypted' and isinstance(row['content'],dict)
            and row['content'].get('sender_key')==peer['curve'] and row['content'].get('device_id')==peer['id'])


def permitted(app,grant,args,body,account,*,mixed=False):
    verb=args[0]
    if app==SEARCH:
        return (not mixed and not grant and args==['search','Debian documentation'] and isinstance(body,dict)
                and set(body)=={'account'} and re.fullmatch(UUID,body['account']))
    if app=='matrix':return len(args)==1 and matrix_request(grant,verb,body)
    if app=='stalwart':
        sender=account=='caowner'
        owner,reader=('postwriter','postreader') if mixed else ('alice','bob')
        if grant!={'username':(owner if sender else reader)+'@p0.home.arpa'}:return False
        if verb=='inbox' and body is None:
            return ((not sender and len(args)==1) or (len(args)==3 and args[1]=='--message-id'
                    and re.fullmatch(r'<[0-9.]{1,100}@p0\.home\.arpa>',args[2])))
        if not sender or args!=['send'] or not isinstance(body,dict):return False
        tag=body['subject'].removeprefix('Research handoff ')
        return re.fullmatch('[0-9a-f]{16}',tag) and body==dict(recipient=reader+'@p0.home.arpa',
                subject='Research handoff '+tag,text='Meeting confirmed '+tag)
    if app=='sogo':
        if grant!={'username':'postwriter' if mixed else 'alice'} or len(args)!=1:return False
        if verb in ('contacts','calendars'):return body is None
        if not isinstance(body,dict):return False
        if verb=='event':
            from datetime import datetime
            if set(body)!={'title','start','end'} or not re.fullmatch('Review [a-f0-9]{10}',body['title']):return False
            start,end=(datetime.strptime(body[key],'%Y-%m-%dT%H:%M:%SZ') for key in ('start','end'))
            return (end-start).total_seconds()==3600
        if verb=='contact':
            tag=body['family'].removeprefix('Notes')
            return re.fullmatch('[a-f0-9]{10}',tag) and body==dict(family='Notes'+tag,given='Field',email=tag+'@example.invalid')
        return False
    if app=='planka':
        if (grant or not isinstance(body,dict) or set(body)!={'account'} or not re.fullmatch('[0-9]{1,24}',body['account'])
                or len(args)<2 or not re.fullmatch('[0-9]{1,24}',args[1])):return False
        if verb=='show':return len(args)==2
        if account!='caowner':return False
        if verb=='comment':return len(args)==3 and re.fullmatch('Checked by native client [0-9a-f]{8}',args[2])
        return verb=='move' and len(args)==5 and re.fullmatch('[0-9]{1,24}',args[2]) and args[3:]==['--position','65536']
    if app=='donetick':
        return (grant=={'auth':'session'} and verb in ('show','do') and len(args)==2
                and re.fullmatch('[1-9][0-9]{0,15}',args[1]) and body is None)
    if app=='grafana':return not grant and dashboard(args,body)
    if app=='forgejo' and body is None and len(args)>=3 and re.fullmatch(UUID,args[1]):
        match=re.fullmatch(r'handover-([a-f0-9]{12})',args[2])
        if not match:return False
        if verb=='head':return len(args)==3 and set(grant)=={'username'} and re.fullmatch(UUID,grant['username'])
        if grant:return False
        if verb=='repository':return len(args)==3
        if verb in ('issue','comments'):return args[3:]==['1']
        return verb=='comment' and args[3:]==['1','Review complete '+match[1]]
    if app=='mastodon' and not grant:
        if args in (['whoami'],['notifications']):return body is None
        return (args==['direct'] and isinstance(body,dict) and set(body)=={'recipient','text'} and
                body['recipient']=='labowner' and re.fullmatch('Private review [a-f0-9]{12}',body['text']))
    if app=='firefly-iii' and not grant:
        if args in (['accounts'],['transactions']):return body is None
        if verb!='expense' or len(args)!=2 or not re.fullmatch('[1-9][0-9]{0,15}',args[1]) or not isinstance(body,dict):return False
        tag=body['description'].removeprefix('Market visit ')
        return (re.fullmatch('[0-9a-f]{12}',tag) and re.fullmatch(r'20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ',body['date']) and
                body==dict(description='Market visit '+tag,destination='Produce stall '+tag,date=body['date'],amount='12.34',currency='EUR'))
    if app=='homeassistant':
        hall='input_boolean.hall_switch'
        return (grant=={'helpers':[hall]} and body is None and
                args in (['state',hall],['state','input_boolean.porch_lamp'],['virtual',hall,'on']))
    if app=='jupyterhub':
        return grant=={'username':'alice'} and ((args==['whoami'] and body is None) or
                (args==['execute'] and isinstance(body,dict) and set(body)=={'code'} and
                 re.fullmatch(r'print\("field-[a-f0-9]{10}:", [1-9][0-9] \* [1-9][0-9]\)',body['code'])))
    if app=='jellyfin':
        return (set(grant)=={'device'} and re.fullmatch('[0-9a-f]{32}',grant['device']) and body is None and
                (args in (['whoami'],['videos','Field Clock']) or (len(args)==4 and verb=='play'
                 and re.fullmatch('[0-9a-f]{32}',args[1]) and args[2:]==['150','3'])))
    if app=='wikijs' and len(args)>=2 and re.fullmatch(UUID,args[1]):
        if verb=='search':
            return not grant and body is None and len(args)==3 and re.fullmatch('Field guide [a-f0-9]{12}',args[2])
        if verb=='publish' and len(args)==2 and grant=={'publishSite':args[1]} and isinstance(body,dict):
            tag=body['title'].removeprefix('Field guide ')
            return re.fullmatch('[a-f0-9]{12}',tag) and body==dict(path='handbook/field-'+tag,title='Field guide '+tag,
                content='Original instructions '+tag+'.')
    if app=='seafile' and not grant:
        if args==['libraries']:return body is None
        if len(args)>=2 and re.fullmatch(UUID,args[1]):
            if verb=='files':return len(args)==2 and body is None
            if verb=='draft' and len(args)==3 and (m:=re.fullmatch(r'draft-([0-9a-f]{16})\.txt',args[2])):
                return body=={'text':'Private review draft '+m[1]+'\n'}
    return False


def validate(item,lane,app,account='caowner',*,mixed=False):
    if (set(item)!={'args','grant','lane','ca','body','tool'} or item['lane']!=lane or not re.fullmatch(UUID,lane)
            or app not in (*ORIGINS,SEARCH) or (account!='caowner' and (account!='capeer' or app not in PAIRED))
            or type(item['tool']) is not bool or
            (item['tool'] and (app!='mastodon' or item['args']!=['whoami']))):
        raise PermissionError('unbound native request')
    grant=item['grant']
    origin='https://websearch.p0.home.arpa' if app==SEARCH else 'https://'+ORIGINS[app]+'.p0.home.arpa'
    if app=='stalwart':origin='smtps://mail:2465' if item['args']==['send'] else 'imaps://mail:2993'
    if (not isinstance(grant,dict) or grant.get('service')!=app or grant.get('origin')!=origin or
            not re.fullmatch(r'[!-~]{1,16384}',grant.get('token',''))):
        raise PermissionError('wrong application grant')
    args=item['args']
    extra={key:value for key,value in grant.items() if key not in ('service','origin','token')}
    if (not isinstance(args,list) or not 1<=len(args)<=5 or not all(isinstance(a,str) for a in args)
            or not permitted(app,extra,args,item['body'],account,mixed=mixed)):
        raise PermissionError('unexpected native operation')
    if app==SEARCH:
        # Route only the independently reserved service account. The gateway
        # verifies signature, token lifetime and membership, including denials.
        import base64
        _,payload,_=grant['token'].split('.')
        claims=json.loads(base64.urlsafe_b64decode(payload+'==='))
        expected='research' if account=='caowner' else 'parked'
        if (claims['iss']!='https://auth.p0.home.arpa/realms/p0v3' or claims['azp']!='p0-search-'+expected
                or claims['sub']!=item['body']['account']):raise PermissionError('wrong search principal')
    check_ca(item['ca'])
    return grant,args,item['ca']


def check_ca(ca):
    if len(ca)>8192 or not re.fullmatch(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?',ca):
        raise ValueError('expected one public edge CA')
    ssl.PEM_cert_to_DER_cert(ca)


def anchors(text):
    # The one mixed private installation has exactly these five anchors:
    # edge, files, finance, groupware and local mail. Never use system trust
    # as a fallback or allow another application to extend the bundle.
    certs=text.split('-----END CERTIFICATE-----\n')
    if len(certs)!=6 or certs[-1] or len(text)>24576:raise PermissionError('unexpected private trust')
    values=[part+'-----END CERTIFICATE-----\n' for part in certs[:-1]]
    for cert in values:check_ca(cert)
    return values


ISSUED=None
UPSTREAM=False


def identity(lane,account):
    if ISSUED is not None:
        issuer,subject=ISSUED[account]
        return dict(issuer=issuer,sub=subject,lane=lane)
    return dict(issuer='https://issuer.invalid/realms/fixture',sub='disposable-'+account,lane=lane)


def prepare(lane,app):
    # Forced command, before container creation. The fixed public identity
    # matches the two independent seed records checked by static_homes.py.
    uid=os.getuid()
    if (uid!=10000 and (uid!=10001 or app not in (*PAIRED,PRIVATE))) or not re.fullmatch(UUID,lane) or sys.stdin.isatty():raise PermissionError()
    account='caowner' if uid==10000 else 'capeer'
    root=Path('/run/user')/str(uid)/'worklane'/lane
    if root.resolve(strict=True)!=root or root.stat().st_uid!=uid or root.stat().st_mode&0o077:raise PermissionError()
    ca=sys.stdin.buffer.read(24577 if app==PRIVATE else 8193).decode('ascii')
    if app==PRIVATE:anchors(ca)
    else:check_ca(ca)
    ssl.create_default_context(cadata=ca)
    for name,value in [('peer.pem',ca),('identity.json',json.dumps(identity(lane,account)))]:
        with (root/name).open('x',encoding='ascii') as out:out.write(value)


TOOL='''
import {register} from '/opt/p0/workplace.ts';
const tools=new Map(); register({registerTool:t=>tools.set(t.name,t)});
if(tools.size!==63) process.exit(2);
const r=await tools.get('mastodon_whoami').execute('read-account',{});
if(r.isError) process.exit(3);
console.log(JSON.stringify({result:JSON.parse(r.content[0].text)}));
'''


GRANTS=Path('/run/p0-grants')
LINKED_GUARD=False


def linked_matrix(command,data):
    import socket
    launch='''import runpy,socket,sys
sys.path.insert(0,"/opt/p0")
from messaging import linked_parent
fd=int(sys.argv.pop(1));sys.argv.pop(0)
with socket.socket(fileno=fd) as control,linked_parent(control):
    runpy.run_path(sys.argv[0],run_name="__main__")
'''
    if command[:3]!=['/usr/local/bin/p0','--lane','matrix']:raise PermissionError()
    parent,child=socket.socketpair(type=socket.SOCK_SEQPACKET)
    with parent,child:
        argv=['/usr/bin/python3','-IB','-c',launch,str(child.fileno()),*command]
        with sp.Popen(argv,pass_fds=(child.fileno(),),stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL) as proc:
            child.close()
            try:
                challenge=parent.recv(33)
                if len(challenge)!=32:raise RuntimeError('missing Matrix helper')
                parent.sendall(challenge)
                stdout,_=proc.communicate(data)
                return sp.CompletedProcess(command,proc.returncode,stdout)
            except BaseException:
                proc.kill();raise


def invoke(actor,grant,args,body=None,tool=False):
    app=grant['service']
    if app not in (*ORIGINS,SEARCH) or not re.fullmatch('[a-z][a-z0-9-]*',args[0]):raise PermissionError()
    argv=args[1:] if app==SEARCH else args
    GRANTS.mkdir(mode=0o700,exist_ok=True)
    directory=os.open(GRANTS,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(directory)
        if info.st_uid!=os.getuid() or info.st_mode&0o077:raise PermissionError()
        name=app+'.'+args[0]+'.json'
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            with os.fdopen(fd,'w') as stream:
                json.dump(dict(actor=actor,grant=grant,action=args[0],expires=int(time.time())+60),stream)
            data=b'' if body is None else json.dumps(body).encode('ascii')
            command=(['/usr/local/bin/node','--experimental-strip-types','--input-type=module','-e',TOOL]
                     if tool else ['/usr/local/bin/p0','--lane',app,*argv])
            if LINKED_GUARD and app=='matrix':out=linked_matrix(command,data)
            else:out=sp.run(command,input=data,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=175 if app=='jupyterhub' else 145 if app=='matrix' else 32)
        finally:
            os.unlink(name,dir_fd=directory)
    finally:
        os.close(directory)
    if len(out.stdout)>1000000:raise ValueError('native result limit')
    reply=json.loads(out.stdout)
    denial=(set(reply)=={'error','status'} and reply['error']=='denied-or-absent' and
            reply['status'] in (401,403) and args[0] in ('search','state','whoami','accounts','notifications','issue','repository'))
    if app=='forgejo' and args[0]=='head' and reply=={'error':'git-authentication-required'}:denial=True
    if app=='planka' and args[0]=='show' and reply in ({'error':'denied-or-absent','status':n} for n in (401,403,404)):
        denial=True
    if not ((out.returncode==0 and set(reply)=={'result'}) or (out.returncode==1 and denial)):
        raise ValueError('unexpected CLI outcome')
    return reply


def board(actor,grant,args,account):
    me=invoke(actor,grant,['whoami'])
    if me.get('status')==401 and args[0]=='show':return me
    if me['result']['item']['id']!=account:raise PermissionError('wrong board principal')
    if args[0] in ('comment','move'):
        card=invoke(actor,grant,['show',args[1]])['result']
        matches=[m for m in card['included']['cardMemberships'] if m['cardId']==args[1] and m['userId']==account]
        if card['item']['id']!=args[1] or len(matches)!=1:raise PermissionError('not assigned')
    reply=invoke(actor,grant,args)
    if 'error' in reply:return reply
    item=reply['result']['item']
    return {'result':{'item':{k:item[k] for k in ('name','id','userId','listId') if k in item}}}


def matrix(actor,grant,args,body):
    import asyncio
    import hashlib
    import tempfile
    # Only this boot's Matrix helper has these reviewed fixture-only functions.
    commission,verify=globals()['matrix_helpers']()
    if args==['first-device']:
        with tempfile.TemporaryDirectory(prefix='p0-pw-',dir='/run') as site:
            ctx=ssl.create_default_context(cafile='/etc/workplace-peer.pem')
            return {'result':asyncio.run(commission(Path(site),grant,ctx,lane=True,linked_guard=LINKED_GUARD))}
    if args==['read']:
        # Check retained local keys and the original incoming ciphertext before
        # the CLI has a chance to sync, upload keys or request another session.
        digest=hashlib.sha256(body['expected'].encode()).hexdigest()
        info=dict(password=grant['key'],device=grant['device'],peer=grant['peer'],room=body['room'],digest=digest)
        if verify(Path.home()/'.local/share/p0/matrix',dict(expected=info,event=body.pop('cipher')))!=digest:
            raise PermissionError('device continuity')
    return invoke(actor,grant,args,body)


def main(app):
    if os.getuid()!=1000 or sys.stdin.isatty() or not os.statvfs('/').f_flag & os.ST_RDONLY:
        raise PermissionError('lane only')
    raw=sys.stdin.buffer.read(32769)
    if len(raw)>32768:raise ValueError('native request limit')
    item=json.loads(raw)
    actor=json.loads(Path('/etc/workplace-actor/identity.json').read_bytes())
    lane=os.environ['P0_LANE_ID']
    account,=[name for name in ('caowner','capeer') if actor==identity(lane,name)]
    mixed=app==PRIVATE
    if mixed:app=item['grant']['service']
    # Only the explicitly issued integrated helper can route a search from
    # the shared lanes. Validate that request against the scoped search rules.
    search=mixed and app==SEARCH and UPSTREAM and ISSUED is not None
    grant,args,ca=validate(item,lane,app,account,mixed=mixed and not search)
    trust=Path('/etc/workplace-peer.pem').read_text('ascii')
    if mixed:
        index={'seafile':1,'firefly-iii':2,'sogo':3,'stalwart':4}.get(app,0)
        trust=anchors(trust)[index]
    if trust.strip()!=ca.strip():raise PermissionError('wrong trust')
    sys.path.insert(0,str(Path('/usr/local/bin/p0').resolve().parent))
    from lane import display
    if app=='planka':reply=board(actor,grant,args,item['body']['account'])
    elif app==SEARCH:
        reply=invoke(actor,grant,args)
        if 'status' in reply:reply={'status':reply['status']}
        else:
            result=reply['result']
            if account!='caowner' or result['query']!=args[1]:raise PermissionError('unexpected search response')
            reply={'result':dict(query=args[1],unresponsive_engines=result['unresponsive_engines'],
                results=[{k:r[k] for k in ('title','url','content','engines')} for r in result['results']])}
    elif app=='matrix':reply=matrix(actor,grant,args,item['body'])
    else:reply=invoke(actor,grant,args,item['body'],item['tool'])
    print(json.dumps(display(reply,grant),allow_nan=False))


def entry(app):
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--prepare':prepare(sys.argv[2],app)
        elif sys.argv==['-c']:main(app)
        else:raise ValueError('unexpected client invocation')
    except Exception:sys.exit(1)
