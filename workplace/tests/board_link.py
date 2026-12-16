"""Disposable controller only: one approved CLI call in a previously admitted lane.

The private test channel carries the grant directly to stdin, never a command line,
site file, shell transcript or Podman environment entry. This is not a production
credential issuer. Integrated operations use a transient, action-bound lane lease.
"""
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID


def target(request):
    if not Path('/work/ssh/disposable_ca').is_file(): raise PermissionError('not a fixture')
    name,lane=request['name'],request['lane']
    if name not in ('research','parked') or str(UUID(lane))!=lane: raise ValueError('wrong lane')
    record=json.loads(Path('/work/actors',lane+'.json').read_bytes())
    if record['lane']!=lane or record['actor']!=request['actor']: raise PermissionError('wrong subject')
    rows=json.loads(Path('/work/accounts.json').read_bytes())
    row,=[r for r in rows if r['enabled'] and record['owner']=={'issuer':r['issuer'],'sub':r['sub']}]
    runner=['/usr/sbin/runuser','-u',row['name'],'--','/usr/bin/env','-i','HOME=/work/home/'+row['name'],
            'USER='+row['name'],'PATH=/usr/bin:/bin','XDG_RUNTIME_DIR=/run/user/'+str(row['uid']),'/usr/bin/podman']
    container='p0-lane-'+name
    def run(cmd,data=None,timeout=32):
        return subprocess.run(runner+cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,cwd='/')
    label=run(['inspect','--type','container','--format','{{index .Config.Labels "net.p0.worklane.uuid"}} {{.Id}}',container])
    if label.returncode: raise RuntimeError('container absent')
    uid,cid=label.stdout.decode().strip().split()
    if uid!=lane or not re.fullmatch('[a-f0-9]{64}',cid): raise PermissionError('container changed')
    return run,cid


def execute(request, *, search=False):
    name,lane=request['name'],request['lane']
    args=request['args']
    patterns={'show':(r'\d+',),'comment':(r'\d+',r'Checked by native client [a-f0-9]{8}'),
              'move':(r'\d+',r'\d+',r'--position',r'65536')}
    if search:
        if args!=['Debian documentation']: raise ValueError('unapproved search')
        patterns={'Debian documentation':()}
    expected=patterns[args[0]]
    if len(args)!=len(expected)+1 or not all(re.fullmatch(p,s) for p,s in zip(expected,args[1:])):
        raise ValueError('unsupported operation')
    grant=dict(service='planka',origin='https://planka.p0.home.arpa',token=request['token'])
    if search:
        # Routing guard against a swapped controller handoff, not a JWT
        # verifier. The gateway independently verifies issuer, signature and ACL.
        import base64
        _,payload,_=grant['token'].split('.')
        claims=json.loads(base64.urlsafe_b64decode(payload+'==='))
        if (claims['iss']!='https://auth.p0.home.arpa/realms/p0v3' or claims['azp']!='p0-search-'+name
                or claims['sub']!=request['account'] or str(UUID(claims['sub']))!=claims['sub']):
            raise PermissionError('search principal mismatch')
        grant.update(service='searxng',origin='https://websearch.p0.home.arpa')
    run,cid=target(request)
    # No interpolation. Check the read-only identity mount independently in each process.
    script='''set -eu
    test "$P0_LANE_ID" = "$1"
    test "$(jq -er .sub /etc/workplace-actor/identity.json)" = "$2"
    shift 2
    export SSL_CERT_FILE=/etc/workplace-peer.pem
    exec /usr/local/bin/p0 "$@" 3<&0 </dev/null'''
    command=['exec','-i',cid,'/bin/sh','-c',script,'test',lane,request['actor']['sub'],grant['service']]
    encoded=json.dumps(grant).encode()
    if search:
        result=run(command+args,encoded)
        response=json.loads(result.stdout)
        if result.returncode==1 and response.get('status') in (401,403): return {'status':response['status']}
        if result.returncode or name!='research': raise PermissionError('unexpected search response')
        body=response['result']
        if body['query']!=args[0]: raise ValueError('wrong query')
        # Do not forward arbitrary application metadata or additional requests.
        return {'result':{'query':body['query'],'unresponsive_engines':body['unresponsive_engines'],
                'results':[{k:r[k] for k in ('title','url','content','engines')} for r in body['results']]}}
    check=run(command+['whoami'],encoded)
    me=json.loads(check.stdout)
    if check.returncode==1 and me.get('status')==401:
        return {'error':'denied-or-absent','status':401}
    if check.returncode or me['result']['item']['id']!=request['account']:
        raise PermissionError('application principal mismatch')
    if args[0] in ('comment','move'):
        # A board editor is not necessarily the assignee. Check via the lane's
        # account, not the owner session, immediately before each single write.
        current=run(command+['show',args[1]],encoded)
        if current.returncode: raise PermissionError('card unavailable')
        card=json.loads(current.stdout)['result']
        members=card['included']['cardMemberships']
        if (card['item']['id']!=args[1] or not isinstance(members,list) or
                sum(m['cardId']==args[1] and m['userId']==request['account'] for m in members)!=1):
            raise PermissionError('missing or ambiguous assignment')
    result=run(command+args,encoded)
    response=json.loads(result.stdout)
    if result.returncode!=int('error' in response): raise RuntimeError('CLI status mismatch')
    if 'error' in response: return {'error':response['error'],'status':response.get('status')}
    item=response['result']['item']
    return {'result':{'item':{k:item[k] for k in ('name','id','userId','listId') if k in item}}}


# Bundled only in a disposable probe, never installed in either image.
ORIGINS={'matrix':'matrix','seafile':'files','sogo':'groupware','jupyterhub':'notebooks','mastodon':'social',
         'homeassistant':'home','donetick':'donetick-native','firefly-iii':'firefly','wikijs':'wiki',
         'jellyfin':'jellyfin','forgejo':'forgejo','grafana':'grafana'}
LANE_CALL='''
import json,os,sys,subprocess,time
from pathlib import Path
item=json.load(sys.stdin)
identity=json.loads(Path('/etc/workplace-actor/identity.json').read_bytes())
if identity!=item['actor'] or identity['lane']!=os.environ['P0_LANE_ID']: raise PermissionError()
root=Path('/run/p0-grants'); root.mkdir(mode=0o700,exist_ok=True)
if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077: raise PermissionError()
service=item['grant']['service']; action=item['args'][0]
path=root/(service+'.'+action+'.json')
out=open(path,'x',opener=lambda p,f:os.open(p,f,0o600))
try:
    with out:
        json.dump(dict(action=action,actor=identity,grant=item['grant'],expires=int(time.time())+60),out)
    data=json.dumps(item['body']).encode() if item['body'] is not None else b''
    if service=='mastodon' and item['args']==['whoami'] and item.get('tool'):
        # Exercise the actual installed TypeScript handler against its own CLI.
        # The caller never obtains a grant and no model is contacted.
        probe="""
        import {register} from '/opt/p0/workplace.ts';
        const tools=new Map(); register({registerTool:t=>tools.set(t.name,t)});
        if(tools.size!==63) process.exit(2);
        const r=await tools.get('mastodon_whoami').execute('read-account',{});
        if(r.isError) process.exit(3);
        console.log(JSON.stringify({result:JSON.parse(r.content[0].text)}));
        """
        rc=subprocess.run(['/usr/local/bin/node','--experimental-strip-types','--input-type=module','-e',probe],
                          stdin=subprocess.DEVNULL).returncode
    else:
        rc=subprocess.run(['/usr/local/bin/p0','--lane',service,*item['args']],input=data).returncode
finally:
    path.unlink()
sys.exit(rc)
'''


def native(request):
    grant=request['grant']; args=request['args']; service=grant['service']
    if service=='stalwart':
        login={'research':'postwriter','parked':'postreader'}[request['name']]
        origin={'send':'smtps://mail:2465','inbox':'imaps://mail:2993'}[args[0]]
        if (grant['username']!=login+'@p0.home.arpa' or grant['origin']!=origin or
                (args[0]=='send' and (login!='postwriter' or request['body']['recipient']!='postreader@p0.home.arpa'))):
            raise PermissionError('wrong mailbox')
    elif request['name']!='research' or grant['origin']!='https://'+ORIGINS[service]+'.p0.home.arpa':
        raise PermissionError('unexpected lane route')
    if not isinstance(args,list) or not 1<=len(args)<=8 or not re.fullmatch('[a-z][a-z0-9-]*',args[0]) or any(
            not isinstance(arg,str) or (arg.startswith('-') and not (service=='stalwart' and arg=='--message-id')) or len(arg)>4096 for arg in args):
        raise ValueError('invalid native arguments')
    run,cid=target(request)
    item=dict(actor=dict(request['actor'],lane=request['lane']),grant=grant,args=args,body=request['body'],
              tool=request.get('tool',False))
    script=LANE_CALL
    if service=='matrix' and args==['first-device']:
        # Initial enrollment only; signing seeds stay on this disposable lane's tmpfs.
        script='import sys; sys.path.insert(0,"/opt/p0")\n'+Path(__file__).with_name('wp-matrix-signing').read_text()+'''
import asyncio, ssl, tempfile
from pathlib import Path
item=json.load(sys.stdin)
if item['actor']!=json.loads(Path('/etc/workplace-actor/identity.json').read_bytes()): raise PermissionError()
try:
    # Only /run is an explicit noexec writable tmpfs in the read-only lane.
    with tempfile.TemporaryDirectory(prefix='p0-pw-',dir='/run') as site:
        ctx=ssl.create_default_context(cafile='/etc/workplace-peer.pem')
        result=asyncio.run(commission(Path(site),item['grant'],ctx,lane=True))
        print(json.dumps({'result':result}))
except Exception as exc:
    import traceback
    lines=[f.lineno for f in traceback.extract_tb(exc.__traceback__) if f.filename=='<string>']
    print(json.dumps({'error':'enrollment-stopped','kind':type(exc).__name__,'lines':lines}))
    sys.exit(1)
'''
    result=run(['exec','-i',cid,'/usr/bin/python3','-IB','-c',script],json.dumps(item).encode(),timeout=180)
    if len(result.stdout)>1000000: raise ValueError('result limit')
    if result.returncode and not result.stdout:
        return {'error':'empty-client-response','exit':result.returncode}
    response=json.loads(result.stdout)
    if result.returncode!=int('error' in response) or not ('error' in response or 'result' in response):
        raise RuntimeError('unexpected CLI status')
    return response
