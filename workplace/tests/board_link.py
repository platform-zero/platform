"""Disposable controller only: one approved CLI call in a previously admitted lane.

The private test channel carries the grant directly to stdin, never a command line,
site file, shell transcript or Podman environment entry. This is not a production
credential issuer. Only the throwaway board roster and fixed operations are supported.
"""
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID


def execute(request, *, search=False):
    if not Path('/work/ssh/disposable_ca').is_file(): raise PermissionError('not a fixture')
    name,lane=request['name'],request['lane']
    if name not in ('research','parked') or str(UUID(lane))!=lane: raise ValueError('wrong lane')
    record=json.loads(Path('/work/actors',lane+'.json').read_bytes())
    if record['lane']!=lane or record['actor']!=request['actor']: raise PermissionError('wrong subject')
    rows=json.loads(Path('/work/accounts.json').read_bytes())
    row,=[r for r in rows if r['enabled'] and record['owner']=={'issuer':r['issuer'],'sub':r['sub']}]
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
    runner=['/usr/sbin/runuser','-u',row['name'],'--','/usr/bin/env','-i','HOME=/work/home/'+row['name'],
            'USER='+row['name'],'PATH=/usr/bin:/bin','XDG_RUNTIME_DIR=/run/user/'+str(row['uid']),'/usr/bin/podman']
    container='p0-lane-'+name
    def run(cmd,data=None):
        return subprocess.run(runner+cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=32,cwd='/')
    label=run(['inspect','--type','container','--format','{{index .Config.Labels "net.p0.worklane.uuid"}} {{.Id}}',container])
    if label.returncode: raise RuntimeError('container absent')
    uid,cid=label.stdout.decode().strip().split()
    if uid!=lane or not re.fullmatch('[a-f0-9]{64}',cid): raise PermissionError('container changed')
    # No interpolation. Check the read-only identity mount independently in each process.
    script='''set -eu
    test "$P0_LANE_ID" = "$1"
    test "$(jq -er .sub /etc/workplace-actor/identity.json)" = "$2"
    shift 2
    export SSL_CERT_FILE=/etc/workplace-peer.pem
    exec /usr/local/bin/p0 "$@" 3<&0 </dev/null'''
    command=['exec','-i',cid,'/bin/sh','-c',script,'test',lane,record['actor']['sub'],grant['service']]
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
