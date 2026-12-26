"""One disposable index. Never seed on return or retry a creation."""
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys

PROVIDER = 'provider.opensearch'
CHECKS = ['index-authorization','index-query','restored-index']
INPUT = Path('/var/lib/p0/inputs')


def request(role,method,path,body):
    expected={'admin':201,'node':403,'reader':200}[role]
    try:
        status,reply=exchange(role,method,path,body)
    except Exception as exc:
        reason=('tls' if isinstance(exc,ssl.SSLError) else 'missing' if isinstance(exc,FileNotFoundError)
                else 'timeout' if isinstance(exc,TimeoutError) else 'transport')
        print('P0_CA_INDEX',role,reason,file=sys.stderr,flush=True)
        raise
    if status!=expected:
        reason=str(status) if status in (400,401,403,404,409,429,500,503) else 'unexpected'
        print('P0_CA_INDEX',role,reason,file=sys.stderr,flush=True)
    return status,reply


def exchange(role,method,path,body):
    from provider_guard import bound
    # Same CA, DNS identity and three client roles as the compiled private graph.
    addr = subprocess.check_output(['podman','inspect','--type','container','--format',
        '{{(index .NetworkSettings.Networks "p0v3-vm-net-opensearch-data").IPAddress}}',
        'p0v3-vm-opensearch'],text=True,timeout=bound(10)).strip()
    if ipaddress.IPv4Address(addr) not in ipaddress.IPv4Network('10.0.0.0/8'):
        raise PermissionError('unexpected search network')
    ctx = ssl.create_default_context(cafile=str(INPUT/'opensearch-ca.pem'))
    ctx.load_cert_chain(INPUT/f'opensearch-{role}.pem',INPUT/f'opensearch-{role}-key.pem')
    with socket.create_connection((addr,9200),timeout=bound(15)) as channel:
        conn = http.client.HTTPSConnection('opensearch',9200,context=ctx,timeout=bound(15))
        try:
            conn.sock = ctx.wrap_socket(channel,server_hostname='opensearch')
            conn.request(method,path,json.dumps(body),{'Content-Type':'application/json'})
            response = conn.getresponse()
            raw = response.read(65537)
            if len(raw)>65536: raise ValueError('oversized response')
            return response.status,json.loads(raw)
        finally:
            conn.close()


def exercise(phase,site,send):
    if phase not in ('initial','returning'): raise PermissionError('invalid cut')
    index = 'p0-ca-'+hashlib.sha256(site).hexdigest()[:24]
    prefix = '/'+index
    from provider_guard import procedure
    op=procedure(2,phase)
    created = None
    if phase=='initial':
        created = secrets.token_hex(32)
        with op.step('create'):
            status,reply = send('admin','PUT',prefix+'/_create/one?refresh=true',{'marker':created})
            if status!=201 or reply.get('result')!='created' or reply.get('_id')!='one' or reply.get('_index')!=index:
                raise RuntimeError('unconfirmed index creation')
    query={'query':{'ids':{'values':['one']}},'track_total_hits':True}
    # A health-only principal must be denied the same read, not just a bad URL.
    with op.step('health-denied'):
        status,reply=send('node','POST',prefix+'/_search',query)
        if status!=403 or reply.get('error',{}).get('type')!='security_exception':
            raise RuntimeError('missing index denial')
    with op.step('query'):
        status,reply=send('reader','POST',prefix+'/_search',query)
        if (status!=200 or reply['timed_out'] is not False or reply['_shards']['failed']!=0 or
                reply['hits']['total']!={'value':1,'relation':'eq'}):
            raise RuntimeError('incomplete index query')
        hit,=reply['hits']['hits']
        marker=hit['_source']['marker']
        if (hit['_index']!=index or hit['_id']!='one' or len(marker)!=64 or bytes.fromhex(marker).hex()!=marker or
                (created is not None and marker!=created)):
            raise RuntimeError('unexpected index document')
    op.finish()
    return hashlib.sha256(site+bytes.fromhex(marker)).hexdigest()


def fingerprint(plan,report,phase):
    expected=dict(id=PROVIDER,client='provider',witnesses=CHECKS)
    if (report['planSha256']!=hashlib.sha256(plan).hexdigest() or
            [r for r in json.loads(plan)['functional'] if r['id']==PROVIDER]!=[expected] or
            report['checks'].get('availability.p0v3-vm-opensearch')!='passed'):
        raise PermissionError('wrong search deployment')
    return exercise(phase,Path('/var/lib/p0/site-id').read_bytes(),request)


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from mariadb_restore import controlled
    try:
        print(controlled(sys.argv[1],PROVIDER,fingerprint))
    except Exception as exc:
        reason='admission' if isinstance(exc,PermissionError) else 'witness'
        print('P0_CA_INDEX check',reason,file=sys.stderr,flush=True)
        sys.exit(1)
