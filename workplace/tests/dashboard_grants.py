"""Guest-only direct fixture. No administrator or browser credential leaves the guest."""
from base64 import b64encode
import http.client
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time


class Refused(Exception):
    def __init__(self,code,status):
        self.code=code
        self.status=status

SITE=Path('/var/lib/p0')


def require(check):
    if not check: raise ValueError('dashboard setup refused')


def address():
    template='{{.State.Running}} {{.Image}} {{with index .NetworkSettings.Networks "p0v3-vm-net-grafana-web"}}{{.IPAddress}}{{end}}'
    result=subprocess.run(['/usr/bin/podman','--remote=false','inspect','--type','container','--format',template,
                           'p0v3-vm-grafana'],check=True,capture_output=True,timeout=8,text=True)
    state,image,ip=result.stdout.split()
    require(state=='true' and image.removeprefix('sha256:')=='3b3c2137b369800528bd8085ff938dc16c7f7e1966c005bdc67e6cfa09a1ba2f')
    require(ip_address(ip) in ip_network('10.0.0.0/8'))
    return ip


def create(call):
    name='review-'+secrets.token_hex(6)
    service=call('POST','/api/serviceaccounts',{'name':name,'role':'Editor','isDisabled':False})
    uid=service['id']
    require(type(uid) is int and uid>0 and service['role']=='Editor' and service['name']==name)
    require(re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',service['uid']))
    prefix=f'/api/serviceaccounts/{uid}/tokens'
    def issue(label):
        receipt=call('POST',prefix,{'name':label,'secondsToLive':600})
        require(type(receipt['id']) is int and receipt['id']>0 and re.fullmatch('glsa_[A-Za-z0-9_-]{20,256}',receipt['key']))
        # The disposable site already has a provisioned VM-load dashboard.
        dashboard=call('GET','/api/dashboards/uid/p0-vm-load',bearer=receipt['key'])
        require(dashboard['dashboard']['uid']=='p0-vm-load')
        return receipt
    retired=issue('first')
    active=issue('replacement')
    require(retired['key']!=active['key'] and retired['id']!=active['id'])
    call('DELETE',prefix+'/'+str(retired['id']))
    return dict(name=name,login=service['login'],id=uid,uid=service['uid'],retired=retired['key'],active=active['key'])


def main():
    policy=(SITE/'commission.policy').read_bytes()
    require(os.geteuid()==0 and (policy.startswith(b'P0-COMMISSION-GRAFANANATIVE1\n') or policy==(
        b'P0-COMMISSION-WORKPLACE1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
        b'qbittorrent=not-accepted\nowner-mail=private-delivery\nworkplace=native-clients-v1\nDisposable browser test site.\n')))
    require((Path(os.environ['CREDENTIALS_DIRECTORY'])/'p0-commission-v1').read_bytes()==policy)
    require('dashboard_token' in (SITE/'inputs/caddy.json').read_text())
    env=dict(line.split('=',1) for line in (SITE/'inputs/grafana-runtime.env').read_text().splitlines() if line)
    user=env['GF_SECURITY_ADMIN_USER'];password=env['GF_SECURITY_ADMIN_PASSWORD']
    require(user=='p0v3_private_operator' and re.fullmatch('[a-f0-9]{64}',password))
    admin='Basic '+b64encode((user+':'+password).encode()).decode()
    host=address()
    def call(method,path,body=None,*,bearer=None):
        require(address()==host)
        conn=http.client.HTTPConnection(host,3000,timeout=8)
        try:
            headers={'Authorization':'Bearer '+bearer if bearer else admin,'Content-Type':'application/json'}
            conn.request(method,path,body=json.dumps(body).encode() if body else None,headers=headers)
            response=conn.getresponse()
            if response.status not in (200,201):
                raise Refused({'GET':21,'POST':22,'DELETE':23}[method],response.status)
            data=response.read(65537);require(len(data)<=65536)
            return json.loads(data)
        finally: conn.close()
    # The HTTP health endpoint and local users can precede dashboard provisioning.
    # Wait for the named read-only resource before any service-account mutation.
    for attempt in range(20):
        try:
            existing=call('GET','/api/dashboards/uid/p0-vm-load')
            require(existing['dashboard']['uid']=='p0-vm-load')
            break
        except Refused as refusal:
            if refusal.status!=404 or attempt==19: raise
            time.sleep(1)
    # No retry after any uncertain write; even the initial attempt is single-use.
    with (SITE/'grafana-personal/service.intent').open('xb') as marker:
        marker.write(b'disposable-v1\n');marker.flush();os.fsync(marker.fileno())
    print(json.dumps(create(call)))


if __name__=='__main__':
    try: main()
    except Refused as failure: raise SystemExit(failure.code) from None
    except subprocess.SubprocessError: raise SystemExit(24) from None
    except OSError: raise SystemExit(25) from None
    except Exception: raise SystemExit(26) from None
