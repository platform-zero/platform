"""Disposable guest-only search registration check. Client secrets never leave Services."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time
import sys
from urllib.parse import urlencode
from uuid import UUID

SITE=Path('/var/lib/p0')
HOST='auth.p0.home.arpa'
REALM='/realms/p0v3'


class Refused(PermissionError):
    pass


def require(condition,phase='registration'):
    if not condition: raise Refused(phase)


class LocalIssuer(http.client.HTTPSConnection):
    def connect(self):
        # The observer already forwards this address to the scoped HTTPS edge.
        target=getattr(self,'edge','10.0.2.15'),getattr(self,'forward',443)
        with socket.create_connection(target,timeout=10) as channel:
            self.sock=self._context.wrap_socket(channel,server_hostname=HOST)


def exchange(client,secret,*,local=False):
    context=ssl.create_default_context(cafile=str(SITE/'inputs/identity-ca.pem'))
    context.load_verify_locations(cafile=str(SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt'))
    connection=LocalIssuer(HOST,context=context,timeout=10)
    if local: connection.edge='127.0.0.1'
    try:
        fields=dict(client_id=client,client_secret=secret,grant_type='client_credentials',scope='profile email groups')
        connection.request('POST',REALM+'/protocol/openid-connect/token',urlencode(fields),
                           {'Content-Type':'application/x-www-form-urlencoded'})
        response=connection.getresponse()
        require(response.status==200 and response.headers.get_content_type()=='application/json','exchange')
        raw=response.read(32769);require(len(raw)<=32768)
        return json.loads(raw)
    finally: connection.close()


def issue(realm,request):
    # Check the TLS issuer response against the separately commissioned identities.
    # This is a receipt check, not authentication: the gateway must verify the JWT.
    result={};subjects=set();secrets=set();configured=[]
    for lane in ('parked','research'):
        key='p0-search-'+lane
        client,=[c for c in realm['clients'] if c['clientId']==key]
        user,=[u for u in realm['users'] if u.get('serviceAccountClientId')==key]
        require(client['serviceAccountsEnabled'] is True and all(client[k] is False for k in
                ('publicClient','standardFlowEnabled','directAccessGrantsEnabled','implicitFlowEnabled','fullScopeAllowed')))
        require(user['enabled'] is True and user['groups']==(['/search-readers'] if lane=='research' else []))
        subject=user['id'];secret=client['secret']
        require(str(UUID(subject))==subject and subject not in subjects)
        require(re.fullmatch('[0-9a-f]{64}',secret) and secret not in secrets)
        subjects.add(subject);secrets.add(secret);configured.append((lane,key,subject,secret))
    for lane,key,subject,secret in configured:
        reply=request(key,secret)
        require(reply['token_type']=='Bearer' and not reply.get('refresh_token') and 60<=reply['expires_in']<=120,'lifetime')
        encoded=reply['access_token'];require(len(encoded)<16384)
        _,payload,_=encoded.split('.')
        claims=json.loads(base64.urlsafe_b64decode(payload+'==='))
        require(claims['iss']=='https://'+HOST+REALM and claims['sub']==subject and claims['azp']==key,'identity')
        require(claims['iat']<=time.time()<claims['exp']<=claims['iat']+120,'expiry')
        aud=claims['aud'];require('p0-search-native' in (aud if isinstance(aud,list) else [aud]),'audience')
        require(claims.get('groups',[])==(['search-readers'] if lane=='research' else []),'membership')
        result[lane]={'sub':subject,'token':encoded}
    return result


def commissioned():
    require(os.geteuid()==0)
    policy=(SITE/'commission.policy').read_bytes()
    require(policy.startswith(b'P0-COMMISSION-SEARCH1\n') or policy==(
        b'P0-COMMISSION-WORKPLACE1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
        b'qbittorrent=not-accepted\nowner-mail=private-delivery\nworkplace=native-clients-v1\nDisposable browser test site.\n'))
    require((Path(os.environ['CREDENTIALS_DIRECTORY'])/'p0-commission-v1').read_bytes()==policy)
    return json.loads((SITE/'inputs/identity-realm.json').read_bytes())


def paired(link,realm,request):
    for operation in (b'I',b'R'):
        require(link.read(1)==operation)
        receipt=json.dumps(issue(realm,request)).encode()+b'\n'
        require(link.write(receipt)==len(receipt))


def main():
    realm=commissioned()
    if sys.argv[1:]==['--paired']:
        # Fixed sequence, no client IDs, secrets, or scope chosen on the wire.
        with open('/dev/virtio-ports/net.p0.search-grants','r+b',buffering=0) as link:
            paired(link,realm,exchange)
    else:
        require(len(sys.argv)==1)
        print(json.dumps(issue(realm,exchange)))


if __name__=='__main__':
    try: main()
    except Exception as error:
        # Never export a response, URL, subject, exception text or traceback.
        phase='validation'
        if isinstance(error,Refused): phase=error.args[0]
        elif isinstance(error,ssl.SSLError): phase='tls'
        elif isinstance(error,OSError): phase='io'
        elif isinstance(error,KeyError): phase='schema'
        raise SystemExit(phase) from None
