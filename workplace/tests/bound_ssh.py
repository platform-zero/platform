"""Actual PKCE/MFA proof to the guest's one-use local admission boundary."""
import base64
import json
from pathlib import Path
import re
import subprocess
import time

from admission import authenticate, nonce, NotMember


def link_args(fd, *, board=False, native=False, recovery=False):
    values={'wp-admission-probe':Path(__file__).with_name('admission_link.py').read_bytes(),
            'wp-limits-probe':Path(__file__).with_name('limits_probe.py').read_bytes(),
            'systemd.extra-unit.wp-admission-test.service':b'''[Unit]
Description=Disposable Worklane SSH admission
RequiresMountsFor=/work
After=ssh.service
[Service]
Type=simple
LoadCredential=workplace-ssh-ca:/work/ssh/disposable_ca
LoadCredential=wp-admission-probe
LoadCredential=wp-limits-probe
ExecStart=/usr/bin/python3 -IB %d/wp-admission-probe
StandardOutput=null
''',
            'systemd.unit-dropin.ssh.service':b'[Unit]\nWants=wp-admission-test.service\n'}
    unit='systemd.extra-unit.wp-admission-test.service'
    if recovery:
        if native or board: raise ValueError('recovery is restart-only')
        values['wp-device-reader']=(Path(__file__).resolve().parents[2]/'qualification/integrity/restore_device.py').read_bytes()
        values[unit]=values[unit].replace(b'[Service]\n',b'[Service]\nLoadCredential=wp-device-reader\n')
    if native:
        if not board: raise ValueError('native driver requires the common lane probe')
        values['wp-matrix-signing']=Path(__file__).with_name('matrix_signing.py').read_bytes()
        values[unit]=values[unit].replace(b'[Service]\n',b'[Service]\nLoadCredential=wp-matrix-signing\n')
    if board or recovery:
        values['wp-board-probe']=Path(__file__).with_name('board_link.py').read_bytes()
        values[unit]=values[unit].replace(b'[Service]\n',b'[Service]\nLoadCredential=wp-board-probe\n')
    args=['-chardev',f'socket,id=auth,fd={fd}','-device','virtserialport,chardev=auth,name=net.p0.test-admission']
    for name, value in values.items():
        args += ['-smbios','type=11,value=io.systemd.credential.binary:'+name+'='+base64.b64encode(value).decode()]
    return args


class Access:
    def __init__(self, policy, prove):
        self.policy = policy
        self.prove = prove
        self.accounts = {}
        self.actors = {}
        self.expiry = {}

    def request(self, command, /, **fields):
        self.channel.write(json.dumps([command, fields]).encode()+b'\n')
        limit=1048576 if command=='native-test' else 262144 if command=='search-test' else 8192
        data = self.channel.readline(limit+1)
        if not data.endswith(b'\n') or len(data)>limit:
            raise RuntimeError('lost admission link')
        return json.loads(data)

    def login(self, channel):
        self.channel=channel
        if channel.readline(16)!=b'WP1\n':
            raise RuntimeError('guest admission unavailable')
        self.authorize(('excluded','bob','alice'))
        if self.accounts['alice']==self.accounts['bob']:
            raise RuntimeError('merged two subjects')
        print('Keycloak password + OTP and PKCE: two distinct bindings; nonmember denied',flush=True)

    def issued(self):
        # Wait past the controller's issuance second on both clocks. A loaded
        # guest can lag by more than one tick. Never adjust time or retry grants.
        now=time.time()
        guest=self.request('observe-clock')
        if type(guest) is not int or abs(now-guest)>8:
            raise RuntimeError('guest clock outside diagnostic bound')
        time.sleep(max(1,int(now)+1-guest)+.1)

    def authorize(self, names):
        for name in names:
            key=' '.join(Path(name+'.pub').read_text().split()[:2])
            begin=self.request('begin', key=key)
            bound=nonce(key,begin['challenge'])
            if bound!=begin['nonce']:
                raise RuntimeError('unbound login')
            proof=self.prove(name,bound)
            self.issued()
            grant=self.request('complete', challenge=begin['challenge'],id_token=proof)
            if name=='excluded':
                try:
                    authenticate(self.policy,proof,key,begin['challenge'])
                except NotMember:
                    if grant=={'denied':'NotMember'}:
                        continue
                raise RuntimeError('unexpected nonmember decision: '+str(grant.get('denied','not denied')))
            issuer,sub,expires=authenticate(self.policy,proof,key,begin['challenge'])
            self.expiry[name]=expires
            if (not re.fullmatch('wp[0-9a-f]{16}',grant.get('account','')) or
                    not grant.get('certificate','').startswith('ssh-ed25519-cert-v01@openssh.com ')):
                raise RuntimeError('no bound SSH grant: '+str(grant.get('denied','invalid')))
            if name in self.accounts and (self.accounts[name]!=grant['account'] or self.actors[name]!=(issuer,sub)):
                raise RuntimeError('identity changed across restart')
            self.accounts[name]=grant['account']
            self.actors[name]=(issuer,sub)
            Path(name+'-cert.pub').write_text(grant['certificate'])

    def ensure_time(self,name,seconds):
        if self.expiry[name]-time.time()<seconds:
            self.authorize([name])
            print('fresh bound authentication after long image preparation',flush=True)

    def suspend(self, name, ssh):
        issuer,sub=self.actors[name]
        result=self.request('suspend',issuer=issuer,sub=sub)
        if result!={'suspended':self.accounts[name]}:
            raise RuntimeError('missing suspension acknowledgement')
        denied=subprocess.run(ssh(name,'worklane list'), capture_output=True,timeout=20)
        if self.expiry[name]<=time.time()+2:
            raise RuntimeError('cannot distinguish revocation from expiry')
        if denied.returncode!=255 or b'Permission denied' not in denied.stderr:
            raise RuntimeError('suspended account still admitted')
        print('same certificate denied after suspension',flush=True)
