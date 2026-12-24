"""Guest-local peer configuration. No host routes, DHCP, DNS changes or listeners."""
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import subprocess

# Only application entrances. Never accept names supplied by container processes.
APPLICATIONS=frozenset('auth keycloak-auth matrix matrix-auth chat social groupware mail planka donetick donetick-native wiki files forgejo notebooks websearch grafana firefly home jellyfin'.split())
DEFAULT={'domain':'p0.home.arpa','services':['auth','websearch','planka'],'internet':None}
# IPv4 only. Include local, shared, link-local, benchmarking, documentation, reserved and multicast.
DENY=tuple(map(IPv4Network,('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
    '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15',
    '198.51.100.0/24','203.0.113.0/24','224.0.0.0/3')))


def require(ok):
    if not ok: raise ValueError('invalid network profile')


def render(profile, *, peer=None):
    require(set(profile)=={'domain','services','internet'})
    domain=profile['domain']; services=profile['services']; wan=profile['internet']
    require(isinstance(domain,str) and len(domain)<=230 and '.' in domain and
            all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in domain.split('.'))
            and re.fullmatch('[a-z]{2,63}',domain.split('.')[-1]))
    require(isinstance(services,list) and 'auth' in services and len(set(services))==len(services)
            and set(services)<=APPLICATIONS)
    options=[f'--add-host={name}.{domain}:10.77.0.1' for name in services if name!='mail']
    if 'mail' in services:
        # Stalwart's private leaf has the single DNS SAN "mail".
        options.append('--add-host=mail:10.77.0.1')
    # A packet arriving on the sibling link cannot use Linux's weak-host
    # routing to enter SSH at the address of the separate access interface.
    inbound=[]
    if peer is not None:
        name,commissioned=peer
        require(re.fullmatch('[a-zA-Z0-9_-]{1,15}',name) and type(commissioned) is bool)
        if commissioned:
            require(wan is None)
            inbound.append(f'  iifname "{name}" ip saddr 10.77.0.1 ip daddr 10.77.0.2 tcp dport 22 ct state new accept')
        inbound.append(f'  iifname "{name}" drop')
    rules=['table inet workplace {', ' chain ingress {', '  type filter hook input priority 0; policy accept;',
           '  ct state established,related accept', *inbound, '  ip daddr 10.77.0.2 drop', '  iifname "wp-out" drop', ' }',
           ' chain egress {','  type filter hook output priority 0; policy accept;',
           '  meta skuid 10000-19999 ip daddr 10.77.0.1 tcp dport 443 accept']
    if 'mail' in services:
        rules.append('  meta skuid 10000-19999 ip daddr 10.77.0.1 tcp dport { 2465, 2993 } accept')
    if wan is not None:
        require(set(wan)=={'resolver','infrastructure'} and isinstance(wan['resolver'],str))
        dns=IPv4Address(wan['resolver'])
        extra=wan['infrastructure']
        require(isinstance(extra,list) and 1<=len(extra)<=128 and all(isinstance(s,str) for s in extra))
        deny=DENY+tuple(IPv4Network(s) for s in extra)
        require(dns.is_global and not any(dns in network for network in deny))
        options.append('--dns='+str(dns))
        # Deny by actual destination, even when DNS resolves to local infrastructure.
        rules.extend('  meta skuid 10000-19999 ip daddr '+str(network)+' drop' for network in deny)
        rules.extend(['  meta skuid 10000-19999 oifname "wp-out" meta nfproto ipv4 meta l4proto { tcp, udp } accept'])
    rules.extend(['  meta skuid 10000-19999 drop',' }','}'])
    return '\n'.join(rules)+'\n','\n'.join(options)+'\n'


def configure():
    root=Path('/work/peer'); path=root/'network.json'
    require(os.geteuid()==0 and os.path.ismount('/work') and os.path.ismount('/run'))
    if path.is_symlink(): raise ValueError('unexpected profile link')
    if path.exists():
        st=path.stat(); require(path.is_file() and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=8192)
        profile=json.loads(path.read_bytes())
    else: profile=DEFAULT
    peers=[d.name for d in Path('/sys/class/net').iterdir() if (d/'address').read_text().strip()=='52:54:00:50:00:02']
    require(len(peers)<=1)
    commissioned=os.path.lexists(root/'assurance.json')
    require(not commissioned or (peers and profile['internet'] is None))
    rules,options=render(profile,peer=(peers[0],commissioned) if peers else None)
    subprocess.run(['/usr/sbin/nft','-f','-'],input=rules,text=True,check=True)
    if profile['internet'] is not None:
        # Dedicated operator-supplied point-to-point uplink only. No guest forwarding.
        nic,=[d for d in Path('/sys/class/net').iterdir() if (d/'address').read_text().strip()=='52:54:00:50:00:04']
        def ip(*args): subprocess.run(['/usr/sbin/ip',*args],check=True)
        if nic.name!='wp-out': ip('link','set',nic.name,'name','wp-out')
        ip('address','add','10.78.0.2/30','dev','wp-out')
        ip('link','set','wp-out','up')
        ip('route','add','default','via','10.78.0.1','dev','wp-out')
    dest=Path('/run/workplace/network.args')
    dest.write_text(options);dest.chmod(0o444)


if __name__=='__main__': configure()
