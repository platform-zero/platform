"""Explicit last-case tag exercise on a private, NIC-free, no-peer installation."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time
from uuid import UUID
import ca_custody as c
import cache_read
import gateway_grants as issuer

KEY='qbittorrent.manage-tags'
CAST={'owner':'transferoperator','outsider':'transferdenied'}
IMAGES=Path('/usr/share/p0/images.tsv')
NETWORKS={'qbittorrent':('transfer-data','transfer-web','qbt-session-native'),
          'qbittorrent-session':('qbt-session-native','qbt-session-web')}


def require(ok):
    if not ok:raise PermissionError('terminal transfer authorization required')


def isolated(sys=Path('/sys')):
    links=sys/'class/net';devices=sys/'bus/virtio/devices'
    require((links/'lo').is_dir() and devices.is_dir() and not os.path.lexists('/dev/vsock'))
    require(not any((p/'device').exists() or p.name=='ca-sfu' for p in links.iterdir()))
    types={int((p/'device').read_text(),0) for p in devices.iterdir()}
    require(types and types.isdisjoint({1,19}))
    units=sp.check_output(['systemctl','list-unit-files','--no-legend','--no-pager','--plain'],text=True,timeout=10,stderr=sp.DEVNULL)
    require(re.search(r'^p0-appliance\.service\s',units,re.M))
    require(not re.search(r'^p0.*(?:qbt|qbittorrent).*peer\.',units,re.M))
    return [cache_read.private_container(IMAGES,name+'.oci','p0v3-vm-'+name,
            {cache_read.NETWORK+n for n in nets}) for name,nets in NETWORKS.items()]


def scope():
    from fresh import resolve
    raw=c.PLAN.read_bytes();row,=[r for r in json.loads(raw,object_pairs_hook=issuer.unique)['functional'] if r['id']==KEY]
    case,spec=resolve(row,True)
    require(case==('qbittorrent','web') and spec.suite=='qbt-terminal' and row['auth']=='sso' and not os.path.lexists('/usr/share/p0/domain.json'))
    for field,value in [('qbt-terminal-case','enrolled'),('qbt-fixture','off'),('qbt-legal','true'),
                        ('qbt-operator',CAST['owner']),('qbt-denied',CAST['outsider'])]:
        require(sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,field],text=True,timeout=10,stderr=sp.DEVNULL)==value)
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=issuer.unique)['users']
    subjects=[]
    for name in CAST.values():
        sub,=[u['id'] for u in users if u['username']==name]
        require(str(UUID(sub))==sub and sub not in subjects);subjects.append(sub)
    # Read only the public issuer mapping, never hand the native secret to CA.
    subject=sp.check_output(['awk','-F=','$1=="P0_QBT_SUBJECT" {print $0}',c.SITE/'inputs/qbittorrent-session.env'],
                             text=True,timeout=5,stderr=sp.DEVNULL)
    require(subject=='P0_QBT_SUBJECT='+subjects[0]+'\n')
    return dict(journey=KEY,site=c.site_id(c.SITE,c.PREPARED),planSha256=c.digest(raw),subjects=subjects,imagesSha256=c.digest(IMAGES.read_bytes()))


def observe(record):
    require(scope()==record)
    issuer.verify_subjects(list(CAST.values()),record['subjects'],['',''])
    return isolated()


def enroll(record):
    c.register(c.SITE,c.GRANTS,KEY,record,lambda:observe(record))


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=issuer.unique);record=grant['binding'];now=int(time.time())
    require(set(grant)=={'binding','boot','until','operation',*CAST} and record['journey']==KEY and
            grant['operation']=='isolated-tags-once' and grant['boot']==c.BOOT.read_text().strip() and
            type(grant['until']) is int and now+600<grant['until']<=now+3600 and
            record['subjects']==[grant[r]['subject'] for r in CAST])
    issuer.verify_credentials(grant,CAST,CAST.values())
    return record


@contextmanager
def operation(assessment):
    def once(raw):
        record=admit(raw);boot=c.BOOT.read_text().strip()
        rows,_=c.read_history(c.SITE/'ca-claims'/(KEY+'.reads'),record,int(time.time()))
        require(not any(row['boot']==boot for row in rows))
        return record
    with c.verified_read(c.SITE,c.GRANTS,KEY,once,observe,assessment=assessment) as raw:
        yield raw
