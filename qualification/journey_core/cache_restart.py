"""One controlled cache replacement on a commissioned, disposable full site."""
import json
import os
from pathlib import Path
import time
import subprocess as sp

import ca_custody as c
import cache_read
from journey_registry import unique

IMAGES=Path('/usr/share/p0/images.tsv')
NETWORKS={'provider.memcached':('memcached-private','sogo-cache'),
          'provider.valkey':('cache-private','cache-data','mastodon-cache','seafile-data')}


def scope(key):
    from fresh import RESTARTS
    raw=c.PLAN.read_bytes()
    rows=json.loads(raw,object_pairs_hook=unique)['functional']
    target,=[row for row in rows if row['id']==key]
    roster=sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,'disjoint-operator-actors'],
                           timeout=10,stderr=sp.DEVNULL)
    if (roster!=b'enrolled' or os.path.lexists('/usr/share/p0/domain.json') or key not in NETWORKS or
            target!=dict(id=key,client='provider',witnesses=RESTARTS[key]) or
            not all(any(row['id']==app and row.get('auth')=='sso' for row in rows)
                    for app in ('seafile.share-revoke','sogo.save-draft'))):
        raise PermissionError('private full cache contract required')
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),
                imagesSha256=c.digest(IMAGES.read_bytes()))


def current(key):
    name=key.split('.')[1]
    return cache_read.private_container(IMAGES,name+'.oci','p0v3-vm-'+name,
                                        {cache_read.NETWORK+n for n in NETWORKS[key]})


def observe(record):
    key=record['journey']
    if scope(key)!=record:raise PermissionError('cache enrollment changed')
    current(key)
    return c.digest(c.encode(record))


def enroll(record):
    c.register(c.SITE,c.GRANTS,record['journey'],record,lambda:observe(record))


def admit(raw,key):
    grant=json.loads(raw,object_pairs_hook=unique)
    now=int(time.time());record=grant['binding']
    if (set(grant)!={'binding','action','boot','container','until'} or record['journey']!=key or
            grant['action']!='replace-once' or grant['boot']!=c.BOOT.read_text().strip() or
            type(grant['until']) is not int or not now+540<grant['until']<=now+900 or
            grant['container']!=current(key)):
        raise PermissionError('missing, spent or expired cache replacement authorization')
    return record


def run(key,assessment):
    import cache_case, valkey_case
    with c.verified_read(c.SITE,c.GRANTS,key,lambda raw:admit(raw,key),observe,assessment=assessment) as raw:
        grant=json.loads(raw);before=grant['container']
        def boundary(cid):
            if cid!=before or current(key)!=before or not grant['until']>int(time.time())+180:
                raise PermissionError('cache replacement window closed')
        operation=cache_case if key=='provider.memcached' else valkey_case
        replacement=operation.exercise(boundary)
        if replacement==before or current(key)!=replacement:
            raise PermissionError('cache replacement not witnessed')
