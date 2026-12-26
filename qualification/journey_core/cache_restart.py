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
    import provider_guard
    from fresh import RESTARTS
    raw=c.PLAN.read_bytes()
    rows=json.loads(raw,object_pairs_hook=unique)['functional']
    target,=[row for row in rows if row['id']==key]
    roster=sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,'disjoint-operator-actors'],
                           timeout=provider_guard.bound(10),stderr=sp.DEVNULL)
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


def settled_consumers(plan_pin):
    """Read only after the one-shot grant is retired; never restart a consumer."""
    import provider_guard
    raw=c.PLAN.read_bytes()
    if c.digest(raw)!=plan_pin:raise PermissionError('changed readiness contract')
    names=[unit['name']+'.service' for unit in json.loads(raw,object_pairs_hook=unique)['units'] if unit['readiness']]
    if not names or len(set(names))!=len(names) or not all(n.startswith('p0v3-vm-') for n in names):
        raise ValueError('invalid readiness inventory')
    while True:
        snapshot=sp.check_output(['systemctl','show','--no-pager','--all','--property=Id,ActiveState,Job',*names],
                                 timeout=provider_guard.bound(30),stderr=sp.DEVNULL)
        rows={}
        for block in snapshot.decode('ascii').strip().split('\n\n'):
            fields=block.splitlines();row=dict(field.split('=',1) for field in fields)
            if len(fields)!=3 or set(row)!={'Id','ActiveState','Job'} or row['Id'] in rows:
                raise ValueError('ambiguous consumer status')
            job=row['Job'];state=row['ActiveState']
            # A downstream Requires+After unit may still be inactive while
            # its prerequisite runs ExecStartPost. Only a real queued job
            # permits waiting. Never accept even an active unit mid-restart.
            pending=job not in ('','0')
            if pending and (not job.isdecimal() or len(job)>10 or not 0<int(job)<2**32):
                raise ValueError('invalid consumer job')
            if state not in ('active','activating','inactive') or (state=='inactive' and not pending):
                raise RuntimeError('consumer unavailable after cache replacement')
            rows[row['Id']]=state=='active' and not pending
        if rows.keys()!=set(names):raise RuntimeError('missing consumer after cache replacement')
        if all(rows.values()):return
        # systemd is still waiting for ExecStartPost. Polling conveys no
        # watchdog credit. The host and native readiness clocks remain live.
        time.sleep(1)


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
