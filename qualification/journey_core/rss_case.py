"""Exercise disabled RSS using only disposable loopback credentials and data."""
import os
import shutil
import time

import ca_custody as custody
from journey_registry import unique
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2]/'graph/components/mastodon-rss-publisher/r1'
KEY = PROVIDER = 'provider.mastodon-rss-publisher'
CONTRACT = dict(id=PROVIDER,client='provider',witnesses=['publication-disabled','publication-gate',
                'deduplication','checkpoint-recovery','uncertain-send-reconciliation'])
NAME = 'p0v3-vm-mastodon-rss-publisher'


def disabled(image):
    import provider_guard as guard
    config = json.loads(Path('/var/lib/p0/inputs/mastodon-rss-config.json').read_bytes())
    if config.get('mode')!='disabled' or config.get('feeds')!=[]:
        raise PermissionError('expected disabled RSS deployment')
    description = subprocess.check_output(['podman','inspect','--type','container','--format',
        '{{.Id}} {{.Image}} {{.State.Running}} {{json .Config.Cmd}}',NAME],text=True,timeout=guard.bound(15))
    cid,actual,state,cmd = description.split(' ',3)
    if (not re.fullmatch('[a-f0-9]{64}',cid) or actual!=image or state!='true' or
            json.loads(cmd)!=['-I','/usr/local/libexec/p0-rss/publisher.py','serve-disabled']):
        raise PermissionError('wrong RSS process')
    subprocess.run(['podman','exec',cid,'/usr/local/bin/python3','-I','/usr/local/libexec/p0-rss/publisher.py','health'],
                   capture_output=True,timeout=guard.bound(20),check=True)
    return cid


def images():
    lines = Path('/usr/share/p0/images.tsv').read_text().splitlines()
    def pin(name):
        value, = [line.split('\t')[1] for line in lines if line.startswith(name+'.oci\t')]
        if not re.fullmatch('[a-f0-9]{64}',value): raise ValueError('invalid RSS input')
        return value
    return pin('mastodon-rss-publisher'),pin('postgres-timescale')


def scope():
    raw=custody.PLAN.read_bytes()
    plan=json.loads(raw,object_pairs_hook=unique)
    if (os.path.lexists('/usr/share/p0/domain.json') or plan['schema']!=1 or
            [row for row in plan['functional'] if row['id']==KEY]!=[CONTRACT]):
        raise PermissionError('not the disabled private publisher contract')
    image,pg=images()
    setup=Path('/usr/share/p0/site-templates/rss-db-setup.sql').read_bytes()
    return dict(site=custody.site_id(custody.SITE,custody.PREPARED),journey=KEY,
                planSha256=custody.digest(raw),publisher=image,postgres=pg,setupSha256=custody.digest(setup))


def observe(record):
    if record!=scope() or any(custody.SITE.glob('.ca-rss-*')):
        raise PermissionError('changed publisher binding or unresolved exercise')
    return disabled(record['publisher'])


def enroll(record):
    custody.register(custody.SITE,custody.GRANTS,KEY,record,lambda:observe(record))


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique)
    now=int(time.time())
    if (not isinstance(grant,dict) or set(grant)!={'binding','until'} or
            type(grant['until']) is not int or not now+600<grant['until']<=now+86400 or
            grant['binding']!=scope()):
        raise PermissionError('wrong RSS rehearsal grant')
    return grant['binding']


def run(assessment):
    with custody.verified_read(custody.SITE,custody.GRANTS,KEY,admit,observe,assessment=assessment) as raw:
        binding=admit(raw)
        fence=custody.SITE/'ca-claims'/(KEY+'.inflight')
        intent,_=custody.read_private(fence,4096,mode=0o600)
        if json.loads(intent)['assessment']!=assessment:
            raise PermissionError('unbound rehearsal')
        exercise(binding,custody.digest(intent))


def exercise(binding=None,fence=None):
    image,pg = images()
    if binding is not None and (binding!=scope() or not fence):
        raise PermissionError('changed RSS inputs')
    import provider_guard as guard
    op=guard.procedure(3)
    before=op.once('disabled',disabled,image)
    guard.publish(3,1)
    # Failed/uncertain installed operations retain the private directory and
    # fence for inspection. Never delete an older generation by prefix.
    site=Path(tempfile.mkdtemp(dir=custody.SITE,prefix='.ca-rss-'))
    original=site.lstat()
    command=['/bin/bash',SOURCE/'smoke-guest.sh','--ca-fixture',site,image,pg]
    if binding is not None:command.append(fence)
    op.once('fixture',subprocess.run,command,capture_output=True,timeout=guard.bound(420),check=True)
    with op.step('readback'):
        proof=(site/'proof/rss.log').read_bytes().splitlines()
        expected=b'PASS: real TLS client / fixture API, 48-identity readback, closed gate, durable intent, direct-only, lost-ACK fence'
        if (proof.count(expected)!=1 or disabled(image)!=before or not os.path.samestat(original,site.lstat())):
            raise RuntimeError('publisher exercise not witnessed')
    guard.publish(3,3)
    op.once('cleanup',shutil.rmtree,site)
    op.finish()
