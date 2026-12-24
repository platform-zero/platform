"""Common custody for a single tagged, boot-authorized application effect."""
from contextlib import contextmanager
import json
import os
import subprocess as sp
import time
import ca_custody as c
from gateway_grants import verify_credentials
from journey_registry import unique


def witness(database,sql):
    if database not in ('planka','mastodon','wikijs'):raise PermissionError('unknown application database')
    source="BEGIN READ ONLY; SET LOCAL statement_timeout='5s';\n"+sql+';\nROLLBACK;'
    cmd=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1','-U','postgres','-d',database]
    out=sp.run(cmd,input=source.encode(),capture_output=True,timeout=12,check=True).stdout
    if len(out)>=4096:raise PermissionError('oversized application witness')
    return [json.loads(row,object_pairs_hook=unique) for row in out.splitlines()]


def admit(raw,key,cast,operation,*,reserve=600):
    grant=json.loads(raw,object_pairs_hook=unique)
    record=grant['binding'];now=int(time.time())
    if (set(grant)!={'binding','boot','until','operation',*cast} or grant['operation']!=operation or
            grant['boot']!=c.BOOT.read_text().strip() or type(grant['until']) is not int or
            not now+reserve<grant['until']<=now+3600 or record['journey']!=key or
            record['subjects']!=[grant[r]['subject'] for r in cast]):
        raise PermissionError('invalid single-use application authority')
    verify_credentials(grant,cast,cast.values())
    return record


def token(record,event):
    return c.digest(c.encode([record['journey'],record['site'],event['boot'],event['started']]))[:12]


@contextmanager
def tagged(key,assessment,admission,observe,empty):
    claims=c.SITE/'ca-claims'
    def once(raw):
        if os.path.lexists(claims/(key+'.reads')):raise PermissionError('single-use authority spent')
        record=admission(raw)
        empty(record,None)
        return record
    with c.verified_read(c.SITE,c.GRANTS,key,once,observe,assessment=assessment) as raw:
        record=admission(raw)
        event=json.loads(c.read_private(claims/(key+'.inflight'),4096,mode=0o600)[0],object_pairs_hook=unique)
        if event!=c.read_intent(record,event) or event['assessment']!=assessment:
            raise PermissionError('incorrect operation challenge')
        tag=token(record,event)
        if tag==record.get('seed'):raise PermissionError('operation collides with enrollment')
        empty(record,tag)
        admission(raw)
        yield c.encode(dict(json.loads(raw),tag=tag)),record,tag
