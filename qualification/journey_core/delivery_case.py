"""Single-use local submission between the two dedicated delivery mailboxes."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import ca_custody as c
import draft_case as draft
import gateway_grants as issuer
import manual_case
from draft_inventory import synthetic_mailbox
from draft_window import number,search

KEY='mailserver.local-delivery'
CAST={'owner':'sogosender','reader':'sogoreceiver','outsider':'sogoother','nonmember':'sogopostdenied'}
OP='local-delivery-once'
FOLDERS={'sender':'Sent','receiver':'INBOX'}


def require(ok):
    if not ok:raise PermissionError('unverified private delivery')


def folder(box,role,tag=None,*,initial=False):
    status,count=box.select(FOLDERS[role],readonly=True)
    if initial and role=='sender' and tag is None and status=='NO':
        # Sent may still be absent after first login. A failed EXAMINE alone
        # cannot distinguish an absent folder from an inaccessible one.
        code,listing=box.list('""','Sent')
        require(code=='OK' and listing==[None]);return None,None
    require(status=='OK' and count==([b'0'] if tag is None else [b'1']))
    kind,rows=box.response('UIDVALIDITY');require(kind=='UIDVALIDITY' and len(rows)==1)
    epoch=number(rows[0]);require(not search(box,'DELETED'))
    live=search(box,'UNDELETED')
    if tag is None:
        require(not live);return epoch,None
    require(re.fullmatch('[a-f0-9]{12}',tag) and len(live)==1)
    require(live==search(box,'HEADER','Subject','"Local delivery ca00'+tag+'"'))
    return epoch,next(iter(live))


def inventory(tag=None,*,initial=False):
    return [synthetic_mailbox(role,lambda box:folder(box,role,tag,initial=initial)) for role in FOLDERS]


def scope():
    return draft.shared_scope(KEY,CAST,'mailserver','localmail-sso')


def sender_epoch():
    def epoch(box):
        require(box.select('INBOX',readonly=True)[0]=='OK')
        kind,rows=box.response('UIDVALIDITY');require(kind=='UIDVALIDITY' and len(rows)==1)
        return number(rows[0])
    return synthetic_mailbox('sender',epoch)


def bind():
    return dict(scope(),senderEpoch=sender_epoch(),epochs=[epoch for epoch,_ in inventory(initial=True)])


def commissioned(before,after):
    expected=list(before['epochs'])
    if expected[0] is None:expected[0]=after['epochs'][0]
    require(after==dict(before,epochs=expected) and len(expected)==2 and
            all(type(n) is int and 0<n<2**32 for n in expected if n is not None) and expected[1] is not None)


def delivered(record,rows):
    epochs=[epoch for epoch,_ in rows]
    require(len(epochs)==2 and all(type(n) is int and 0<n<2**32 for n in epochs))
    commissioned(record,dict(record,epochs=epochs))


def observe(record):
    require(record==dict(scope(),senderEpoch=sender_epoch(),epochs=record['epochs']))
    commissioned(record,record)
    for i in (0,2):issuer.verify_subjects(list(CAST.values())[i:i+2],record['subjects'][i:i+2],['',''])
    return c.digest(c.encode(record))


def enroll(record):
    def check():observe(record);require(record==bind())
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):return manual_case.admit(raw,KEY,CAST,OP)


def envelope():
    from installed import address
    require(not os.environ.get('SSLKEYLOGFILE'))
    script=Path(__file__).resolve().parents[1]/'journeys/mailserver/envelope.py'
    with tempfile.TemporaryDirectory(dir='/run') as tmp:
        path=Path(tmp)/'envelope-actor'
        sp.run(['/usr/libexec/p0/owner-access','post-writer',path],capture_output=True,timeout=10,check=True)
        result=sp.run([sys.executable,'-IB',script,str(address(True)),c.SITE/'inputs/mail-ca.pem',path,'--disjoint'],
                      capture_output=True,timeout=45,check=True).stdout
    require(re.fullmatch(rb'local=250 relay=5[0-9]{2}\n',result));return result


@contextmanager
def operation(assessment,home,uid):
    from fresh import matches_receipt
    def empty(record,_):require(record==bind())
    with manual_case.tagged(KEY,assessment,admit,observe,empty) as (raw,record,tag):
        result=envelope();require(admit(c.read_grant(c.GRANTS/(KEY+'.inflight'))[0])==record)
        with (home/'envelope-result').open('xb') as output:output.write(result)
        yield raw
        rows=inventory(tag);delivered(record,rows)
        expected=':'.join(str(value) for _,value in rows).encode('ascii')
        require(matches_receipt(home/'mail.uids',expected,uid=uid))
