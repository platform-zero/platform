"""The commissioned web writer's Drafts folder only. No submission or mailbox secret handoff."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import time
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'journeys/sogo'))
try:
    from draft_inventory import writer
    from draft_window import inspect_folder,number,require,retire,search,validate,KEEP
finally:
    sys.path.pop(0)

KEY='sogo.save-draft'
CAST={'owner':'sogowriter','outsider':'sogoguest','nonmember':'sogodraftdenied'}


def scope():
    return shared_scope(KEY,CAST,'sogo','sogo-sso')


def shared_scope(key,cast,product,suite):
    from fresh import resolve
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    case,spec=resolve(row,True)
    require(case==(product,'web') and spec.suite==suite and not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso')
    source=c.SITE/'inputs'
    roster=json.loads((source/'identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    fields=(source/'sogo-session.env').read_text().splitlines()
    require([v for v in fields if v.startswith('P0_SOGO_PROFILE=')]==['P0_SOGO_PROFILE=shared-site'])
    subjects=[]
    for role,name in cast.items():
        subject,=[u['id'] for u in roster if u['username']==name and u['enabled'] is True and u['groups']==[]]
        require(str(UUID(subject))==subject and subject not in subjects)
        prefix='P0_SOGO_'+name[4:].upper()+'_SUB='
        require([v for v in fields if v.startswith(prefix)]==([] if role=='nonmember' else [prefix+subject]))
        subjects.append(subject)
    require(all(sum(s.endswith('_SUB='+sub) for s in fields)==int(role!='nonmember') for role,sub in zip(cast,subjects,strict=True)))
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),subjects=subjects)


def empty():
    return writer(lambda box:inspect_folder(box,[]))[0]


def initial(epoch,tag,uid,upload):
    _,groups=writer(lambda box:inspect_folder(box,[],validity=epoch,new=(tag,uid,upload)))
    return dict(scope(),epoch=epoch,seed=groups[0])


def observe(record):
    require(record==dict(scope(),epoch=record['epoch'],seed=record['seed']))
    validate([record['seed']]);issuer.verify_subjects(list(CAST.values()),record['subjects'],['']*3)
    return c.digest(c.encode(record))


def enroll(record):
    def check():
        observe(record)
        writer(lambda box:inspect_folder(box,[record['seed']],validity=record['epoch']))
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):
    g=json.loads(raw,object_pairs_hook=unique);record=g['binding'];now=int(time.time())
    require(set(g)=={'binding','until',*CAST} and type(g['until']) is int and now+600<g['until']<=now+86400)
    require(record['journey']==KEY and [g[role]['subject'] for role in CAST]==record['subjects'])
    issuer.verify_credentials(g,CAST,CAST.values())
    return record


def token(record,row):
    return c.digest(c.encode([record['site'],KEY,row['boot'],row['started']]))[:12]


@contextmanager
def operation(assessment,home,client_uid):
    with c.verified_read(c.SITE,c.GRANTS,KEY,admit,observe,assessment=assessment) as raw:
        record=admit(raw);claims=c.SITE/'ca-claims';epoch=record['epoch']
        rows,_=c.read_history(claims/(KEY+'.reads'),record,int(time.time()))
        intent=json.loads(c.read_private(claims/(KEY+'.inflight'),4096,mode=0o600)[0]);tag=token(record,intent)
        manifest=claims/(KEY+'.artifacts');pending=claims/(KEY+'.artifacts.pending')
        require(intent['assessment']==assessment and not os.path.lexists(pending))
        groups=[record['seed']]
        if rows:
            previous,meta=c.read_grant(manifest);groups=json.loads(previous,object_pairs_hook=unique)['drafts']
            require(previous==c.encode(dict(last=rows[-1]['intentSha256'],drafts=groups)))
            validate(groups)
            require([g['tag'] for g in groups]==([record['seed']['tag']]+[token(record,r) for r in rows])[-KEEP:])
            if len(rows)<KEEP:require(groups[0]==record['seed'])
        else:require(not os.path.lexists(manifest))
        require(all(g['tag']!=tag for g in groups))
        writer(lambda box:inspect_folder(box,groups,validity=epoch))
        yield c.encode(dict(json.loads(raw),tag=tag,count=len(groups)+1))
        from fresh import matches_receipt
        def verify(box):
            # Re-open read-only before searching. Never accept a browser-supplied UID alone.
            require(box.select('Drafts',readonly=True)[0]=='OK')
            uid,=search(box,'UNDELETED','HEADER','Subject','"Field note '+tag+'"')
            require(matches_receipt(home/'draft.uid',str(uid).encode(),uid=client_uid))
            # The upload UID is a separate, stock multipart-save response.
            # Match the client receipt against the sole new deleted UID, if any.
            extra=search(box,'DELETED')-{n for g in groups for n in g['deleted']}
            require(len(extra)<=1)
            upload=next(iter(extra),None)
            proof=home/'draft.upload'
            if not matches_receipt(proof,str(upload if extra else uid).encode(),uid=client_uid):
                require(not extra and matches_receipt(proof,b'none',uid=client_uid))
            return inspect_folder(box,groups,validity=epoch,new=(tag,uid,upload))[1]
        current=writer(verify);keep=current[-KEEP:]
        c.publish(pending,dict(last=c.digest(c.encode(intent)),drafts=keep),0o400)
        if rows:require(c.unchanged_file(meta,manifest.lstat()))
        else:require(not os.path.lexists(manifest))
        if len(current)>KEEP:
            require(admit(raw)==record and c.read_grant(c.GRANTS/(KEY+'.inflight'))[0]==raw)
            require(writer(lambda box:retire(box,epoch,current))==keep)
        os.replace(pending,manifest);c.sync(claims)
