"""One commissioned Drafts folder. No message content, flag-setting reads or broad EXPUNGE."""
import re

KEEP=3


def require(condition):
    if not condition:raise PermissionError('unowned or ambiguous draft inventory')


def number(raw):
    require(isinstance(raw,bytes) and re.fullmatch(rb'[1-9][0-9]{0,9}',raw) and int(raw)<2**32)
    return int(raw)


def search(box,*criteria):
    status,rows=box.uid('SEARCH',None,*criteria)
    require(status=='OK' and isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],bytes) and len(rows[0])<90)
    values=[number(raw) for raw in rows[0].split(b' ')] if rows[0] else []
    require(len(values)<=2*(KEEP+1) and len(set(values))==len(values))
    return set(values)


def validate(groups):
    require(type(groups) is list and len(groups)<=KEEP+1)
    seen=set();last=0
    for group in groups:
        require(type(group) is dict and set(group)=={'tag','uid','deleted'})
        tag=group['tag'];uid=group['uid'];deleted=group['deleted']
        require(type(tag) is str and re.fullmatch('[0-9a-f]{12}',tag) and tag not in seen)
        require(type(uid) is int and last<uid<2**32 and type(deleted) is list and len(deleted)<=1)
        if deleted:require(type(deleted[0]) is int and last<deleted[0]<uid)
        seen.add(tag);last=uid


def upload_metadata(box,uid,tag):
    # For the exact UID acknowledged by the multipart save only. BODYSTRUCTURE
    # exposes MIME metadata, not the message, and does not set the Seen flag.
    # The private IMAP transport rejects literals and lines over 4 KiB.
    status,rows=box.uid('FETCH',str(uid),'(UID BODYSTRUCTURE)')
    require(status=='OK' and isinstance(rows,list) and len(rows)==1)
    row=rows[0]
    require(type(row) is bytes and len(row)<=4096)
    key=b'UID '+str(uid).encode()
    match=re.fullmatch(rb'[1-9][0-9]* \((?:'+key+rb' BODYSTRUCTURE (\([ -~]+\))|BODYSTRUCTURE (\([ -~]+\)) '+key+rb')\)',row)
    require(match)
    body=match[1] or match[2]
    # A filename-like description is not an attachment. Parse the bounded,
    # nonliteral IMAP lists and inspect the disposition of actual MIME parts.
    tokens=re.findall(rb'"(?:[^"\\]|\\.)*"|[()]|[0-9]+|NIL| +',body)
    require(b''.join(tokens)==body)
    stack=[[]]
    for item in tokens:
        if item==b'(':
            require(len(stack)<16)
            stack.append([])
        elif item==b')':
            require(len(stack)>1)
            part=stack.pop();stack[-1].append(part)
        elif not item.isspace():stack[-1].append(item)
    require(len(stack)==1 and len(stack[0])==1)
    parts=stack[0][0];names=[]
    for part in parts:
        if not isinstance(part,list):break
        require(part and isinstance(part[0],bytes))
        index=9 if part[0].upper()==b'"TEXT"' else 8
        if len(part)<=index or part[index]==b'NIL':continue
        disposition=part[index]
        require(isinstance(disposition,list) and len(disposition)==2 and isinstance(disposition[0],bytes))
        if disposition[0].upper()!=b'"ATTACHMENT"':continue
        params=disposition[1]
        require(isinstance(params,list) and len(params)%2==0 and all(isinstance(p,bytes) for p in params))
        files=[v for k,v in zip(params[::2],params[1::2]) if k.upper()==b'"FILENAME"']
        require(len(files)==1);names.extend(files)
    require(names==[b'"field-'+tag.encode()+b'.bin"'])


def inspect_folder(box,groups,*,validity=None,new=None,writable=False):
    validate(groups)
    require({'UIDPLUS','UNSELECT'}<=set(box.capabilities) or 'IMAP4REV2' in box.capabilities)
    status,count=box.select('Drafts',readonly=not writable)
    require(status=='OK' and count in ([str(i).encode()] for i in range(2*(KEEP+1)+1)))
    kind,rows=box.response('UIDVALIDITY');require(kind=='UIDVALIDITY' and len(rows)==1)
    epoch=number(rows[0]);require(validity is None or type(validity) is int and epoch==validity)
    live=search(box,'UNDELETED');deleted=search(box,'DELETED');unseen=search(box,'UNSEEN')
    require(live.isdisjoint(deleted) and len(live|deleted)==int(count[0]) and live<=unseen<=live|deleted)
    if new is not None:
        tag,uid,upload=new
        # A multipart save can precede the subject-bearing save. Never infer
        # its ownership from adjacency, the deleted flag, or the count alone.
        require(upload is None or type(upload) is int and 0<upload<=uid)
        prior=[] if upload is None or upload==uid else [upload]
        groups=[*groups,dict(tag=tag,uid=uid,deleted=prior)]
        validate(groups)
    require(live=={g['uid'] for g in groups} and deleted=={u for g in groups for u in g['deleted']})
    for g in groups:
        matches=search(box,'HEADER','Subject','"Field note '+g['tag']+'"')
        require(g['uid'] in matches and matches<={g['uid'],*g['deleted']})
        for uid in g['deleted']:
            if uid not in matches:upload_metadata(box,uid,g['tag'])
    return epoch,groups


def retire(box,validity,groups):
    require(len(groups)==KEEP+1)
    inspect_folder(box,groups,validity=validity,writable=True)
    oldest=groups[0];uid=oldest['uid'];targets={uid,*oldest['deleted']}
    require(box.uid('STORE',str(uid),'+FLAGS.SILENT',r'(\Deleted)')[0]=='OK')
    require(search(box,'DELETED')=={uid}|{u for g in groups for u in g['deleted']})
    require(box.uid('EXPUNGE',','.join(map(str,sorted(targets))))[0]=='OK')
    # UNSELECT rather than CLOSE, which would expunge unrelated deleted mail.
    require(box.unselect()[0]=='OK')
    inspect_folder(box,groups[1:],validity=validity)
    return groups[1:]
