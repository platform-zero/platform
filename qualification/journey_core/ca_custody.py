"""Bounded root-only CA handoffs and durable single-use records inside Services."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from uuid import UUID, uuid4

SITE = Path('/var/lib/p0')
PREPARED = Path('/run/p0-ca-site')
PLAN = Path('/usr/share/p0/assurance.json')
GRANTS = Path('/run/p0-ca-grants')
BOOT = Path('/proc/sys/kernel/random/boot_id')
READ_WINDOW = 168
READ_LIMIT = 64*1024


def directory(path):
    meta = path.lstat()
    if meta.st_uid or meta.st_mode!=stat.S_IFDIR|0o700:
        raise PermissionError('untrusted assurance directory')


def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_grant(path):
    return read_private(path,4096)


def unchanged_file(before,after,*,relinked=False):
    # Linking a held grant or renaming a receipt changes ctime, never mtime.
    # All other witnesses must stay untouched, even for identical rewrites.
    return (os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns and
            (relinked or before.st_ctime_ns==after.st_ctime_ns))


def read_private(path,limit,*,mode=0o400):
    if mode not in (0o400,0o600):raise ValueError('unexpected record mode')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        meta=os.fstat(stream.fileno())
        if meta.st_uid or meta.st_mode!=stat.S_IFREG|mode or meta.st_nlink!=1 or not 0<meta.st_size<=limit:
            raise PermissionError('untrusted assurance handoff')
        raw=stream.read(limit+1)
        current=path.lstat()
        if (len(raw)!=meta.st_size or not unchanged_file(meta,current) or
                (meta.st_mode,meta.st_uid,meta.st_nlink,meta.st_size)!=(current.st_mode,current.st_uid,current.st_nlink,current.st_size)):
            raise PermissionError('handoff changed')
    return raw,meta


def site_id(root,prepared):
    site,_=read_grant(root/'site-id')
    if site!=read_grant(prepared)[0] or not site.endswith(b'\n') or str(UUID(site[:-1].decode('ascii'))).encode()+b'\n'!=site:
        raise PermissionError('unprepared assurance site')
    return site[:-1].decode('ascii')


def encode(data):
    return json.dumps(data,sort_keys=True).encode()+b'\n'


def publish(path,data,mode,*,limit=4096):
    # No replace or repair. A short write consumes this path, not the authority
    # to retry. A partial record cannot match a complete binding.
    raw=encode(data)
    if len(raw)>limit:
        raise ValueError('oversized assurance record')
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode),'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        original=os.fstat(stream.fileno())
    sync(path.parent)
    sync(path.parent.parent)
    return original


def check_intent(path,original,record):
    raw,meta=read_private(path,4096,mode=0o600)
    if not unchanged_file(original,meta) or raw!=encode(record):
        raise PermissionError('interruption fence changed')


def consume(path,hold,original):
    os.link(path,hold,follow_symlinks=False)
    if not os.path.samestat(original,hold.lstat()):
        raise PermissionError('grant replaced during admission')
    path.unlink()


def register(root,grants,key,record,check):
    # The producer has independently validated this credential-free binding.
    # Never allow a grant to create, replace or repair its own enrollment.
    claims=root/'ca-claims'
    claims.mkdir(mode=0o700,exist_ok=True)
    directory(claims)
    pin=claims/(key+'.actors')
    if any(os.path.lexists(p) for p in (pin,claims/(key+'.inflight'),claims/(key+'.reads'),claims/(key+'.reads.pending'),
                                      grants/(key+'.inflight'),grants/(key+'.json'))):
        raise PermissionError('occupied commission or unreconciled authentication')
    check()
    publish(pin,record,0o400)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_intent(binding,row):
    return dict(binding,started=row['started'],boot=row['boot'],assessment=row['assessment'])


def validate_reads(binding,rows,now):
    # Only completed operations tied to this exact original enrollment may
    # rotate. No credential, grant digest or browser state belongs in history.
    previous=0;seen=set()
    if not isinstance(rows,list) or not 1<=len(rows)<=READ_WINDOW:
        raise PermissionError('invalid read window')
    fields={'started','completed','boot','assessment','intentSha256'}
    for row in rows:
        if (not isinstance(row,dict) or set(row) not in (fields,fields|{'reconciled'}) or
                any(type(row[k]) is not int or row[k]<=0 for k in ('started','completed','reconciled') if k in row) or
                not previous<=row['started']<=row['completed']<=row.get('reconciled',now)<=now or
                any(str(UUID(row[k]))!=row[k] or UUID(row[k]).version!=4 for k in ('boot','assessment')) or
                row['assessment'] in seen or row['intentSha256']!=digest(encode(read_intent(binding,row)))):
            raise PermissionError('untrusted read association')
        seen.add(row['assessment'])
        previous=row.get('reconciled',row['completed'])


def read_history(path,binding,now):
    if os.path.lexists(path.with_suffix('.reads.pending')):raise PermissionError('interrupted read publication')
    if not os.path.lexists(path):return [],None
    raw,meta=read_private(path,READ_LIMIT)
    data=json.loads(raw)
    if raw!=encode(dict(actorsSha256=digest(encode(binding)),completions=data['completions'])):
        raise PermissionError('different enrollment or noncanonical read record')
    validate_reads(binding,data['completions'],now)
    return data['completions'],meta


def save_reads(path,binding,previous,rows,now,check):
    prior_rows,prior=previous
    validate_reads(binding,rows,now)
    pending=path.with_suffix('.reads.pending')
    data=dict(actorsSha256=digest(encode(binding)),completions=rows)
    written=publish(pending,data,0o400,limit=READ_LIMIT)
    check()
    if prior is None:
        if os.path.lexists(path):raise PermissionError('new competing receipt')
    else:
        old,meta=read_private(path,READ_LIMIT)
        if not unchanged_file(prior,meta) or old!=encode(dict(actorsSha256=data['actorsSha256'],completions=prior_rows)):
            raise PermissionError('changed previous read receipt')
    raw,meta=read_private(pending,READ_LIMIT)
    if not unchanged_file(written,meta) or raw!=encode(data):raise PermissionError('changed read publication')
    os.replace(pending,path)
    sync(path.parent)
    observed,meta=read_history(path,binding,now)
    if observed!=rows or not unchanged_file(written,meta,relinked=True):raise PermissionError('lost read receipt')
    check()
    return meta


def clear_publications(claims,key,*,publishing=False):
    # A writer may only own its own pending reads file. lstat also catches
    # dangling links and propagates permission errors rather than overlooking them.
    suffixes=('.enrolling','.pending','.artifacts.pending')
    if not publishing:suffixes+=('.reads.pending',)
    for suffix in suffixes:
        try:(claims/(key+suffix)).lstat()
        except FileNotFoundError:continue
        raise PermissionError('incomplete enrollment or publication')


def finish_read(key,approval,observe):
    # Offline operator decision, not a retry. Require withdrawal of all volatile
    # credentials first. Neither missing results nor pending files are repairable here.
    claims=SITE/'ca-claims';directory(claims)
    pin=claims/(key+'.actors');claim=claims/(key+'.inflight');history=claims/(key+'.reads')
    raw,identity=read_grant(pin);binding=json.loads(raw)
    intent,fence=read_private(claim,4096,mode=0o600)
    now=int(time.time());rows,prior=read_history(history,binding,now)
    if (not rows or rows[-1].get('reconciled',0)>=now or encode(binding)!=raw or binding['journey']!=key or
            intent!=encode(read_intent(binding,rows[-1])) or not isinstance(approval,dict) or
            type(approval.get('until')) is not int or not now<approval['until']<=now+300):
        raise PermissionError('no approved committed read')
    def check(*,publishing=False):
        clear_publications(claims,key,publishing=publishing)
        current,meta=read_grant(pin)
        expected=dict(operation='finish-committed-read',journey=key,site=site_id(SITE,PREPARED),
                      planSha256=digest(PLAN.read_bytes()),boot=BOOT.read_text().strip(),until=approval['until'],
                      intentSha256=digest(intent),receiptSha256=receipt)
        if (not unchanged_file(identity,meta) or current!=raw or approval!=expected or
                binding['site']!=expected['site'] or binding['planSha256']!=expected['planSha256'] or
                any(os.path.lexists(GRANTS/(key+s)) for s in ('.inflight','.json')) or
                not now<=int(time.time())<approval['until']):
            raise PermissionError('read finalization changed or unauthorized')
        check_intent(claim,fence,json.loads(intent))
    receipt=digest(encode(dict(actorsSha256=digest(raw),completions=rows)))
    check()
    observe(binding)
    check()
    updated=[*rows[:-1],dict(rows[-1],reconciled=now)]
    save_reads(history,binding,(rows,prior),updated,now,lambda:check(publishing=True))
    check()
    claim.unlink();sync(claims)


@contextmanager
def verified_read(root,grants,key,admission,observe,*,assessment=None):
    # admission returns only the pin projection; observe checks live actor and
    # resource identity against it. The same fence protects both private direct
    # and gateway logins. A thrown exception must never re-enable a grant.
    directory(grants)
    claims=root/'ca-claims'
    directory(claims)
    path,hold=(grants/(key+suffix) for suffix in ('.json','.inflight'))
    claim=claims/hold.name
    clear_publications(claims,key)
    if os.path.lexists(hold) or os.path.lexists(claim):
        raise PermissionError('unresolved previous authentication')
    raw,original=read_grant(path)
    started=int(time.time())
    record=admission(raw)
    registered=claims/(key+'.actors')
    pin,identity=read_grant(registered)
    if pin!=encode(record):
        raise PermissionError('grant differs from the original commission')
    def unchanged(*,restored=False):
        check_intent(claim,fence,intent)
        latest,current=read_grant(registered)
        if pin!=latest or not unchanged_file(identity,current):
            raise PermissionError('commission changed during login')
        active,absent=(path,hold) if restored else (hold,path)
        returned,meta=read_grant(active)
        if (os.path.lexists(absent) or not unchanged_file(original,meta,relinked=True) or
                not unchanged_file(held,meta,relinked=restored) or raw!=returned):
            raise PermissionError('in-flight grant changed')
    history=claims/(key+'.reads')
    rows,prior=read_history(history,record,started)
    # The installed coordinator supplies a fresh, non-secret challenge. It
    # must never come from a grant or be handed to the application client.
    if assessment is None:assessment=str(uuid4())
    if (not isinstance(assessment,str) or str(UUID(assessment))!=assessment or UUID(assessment).version!=4 or
            any(row['assessment']==assessment for row in rows)):
        raise PermissionError('invalid or reused assessment')
    witness=observe(record)
    event=dict(started=started,boot=BOOT.read_text().strip(),assessment=assessment)
    intent=read_intent(record,event)
    fence=publish(claim,intent,0o600)
    consume(path,hold,original)
    held=hold.lstat()
    # The live preflight can take seconds. Check the held bytes, original
    # pin and remaining admission window *before* any credential is released.
    unchanged()
    before,meta=read_history(history,record,started)
    if before!=rows or (prior is not None and not unchanged_file(prior,meta)):
        raise PermissionError('read history changed during preflight')
    clear_publications(claims,key)
    if admission(raw)!=record or int(time.time())<started:
        raise PermissionError('grant or clock changed during preflight')
    yield raw
    clear_publications(claims,key)
    if observe(record)!=witness:
        raise PermissionError('read subject changed during login')
    unchanged()
    # Both admission functions have already rejected duplicate keys and
    # non-integral deadlines. Never restore a late or clock-ambiguous grant.
    completed=int(time.time());until=json.loads(raw)['until']
    def committed(*,restored=False):
        unchanged(restored=restored)
        if not started<=completed<=int(time.time())<until:
            raise PermissionError('authorization elapsed during login')
    committed()
    event.update(completed=completed,intentSha256=digest(encode(intent)))
    updated=[*rows[-(READ_WINDOW-1):],event]
    written=save_reads(history,record,(rows,prior),updated,completed,committed)
    os.link(hold,path,follow_symlinks=False)
    # Do not unlink a substituted hold or release a durable fence just
    # because the volatile grant pathname was recreated successfully.
    for candidate in (hold,path):
        link=candidate.lstat()
        if link.st_nlink!=2 or not os.path.samestat(original,link):
            raise PermissionError('grant changed during restoration')
    hold.unlink()
    final,meta=read_history(history,record,completed)
    if final!=updated or not unchanged_file(written,meta):
        raise PermissionError('read publication changed during restoration')
    committed(restored=True)
    clear_publications(claims,key)
    claim.unlink()
    sync(claims)
