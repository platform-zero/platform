"""Disjoint commissioned Jupyter workers. Retire only identified synthetic files."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from uuid import UUID

import ca_custody as c
import cache_read
import gateway_grants as issuer
from journey_registry import unique

HUB='jupyterhub.isolate-workspace'
NOTE='jupyter-notebook.execute-notebook'
CAST={HUB:{'member-a':'alice','member-b':'bob','outsider':'outsider'},
      NOTE:{'member-a':'notelab','outsider':'notevisitor'}}
KEEP=3


def workers(key):return tuple(name for role,name in CAST[key].items() if role!='outsider')


def regular(path,limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_nlink!=1 or st.st_size>limit:
            raise PermissionError('unsafe worker artifact')
        data=stream.read(limit+1)
        if len(data)!=st.st_size or not c.unchanged_file(st,path.lstat()):raise PermissionError('worker file changed')
        return data,[st.st_dev,st.st_ino,st.st_ctime_ns,c.digest(data)]


def directory(path):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=1000:raise PermissionError('expected a private worker directory')
    return st.st_ino


def stopped(key,*,initial=False):
    roots={}
    for worker in workers(key):
        home=c.SITE/'volumes'/worker
        roots[worker]=[directory(home),directory(home/'work')]
        if os.path.lexists(home/'.p0-hub-state.pending'):raise PermissionError('interrupted worker')
        state=home/'.p0-hub-state'
        if (not initial or os.path.lexists(state)) and regular(state,32)[0]!=b'stopped\n':
            raise PermissionError('worker still active')
    return roots


def scope(key):
    from fresh import resolve
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    resolve(row,True)
    if os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso':raise PermissionError('private SSO required')
    names=list(CAST[key].values())
    def field(name):
        return subprocess.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,name],text=True,
                                       timeout=10,stderr=subprocess.DEVNULL)
    if (field('owner-login') in ('',*names) or field('hub-roster')!='enrolled' or
            any(field('hub-'+name)!=name for name in names)):
        raise PermissionError('independent Hub users required')
    settings=json.loads((c.SITE/'inputs/jupyterhub-hub-settings.json').read_bytes(),object_pairs_hook=unique)
    subjects=[settings['hubOidc']['subjects'][name] for name in names]
    if (set(settings['servers'])!={'alice','bob','notelab'} or settings['passwords'] or
            len(set(subjects))!=len(names) or any(str(UUID(s))!=s for s in subjects)):
        raise PermissionError('wrong Hub assignments')
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),subjects=subjects,
                homes=stopped(key,initial=True))


# Read state through the assigned agent, not just its journal. The control key
# stays inside the worker; no redirects, ambient proxy or mutating verbs.
STATE="""import http.client,ssl,sys,pathlib,json
conn=http.client.HTTPSConnection(sys.argv[1],8444,timeout=3,
    context=ssl.create_default_context(cafile='/run/secrets/trust.pem'))
key=pathlib.Path('/run/secrets/control-key').read_text().strip()
conn.request('GET','/state',headers={'Authorization':'Bearer '+key})
r=conn.getresponse()
if r.status!=200 or json.loads(r.read(128))!={'state':'stopped'}:sys.exit(1)
print('stopped')"""


def agents(key):
    live=[]
    for name in workers(key):
        cid=cache_read.private_container(Path('/usr/share/p0/images.tsv'),'jupyter-notebook.oci',
                                         'p0v3-vm-'+name,{cache_read.NETWORK+'hub-data'})
        if cache_read.query('exec',cid,'/opt/conda/bin/python','-IB','-c',STATE,name)!=b'stopped\n':
            raise PermissionError('worker not stopped')
        live.append(cid)
    return live


def observe(record):
    key=record['journey'];names=list(CAST[key].values())
    if record!=scope(key):raise PermissionError('Hub binding changed')
    issuer.verify_subjects(names,record['subjects'],['']*len(names))
    return c.digest(c.encode(record)),agents(key)


def inventory(key):
    files={}
    for worker in workers(key):
        root=c.SITE/'volumes'/worker/'work'
        for entry in root.iterdir():
            if entry.name=='.ipynb_checkpoints':
                directory(entry);paths=entry.iterdir()
            else:paths=(entry,)
            for path in paths:
                if not re.fullmatch(r'(field|second)-[0-9a-f]{12}(-checkpoint)?\.(txt|ipynb)',path.name):
                    raise PermissionError('not a dedicated workspace')
                files[str(path.relative_to(c.SITE/'volumes'))]=regular(path,262144)[1]
    return files


def enroll(record):
    key=record['journey']
    def initial():
        observe(record)
        if inventory(key) or os.path.lexists(c.SITE/'ca-claims'/(key+'.artifacts')):
            raise PermissionError('not an empty commissioned workspace')
    c.register(c.SITE,c.GRANTS,key,record,initial)


def admit(raw,key):
    grant=json.loads(raw,object_pairs_hook=unique);now=int(time.time());cast=CAST[key]
    record=grant['binding']
    if (set(grant)!={'binding','until',*cast} or type(grant['until']) is not int or
            not now+720<grant['until']<=now+86400 or record['journey']!=key or
            record['subjects']!=[grant[r]['subject'] for r in cast]):raise PermissionError('wrong workspace grant')
    issuer.verify_credentials(grant,cast,cast.values())
    return record


def nonce(record,started):return c.digest(c.encode([record['site'],record['journey'],started]))[:12]


def names(key,token):
    if key==NOTE:return {f'notelab/work/field-{token}.ipynb':None}
    return {f'alice/work/field-{token}.txt':f'Field notes {token}',f'bob/work/field-{token}.txt':f'Separate Bob copy {token}',
            f'bob/work/second-{token}.txt':f'Bob notes {token}'}


def verify_notebook(raw,token,checkpoint):
    def text(value):
        if isinstance(value,str):return value
        if not isinstance(value,list) or any(not isinstance(line,str) for line in value):raise ValueError('invalid cell')
        return ''.join(value)
    first,*rest=json.loads(raw,object_pairs_hook=unique)['cells']
    if first['cell_type']!='code':raise ValueError('not code')
    if checkpoint and not text(first['source']):rest.append(first)
    else:
        match=re.fullmatch(r'print\("field-'+token+r':", ([1-9][0-9]) \* ([1-9][0-9])\)',text(first['source']))
        output,=first['outputs']
        if (not match or type(first['execution_count']) is not int or first['execution_count']!=1 or
                output['output_type']!='stream' or output['name']!='stdout' or
                text(output['text'])!=f'field-{token}: {int(match[1])*int(match[2])}\n'):
            raise ValueError('wrong execution or output')
    if any(text(cell['source']) or cell.get('execution_count') is not None or cell.get('outputs') for cell in rest):
        raise ValueError('extra notebook activity')


def verify_files(key,token,files):
    expected=names(key,token)
    if not set(expected)<=files.keys():raise PermissionError('missing worker output')
    for name,identity in files.items():
        path=Path(name);checkpoint=path.parent.name=='.ipynb_checkpoints'
        original=str(path.parent.parent/path.name.replace('-checkpoint.','.',1)) if checkpoint else name
        if original not in expected or (checkpoint and '-checkpoint.' not in name):raise PermissionError('unowned output')
        raw,current=regular(c.SITE/'volumes'/name,262144)
        if current!=identity:raise PermissionError('output changed')
        if key==NOTE:verify_notebook(raw,token,checkpoint)
        elif raw!=expected[original].encode():raise PermissionError('wrong file contents')


@contextmanager
def operation(key,assessment):
    with c.verified_read(c.SITE,c.GRANTS,key,lambda raw:admit(raw,key),observe,assessment=assessment) as raw:
        record=admit(raw,key);claims=c.SITE/'ca-claims'
        rows,_=c.read_history(claims/(key+'.reads'),record,int(time.time()))
        intent=json.loads(c.read_private(claims/(key+'.inflight'),4096,mode=0o600)[0])
        token=nonce(record,intent['started']);manifest=claims/(key+'.artifacts');pending=claims/(key+'.artifacts.pending')
        if intent['assessment']!=assessment or os.path.lexists(pending):raise PermissionError('interrupted worker proof')
        if rows:stopped(key)
        old=inventory(key);groups=[]
        for row in rows[-KEEP:]:
            prior=nonce(record,row['started'])
            part={n:v for n,v in old.items() if prior in Path(n).name}
            verify_files(key,prior,part);groups.append(part)
        if ({k:v for group in groups for k,v in group.items()}!=old or any(token in n for n in old) or
                (not rows and os.path.lexists(manifest))):raise PermissionError('unowned files')
        if rows:
            previous,meta=c.read_private(manifest,16384)
            if previous!=c.encode(dict(last=rows[-1]['intentSha256'],files=old)):raise PermissionError('changed artifact evidence')
        yield c.encode(dict(json.loads(raw),nonce=token))
        agents(key)
        if stopped(key)!=record['homes']:raise PermissionError('worker replacement')
        current=inventory(key)
        if any(current.get(n)!=v for n,v in old.items()):raise PermissionError('older workspace changed')
        verify_files(key,token,{n:v for n,v in current.items() if n not in old})
        retired=groups[0] if len(groups)==KEEP else {}
        keep={n:v for n,v in current.items() if n not in retired}
        c.publish(pending,dict(last=c.digest(c.encode(intent)),files=keep),0o400,limit=16384)
        if rows and not c.unchanged_file(meta,manifest.lstat()):raise PermissionError('manifest changed')
        if not rows and os.path.lexists(manifest):raise PermissionError('unexpected artifact evidence')
        for name,identity in retired.items():
            path=c.SITE/'volumes'/name
            if stopped(key)!=record['homes'] or regular(path,262144)[1]!=identity:raise PermissionError('retirement refused')
            path.unlink();c.sync(path.parent)
        if inventory(key)!=keep:raise PermissionError('workspace cleanup incomplete')
        os.replace(pending,manifest);c.sync(claims)
