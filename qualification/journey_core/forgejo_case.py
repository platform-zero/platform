"""Services-only witness for a fresh synthetic Forgejo collaboration."""
import json
from pathlib import Path
import re
import secrets
import subprocess as sp
from uuid import UUID

from journey_registry import unique

SITE=Path('/var/lib/p0')
ROLES=('fjowner','fjcollab','fjvisitor')


def actors(mode):
    if mode=='direct':return ROLES
    if mode!='sso':raise PermissionError('unreviewed Forgejo fixture')
    users=json.loads((SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    subjects=[]
    for role in ROLES:
        user,=[row for row in users if row['username']==role]
        if user['groups']!=['/developers'] or str(UUID(user['id']))!=user['id']:
            raise PermissionError('unexpected Forgejo identity')
        subjects.append(user['id'])
    if len(set(subjects))!=len(ROLES):raise PermissionError('shared Forgejo identity')
    return tuple(subjects)


def check(sql):
    # No credentials, client-supplied SQL, browser output or issue text is
    # exported. The selected synthetic repository must satisfy the whole test.
    cmd=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
         '-v','ON_ERROR_STOP=1','-U','postgres','-d','forgejo']
    query="BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; SET LOCAL search_path=pg_catalog; "+sql+'; ROLLBACK;'
    result=sp.run(cmd,input=query.encode('ascii'),capture_output=True,check=True,timeout=12)
    if result.stdout!=b't\n':raise RuntimeError('Forgejo storage witness mismatch')


def prepare(home,mode):
    identities=actors(mode)
    tag=secrets.token_hex(6)
    check(f"SELECT NOT EXISTS (SELECT 1 FROM public.repository WHERE lower_name='handover-{tag}')")
    with (home/'forgejo-run').open('x',encoding='ascii') as out:out.write(tag)
    return mode,identities,tag


def verify(original,*,native=False):
    mode,identities,tag=original
    if actors(mode)!=identities or not re.fullmatch('[a-f0-9]{12}',tag) or (native and mode!='sso'):
        raise PermissionError('changed Forgejo fixture')
    owner,peer,visitor=identities
    text='Review complete '+tag if native else 'Reviewed the handover '+tag+'.'
    source=''
    if mode=='sso':
        source="""AND u.login_name=u.name AND EXISTS (SELECT 1 FROM public.login_source s
                  WHERE s.id=u.login_source AND s.name='p0' AND s.is_active)"""
    check(f'''WITH people AS (
        SELECT u.id,u.name FROM public."user" u WHERE u.is_active AND NOT u.is_admin
          AND u.name IN ('{owner}','{peer}','{visitor}') {source}
    ), project AS (
        SELECT r.id,r.owner_id FROM public.repository r JOIN people o ON o.id=r.owner_id
        WHERE r.is_private AND o.name='{owner}' AND r.name='handover-{tag}'
    ), review AS (
        SELECT i.id FROM public.issue i JOIN project r ON r.id=i.repo_id
        WHERE i.poster_id=r.owner_id AND i."index"=1 AND NOT i.is_pull AND i.name='Research {tag}'
    ), replies AS (
        SELECT c.poster_id,c.content FROM public."comment" c JOIN review i ON i.id=c.issue_id WHERE c.type=0
    )
    SELECT (SELECT count(*) FROM people)=3 AND (SELECT count(*) FROM project)=1
       AND (SELECT count(*) FROM review)=1 AND (SELECT count(*) FROM replies)=1
       AND (SELECT count(*) FROM public.collaboration a JOIN project r ON r.id=a.repo_id
            JOIN people p ON p.id=a.user_id WHERE p.name='{peer}')=1
       AND NOT EXISTS (SELECT 1 FROM public.collaboration a JOIN project r ON r.id=a.repo_id
            JOIN people v ON v.id=a.user_id WHERE v.name='{visitor}')
       AND EXISTS (SELECT 1 FROM replies c JOIN people p ON p.id=c.poster_id
            WHERE p.name='{peer}' AND c.content='{text}')''')
