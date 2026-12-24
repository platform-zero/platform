"""One handbook page, no write to the installation's home page."""
from contextlib import contextmanager
import json
import os
import re
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
import manual_case
from journey_registry import unique

KEY='wikijs.publish-revision'
OP='publish-revision-once'
CAST={'member-a':'handbookalice','member-b':'handbookbob','nonmember':'handbookvisitor'}
STRATEGY='926366d4-050c-4e44-a945-31589a860e55'


def require(ok):
    if not ok:raise PermissionError('unverified synthetic handbook')


def query(sql):return manual_case.witness('wikijs',sql)


def scope():
    from fresh import resolve
    raw=c.PLAN.read_bytes();row,=[v for v in json.loads(raw,object_pairs_hook=unique)['functional'] if v['id']==KEY]
    case,spec=resolve(row,True)
    require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and case==('wikijs','web') and spec.suite=='wikijs' and not spec.settings)
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users'];subjects=[]
    for role,name in CAST.items():
        actor,=[u for u in users if u['username']==name]
        require(actor['groups']==([] if role=='nonmember' else ['/users']) and actor['enabled'] is True and str(UUID(actor['id']))==actor['id']);subjects.append(actor['id'])
    require(len(set(subjects))==3)
    wiki,=query("SELECT to_json(id) FROM wiki.sites WHERE hostname='wiki.p0.home.arpa' AND \"isEnabled\" LIMIT 2")
    require(str(UUID(wiki))==wiki)
    rows=query(f"""SELECT json_build_array(name,id,auth->'{STRATEGY}'->>'id',auth->'{STRATEGY}'->>'p0Issuer',
        \"isActive\" AND \"isVerified\" AND NOT \"isSystem\") FROM wiki.users
        WHERE name IN ('handbookalice','handbookbob','handbookvisitor') OR auth ? '{STRATEGY}' ORDER BY name LIMIT 3""")
    require(len(rows)==2);native={}
    for i,(role,user) in enumerate(list(CAST.items())[:2]):
        name,uid,subject,origin,enabled=rows[i]
        require(name==user and str(UUID(uid))==uid and uid not in native.values() and enabled is True and
                origin=='https://auth.p0.home.arpa/realms/p0v3' and subject==subjects[i]);native[role]=uid
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=KEY,planSha256=c.digest(raw),subjects=subjects,native=native,wiki=wiki)


def observe(record):
    require(record==scope());issuer.verify_subjects(list(CAST.values()),record['subjects'],['users','users',''])
    return c.digest(c.encode(record))


def empty():
    require(query("""SELECT json_build_array((SELECT count(*) FROM wiki.pages WHERE path='handbook' OR path LIKE 'handbook/%'),
        (SELECT count(*) FROM wiki.\"pageHistory\" WHERE path='handbook' OR path LIKE 'handbook/%'))""")==[[0,0]])
    require(revisions('000000000000')==[])


def revisions(tag):
    require(re.fullmatch('[a-f0-9]{12}',tag));name='handbook/field-'+tag
    # Never select arbitrary page bodies. Only compare the two operation markers.
    return query(f"""SELECT json_build_array(p.id,p.\"siteId\",p.\"creatorId\",p.\"authorId\",h.\"authorId\",h.action,
        p.path='{name}' AND h.path=p.path AND h.\"siteId\"=p.\"siteId\" AND p.title='Field guide {tag}' AND h.title=p.title
        AND p.\"publishState\"='published' AND btrim(p.content,E' \\r\\n')='Revised instructions {tag}.'
        AND btrim(h.content,E' \\r\\n')=(CASE h.action WHEN 'created' THEN 'Original instructions {tag}.' WHEN 'updated' THEN 'Revised instructions {tag}.' END))
        FROM wiki.pages p JOIN wiki.\"pageHistory\" h ON p.id=h.\"pageId\" WHERE p.path LIKE 'handbook/%' ORDER BY h.\"versionDate\",h.id LIMIT 3""")


def verify(record,tag):
    rows=revisions(tag)
    require(len(rows)==2);page=rows[0][0];require(str(UUID(page))==page)
    a,b=[record['native'][role] for role in ('member-a','member-b')]
    for row,author,action in zip(rows,(a,b),('created','updated'),strict=True):
        require(row[:6]==[page,record['wiki'],a,b,author,action] and len(row)==7 and row[6] is True)
    return page.encode()


def enroll(record):
    def check():observe(record);empty()
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):return manual_case.admit(raw,KEY,CAST,OP)


@contextmanager
def operation(assessment,home,uid):
    from fresh import matches_receipt
    with manual_case.tagged(KEY,assessment,admit,observe,lambda *_:empty()) as (raw,record,tag):
        yield raw
        require(matches_receipt(home/'page.id',verify(record,tag),uid=uid))
