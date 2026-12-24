"""One boot-bound ERP customer, with an independent native database witness."""
from contextlib import contextmanager
import json
import os
import subprocess as sp
import manual_case
from manual_case import token as token
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

KEY='erpnext.create-customer'
CAST={'owner':'deskwriter','outsider':'deskvisitor'}
OP='customer-once'


def require(ok):
    if not ok:raise PermissionError('unverified private Desk customer')


def scope():
    from fresh import resolve
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==KEY]
    case,spec=resolve(row,True)
    require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and
            case==('erpnext','web') and spec.suite=='erpnext-sso' and spec.settings==(('ERP_SUITE','erpnext-sso'),))
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    links=json.loads((c.SITE/'volumes/erp-config/p0-desk-links.json').read_bytes(),object_pairs_hook=unique)
    require(links['issuer']=='https://auth.p0.home.arpa/realms/p0v3' and len(links['users'])==3)
    subjects=[];created=[]
    for name in CAST.values():
        user,=[u for u in users if u['username']==name]
        sub=user['id'];link=links['users'][sub]
        require(str(UUID(sub))==sub and user['groups']==['/erp-web'] and user['enabled'] is True and
                link['name']==name+'@p0.home.arpa' and isinstance(link['creation'],str) and link['creation'])
        subjects.append(sub);created.append(link['creation'])
    require(len(set(subjects))==2)
    return dict(journey=KEY,site=c.site_id(c.SITE,c.PREPARED),planSha256=c.digest(raw),subjects=subjects,created=created)


# The backend uses its own runtime TLS identity. Only a boolean leaves it;
# no administrative password, Customer inventory or rows reach the client.
PROBE='''import json,sys,pymysql
from pathlib import Path
p=json.loads(Path('/home/frappe/frappe-bench/sites/erp.private.invalid/site_config.json').read_bytes())
assert p['db_name']=='p0_erp'
with pymysql.connect(host='mariadb',user='p0_erp',password=p['db_password'],database='p0_erp',
 ssl={'ca':'/run/secrets/mariadb-ca.pem','check_hostname':True},connect_timeout=5,read_timeout=6) as db:
 with db.cursor() as cur:
  cur.execute('START TRANSACTION READ ONLY')
  cur.execute("SELECT name,customer_name,customer_type,owner,docstatus FROM `tabCustomer` WHERE owner IN ('deskwriter@p0.home.arpa','deskvisitor@p0.home.arpa') OR customer_name=%s LIMIT 2",(sys.argv[1],))
  rows=cur.fetchall()
  if sys.argv[2]=='before':assert not rows
  else:
   row,=rows
   assert row[0] and row[1:]==(sys.argv[1],'Company','deskwriter@p0.home.arpa',0)
  db.rollback()
print('verified')'''


def inventory(name='',*,saved=False):
    cmd=['podman','exec','-i','--user','1000','p0v3-vm-backend','/home/frappe/frappe-bench/env/bin/python','-IB','-',name,'after' if saved else 'before']
    require(sp.run(cmd,input=PROBE.encode(),capture_output=True,timeout=18,check=True).stdout==b'verified\n')


def observe(record):
    require(scope()==record)
    issuer.verify_subjects(list(CAST.values()),record['subjects'],['erp-web']*2)
    return c.digest(c.encode(record))


def enroll(record):
    def check():observe(record);inventory()
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):
    return manual_case.admit(raw,KEY,CAST,OP)


@contextmanager
def operation(assessment):
    def empty(_,tag):inventory('Workshop client '+tag if tag else '')
    with manual_case.tagged(KEY,assessment,admit,observe,empty) as (raw,_,tag):
        yield raw
        inventory('Workshop client '+tag,saved=True)
