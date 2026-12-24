"""Manual ledger operations. Never onboard a user during a returning run."""
from contextlib import contextmanager
import json
import os
import re
import subprocess as sp
import manual_case
from manual_case import token as token
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

EXPENSE='firefly-iii.record-expense'
IMPORT='firefly-iii.import-once'


def require(ok):
    if not ok:raise PermissionError('unverified finance operation')


def query(subjects,sql,**values):
    args=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1','-U','postgres','-d','firefly']
    for i,s in enumerate(subjects):
        require(str(UUID(s))==s);args.extend(['-v','s'+str(i)+'='+s])
    for k,v in values.items():args.extend(['-v',k+'='+v])
    actors=','.join(":'s%d'"%i for i in range(len(subjects)))
    source="BEGIN READ ONLY; SET LOCAL statement_timeout='5s';\n"+sql.replace('@subjects',actors)+';\nROLLBACK;'
    rows=sp.run(args,input=source.encode(),capture_output=True,timeout=12,check=True).stdout
    require(len(rows)<4096)
    return [json.loads(line) for line in rows.splitlines()]


STARTERS="""SELECT json_build_array(u.email,u.id,u.user_group_id,a.id,a.name,w.id,s.id)
FROM public.users u LEFT JOIN public.accounts a ON a.user_id=u.id AND a.user_group_id=u.user_group_id
 AND a.name IN (:'first',:'second') AND a.deleted_at IS NULL
LEFT JOIN public.accounts w ON w.user_id=u.id AND w.user_group_id=u.user_group_id
 AND w.name='Cash wallet' AND w.deleted_at IS NULL
LEFT JOIN public.accounts s ON s.user_id=u.id AND s.user_group_id=u.user_group_id
 AND s.name=a.name || ' savings account' AND s.deleted_at IS NULL
WHERE u.email IN (@subjects) AND u.blocked::text IN ('false','0') ORDER BY u.email LIMIT 4"""

# A positive UI acknowledgement cannot substitute for the signed amounts
# and exact debit/credit pair. Refuse any additional withdrawal by either user.
WITHDRAWALS="""SELECT json_build_array(u.email,j.description,a.name,t.amount::text,
 j.user_group_id=u.user_group_id AND a.user_group_id=u.user_group_id AND a.user_id=u.id,
 t.deleted_at IS NULL AND j.deleted_at IS NULL AND a.deleted_at IS NULL,j.id,t.id)
FROM public.users u JOIN public.transaction_journals j ON j.user_id=u.id
JOIN public.transaction_types typ ON typ.id=j.transaction_type_id
LEFT JOIN public.transactions t ON t.transaction_journal_id=j.id
LEFT JOIN public.accounts a ON a.id=t.account_id
WHERE u.email IN (@subjects) AND typ.type='Withdrawal' ORDER BY j.id,t.amount LIMIT 3"""


class Ledger:
    def __init__(self,key):
        require(key in (EXPENSE,IMPORT));self.KEY=key
        self.importer=key==IMPORT
        self.CAST=({'owner':'importwriter','outsider':'importpeer'} if self.importer else
                   {'owner':'ledgerwriter','outsider':'ledgerpeer','nonmember':'ledgerdenied'})
        self.OP='import-once' if self.importer else 'expense-once'

    def scope(self):
        from fresh import resolve
        raw=c.PLAN.read_bytes()
        row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==self.KEY]
        case,spec=resolve(row,True)
        require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and
                case==('firefly-iii','web-importer' if self.importer else 'web') and spec.suite=='firefly-sso' and
                len(spec.settings)==2 and dict(spec.settings)=={'PW_FINANCE_MODE':'sso','PW_FINANCE_CONTROLS':'1'})
        users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
        subjects=[]
        for role,name in self.CAST.items():
            u,=[u for u in users if u['username']==name]
            require(str(UUID(u['id']))==u['id'] and u['enabled'] is True and u['groups']==([] if role=='nonmember' else ['/users']))
            subjects.append(u['id'])
        require(len(set(subjects))==len(subjects))
        return dict(journey=self.KEY,site=c.site_id(c.SITE,c.PREPARED),planSha256=c.digest(raw),subjects=subjects)

    def empty(self):
        subs=self.scope()['subjects']
        require(query(subs,'SELECT count(*) FROM public.users WHERE email IN (@subjects)')==[0])
        require(not query(subs,STARTERS,first='unused',second='unused') and not query(subs,WITHDRAWALS))

    def bind(self,seed):
        require(isinstance(seed,str) and re.fullmatch('[a-f0-9]{12}',seed))
        record=self.scope();subs=record['subjects']
        labels=['Separate ','Member starter '] if self.importer else ['Starter ','Separate ']
        a,b=[label+seed for label in labels]
        rows=query(subs,STARTERS,first=a,second=b)
        require(len(rows)==2 and all(len(r)==7 for r in rows) and [(r[0],r[4]) for r in rows]==sorted(zip(subs[:2],(a,b))))
        ids=(3,5,6)
        require(all(type(r[i]) is int and r[i]>0 for r in rows for i in (1,2,*ids)) and
                all(rows[0][i]!=rows[1][i] for i in (1,2)) and len({r[i] for r in rows for i in ids})==6)
        pins={r[0]:[str(r[i]) for i in ids] for r in rows}
        accounts=dict(owner=pins[subs[0]],outsider=pins[subs[1]])
        return dict(record,seed=seed,native=[r[1:4] for r in rows],accounts=accounts)

    def observe(self,record):
        require(record==self.bind(record['seed']))
        issuer.verify_subjects(list(self.CAST.values()),record['subjects'],['users' if r!='nonmember' else '' for r in self.CAST])
        return c.digest(c.encode(record))

    def verify(self,record,tag=None):
        from decimal import Decimal
        rows=query(record['subjects'],WITHDRAWALS)
        if tag is None:require(not rows);return
        require(len(rows)==2 and tag!=record['seed'] and re.fullmatch('[a-f0-9]{12}',tag))
        source,note,payee,amount=(('Import wallet ','CSV groceries ','Garden market ','4.56') if self.importer else
                                 ('Household ','Market visit ','Produce stall ','12.34'))
        require(all(len(r)==8 and all(type(n) is int and n>0 for n in r[6:]) for r in rows))
        require(rows[0][6]==rows[1][6] and rows[0][7]!=rows[1][7])
        writer=record['subjects'][int(self.importer)]
        for row,name,sign in zip(rows,(source,payee),(-1,1),strict=True):
            require(row[:3]==[writer,note+tag,name+tag] and Decimal(row[3])==sign*Decimal(amount) and
                    row[4] is True and row[5] is True)

    def enroll(self,record):
        def check():self.observe(record);self.verify(record)
        c.register(c.SITE,c.GRANTS,self.KEY,record,check)

    def admit(self,raw):
        return manual_case.admit(raw,self.KEY,self.CAST,self.OP,reserve=750)

    @contextmanager
    def operation(self,assessment):
        with manual_case.tagged(self.KEY,assessment,self.admit,self.observe,lambda r,_:self.verify(r)) as (raw,record,tag):
            yield raw
            self.verify(record,tag)


LEDGERS={key:Ledger(key) for key in (EXPENSE,IMPORT)}
