"""In-memory five-row native projection, never an appliance DB or user grants.
Execute the worker's SELECTs; adapt only psql bind syntax and PostgreSQL's UUID cast
for SQLite TEXT. Does not verify the pinned product's schema or DB permissions.
"""
import re
import sqlite3


def projection(script, subs, logins, provider, extra=False):
    source=script.read_text(); queries=re.findall(r"<<'SQL'\n(.*?)\nSQL\n",source,re.S)
    assert len(queries)==2 and all(q.startswith('SELECT ') and q.count(';')==1 for q in queries)
    assert 'PGOPTIONS=-cdefault_transaction_read_only=on' in source and '-U postgres' not in source
    db=sqlite3.connect(':memory:')
    try:
        db.executescript('''CREATE TABLE realm(id TEXT,name TEXT); INSERT INTO realm VALUES('r','p0v3');
        CREATE TABLE user_entity(id TEXT,username TEXT,email TEXT,enabled TEXT,email_verified TEXT,realm_id TEXT);
        CREATE TABLE credential(user_id TEXT,type TEXT); CREATE TABLE user_required_action(user_id TEXT);
        CREATE TABLE users(user_id TEXT,username TEXT,can_request_admin TEXT);
        CREATE TABLE upstream_oauth_links(user_id TEXT,subject TEXT,upstream_oauth_provider_id TEXT);''')
        for i,(s,n) in enumerate(zip(subs,logins)):
            db.execute('INSERT INTO user_entity VALUES(?,?,?,?,?,?)',(s,n,n+'@p0.home.arpa','t','t','r'))
            db.executemany('INSERT INTO credential VALUES(?,?)',[(s,k) for k in ('password','otp')]);mid='00000000-0000-4000-8000-'+str(i+4)*12
            if i<2 or extra:db.execute('INSERT INTO users VALUES(?,?,?)',(mid,n,'f'))
            if i<2:db.execute('INSERT INTO upstream_oauth_links VALUES(?,?,?)',(mid,s,provider))
        db.execute('PRAGMA query_only=ON'); out=[]
        for q in queries:
            q=re.sub(r":'([abc])'",r':\1',q.replace('::text',''));out.extend(db.execute(q,dict(zip('abc',subs))))
        return ''.join('\t'.join('' if v is None else str(v) for v in row)+'\n' for row in out).encode('ascii')
    finally:db.close()
