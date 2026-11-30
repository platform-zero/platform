"""ONLY copied into the source control tree. External ntfy HTTPS I/O double
backed by the adapter's actual staged SQLite files. Never consult lane receipts.
"""
from pathlib import Path
from contextlib import closing
import hashlib
import json
import os
import re
import sqlite3
import sys
import time


def rpc(root,phase,op,d):
    assert phase in ('install','reboot','restore');side='cold' if phase=='restore' else 'source';volume=root/side
    state=json.loads((root/'seal').read_text());topic='webservices-alerts';pub='ntfy-publisher';active=op=='post'
    assert not active or phase=='install'
    with closing(sqlite3.connect((volume/'auth.db').as_uri()+'?mode=ro',uri=True)) as a, closing(sqlite3.connect((volume/'cache.db').as_uri()+'?mode='+('rw' if active else 'ro'),uri=True)) as c:
        def rows():return c.execute('SELECT mid,event,topic,message,time,expires,published FROM messages ORDER BY id').fetchall()
        if op=='rows':return rows()
        if 'password' in d:
            assert phase=='install' and op in ('self','post') and hashlib.sha256(d['password'].encode()).hexdigest()==state['publisher'];who=a.execute('SELECT id,user,role FROM user WHERE user=?',(pub,)).fetchone()
        else:who=a.execute('SELECT u.id,u.user,u.role FROM user u JOIN user_token t ON t.user_id=u.id WHERE t.token=? AND t.expires=0',(d['token'],)).fetchone()
        assert who and who[2]=='user'
        if op=='self':return dict(username=who[1],role=who[2])
        acl=a.execute('SELECT read,write FROM user_access WHERE user_id=? AND topic=?',(who[0],topic)).fetchone()
        if active:
            assert who[1]==pub and acl==(0,1) and not rows() and re.fullmatch(r'Private handover notice \[ntfy-[a-f0-9]{32}\]',d['message'])
            now=int(time.time());cols=c.execute('PRAGMA table_info(messages)');vals={r[1]:0 if 'INT' in r[2] else '' for r in cols};vals.update(id=1,mid='CtRlEvent001',sequence_id='original',time=now,expires=now+604800,topic=topic,event='message',message=d['message'],published=1,user=who[0]);c.execute('INSERT INTO messages('+','.join(vals)+') VALUES('+','.join('?' for _ in vals)+')',list(vals.values()));c.commit()
        else:
            assert op=='poll';
            if not acl or not acl[0]:return None
        r,=rows();return dict(zip(('id','event','topic','message','time','expires'),r[:6]))


if __name__=='__main__':
    try:
        op=sys.argv[1];d=json.load(sys.stdin);print(json.dumps(rpc(Path(os.environ['CONTROL_MODEL']),os.environ['CONTROL_PHASE'],op,d))) # private test pipe, never console
    except Exception:sys.exit('external model refused')
