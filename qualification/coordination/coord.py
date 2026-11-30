#!/usr/bin/env python3
"""Local four-lane board. No credentials, free-text agent messages or guest data in the board."""
import argparse, contextlib, fcntl, json, os, re, sqlite3, subprocess as sp, sys, time
from pathlib import Path

LANES = ('wikijs','seafile','jellyfin','ntfy')
ROOT = Path(os.environ.get('P0_PW_BOARD', Path.home()/'.local/state/p0-pw-supervisor'))
HERE = Path(__file__).resolve().parent
NOW = lambda: int(time.time())
SCHEMA = '''CREATE TABLE flags(k TEXT PRIMARY KEY,v TEXT NOT NULL);
CREATE TABLE lanes(name TEXT PRIMARY KEY,state TEXT NOT NULL,rev TEXT NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE queue(id INTEGER PRIMARY KEY, lane TEXT NOT NULL, rev TEXT NOT NULL, image TEXT NOT NULL, sha TEXT NOT NULL, after INTEGER NOT NULL,state TEXT NOT NULL);
CREATE UNIQUE INDEX one_waiting ON queue(lane) WHERE state IN ('queued','running');
CREATE UNIQUE INDEX one_running ON queue(state) WHERE state='running';
CREATE TABLE events(id INTEGER PRIMARY KEY,token TEXT UNIQUE NOT NULL,sent INTEGER NOT NULL DEFAULT 0,acked INTEGER NOT NULL DEFAULT 0);'''

def need(x,reason):
    if not x: raise ValueError(reason)

def call(args,**kw):return sp.check_output(args,stderr=sp.DEVNULL,text=True,timeout=12,**kw).strip()
def config():return json.loads((ROOT/'host.json').read_bytes())
def db():
    need(ROOT.resolve()==ROOT and ROOT.stat().st_uid==os.getuid() and ROOT.stat().st_mode&0o777==0o700,'private board required')
    conn=sqlite3.connect(f'file:{ROOT}/board.db?mode=rw',uri=True,timeout=10);conn.row_factory=sqlite3.Row;return conn

def init():
    ROOT.mkdir(mode=0o700,exist_ok=False);conn=sqlite3.connect(ROOT/'board.db');conn.executescript(SCHEMA)
    with conn:
        conn.execute("insert into flags values('paused','1')")
        conn.executemany('insert into lanes values(?,?,?,?)',[(n,'working','',NOW()) for n in LANES])
    conn.close()

def flag(c):return c.execute("select v from flags where k='paused'").fetchone()[0]=='1'
def event(c,token):c.execute('insert or ignore into events(token) values(?)',(token,))
def lane(c,n):return c.execute('select * from lanes where name=?',(n,)).fetchone()
def setlane(c,n,state,rev):c.execute('update lanes set state=?,rev=?,updated=? where name=?',(state,rev,NOW(),n))
def change(c,n,state,rev):
    old=lane(c,n);need(old and old['state'] not in ('testing','queued','qualified','review-needed','uncertain'),'lane frozen')
    if old['state']==state and old['rev']==rev:return
    setlane(c,n,state,rev);event(c,f'{n}:{state}:{rev}:{time.time_ns()}')

def add(c,n,rev,image,sha,now):
    need(not flag(c) and lane(c,n)['state'] in ('ready','stopped') and not c.execute("select 1 from queue where state='uncertain'").fetchone(),'not eligible')
    need(re.fullmatch('[0-9a-f]{40}',rev) and re.fullmatch('[0-9a-f]{64}',sha),'invalid pins')
    count=c.execute("select count(*) from queue where lane=? and state='stopped'",(n,)).fetchone()[0]
    previous=c.execute('select max(after) from queue where lane=?',(n,)).fetchone()[0] or 0
    after=max(now, previous+min(3600,60*2**min(6,count-1)) if count else 0)
    c.execute("insert into queue(lane,rev,image,sha,after,state) values(?,?,?,?,?,'queued')",(n,rev,image,sha,after));setlane(c,n,'queued',rev)

def claim(c,now):
    c.execute('begin immediate')
    if flag(c) or c.execute("select 1 from queue where state in ('running','uncertain')").fetchone():return None
    q=c.execute("select * from queue where state='queued' and after<=? order by id limit 1",(now,)).fetchone()
    if q:
        c.execute("update queue set state='running' where id=?",(q['id'],));setlane(c,q['lane'],'testing',q['rev'])
    return q

def finish(c,q,state):
    need(state in ('review-needed','stopped','uncertain'),'bad outcome');updated=c.execute("update queue set state=?,after=? where id=? and state='running'",(state,NOW(),q['id']));need(updated.rowcount==1,'lost slot')
    setlane(c,q['lane'],state,q['rev']);event(c,f"attempt:{q['id']}:{q['lane']}:{state}")

def herd(cfg,*a):return json.loads(call([cfg['herdr'],*a],env=dict(os.environ,HERDR_SOCKET_PATH=cfg['socket'])))['result']
def pi_start(pid):return Path(f'/proc/{int(pid)}/stat').read_text().rsplit(')',1)[1].split()[19]
def occupant(cfg,b):
    a=herd(cfg,'agent','get',b['pane'])['agent'];need(a.get('agent')=='pi' and a['terminal_id']==b['terminal'],'different agent')
    info=herd(cfg,'pane','process-info','--pane',b['pane'])['process_info'];need(any(p['pid']==b['pid'] for p in info['foreground_processes']) and pi_start(b['pid'])==b['start'],'changed session');return a['agent_status']

def poke(unit='p0-pw-watch.service'):
    sp.run(['systemctl','--user','start','--no-block',unit],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=8)

@contextlib.contextmanager
def lock(name):
    with (ROOT/name).open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);yield

def tick(c,cfg):
    if flag(c):return
    with lock('watch.lock'):
        mgr=cfg['coordinator']
        # Never type into a shell, a replacement Pi, or an agent waiting for approval.
        coord_status=occupant(cfg,mgr)
        for row in c.execute('select * from lanes where state="working"'):
            if NOW()-row['updated']<240 or row['name'] not in cfg['workers']:continue
            try: s=occupant(cfg,cfg['workers'][row['name']])
            except (ValueError,OSError,sp.SubprocessError,KeyError):s='missing'
            if s in ('done','idle','blocked','missing'):event(c,f"{row['name']}:needs-check:{row['updated']}")
        active=c.execute("select * from queue where state='running'").fetchone()
        if active:
            unit=sp.run(['systemctl','--user','is-active','--quiet','p0-pw-case.service']).returncode
            if unit:event(c,f"attempt:{active['id']}:reconcile")
            elif NOW()-lane(c,active['lane'])['updated']>7*3600:event(c,f"attempt:{active['id']}:over-window")
        elif not c.execute("select 1 from queue where state='uncertain'").fetchone() and c.execute("select 1 from queue where state='queued' and after<=?",(NOW(),)).fetchone():poke('p0-pw-case.service')
        c.commit()
        if coord_status not in ('idle','done'):return
        c.execute('begin immediate');ids=[str(r[0]) for r in c.execute('select id from events where acked=0 and sent=0 order by id limit 40')]
        if not ids or flag(c):c.rollback();return
        # Reserve before delivery. A crash/ambiguous Herdr ACK never duplicates input.
        c.executemany('update events set sent=1 where id=?',[(i,) for i in ids]);c.commit()
        msg='Qualification board events '+','.join(ids)+'. Read qualification/coordination/README.md and run coord.py status. Reconcile, act on, then ack these event IDs. Do not replay any attempt.'
        herd(cfg,'agent','prompt',mgr['pane'],msg)

def main():
    os.umask(0o077);p=argparse.ArgumentParser();sub=p.add_subparsers(dest='op',required=True)
    for n in ('init','status','pause','resume','tick'):sub.add_parser(n)
    a=sub.add_parser('report');a.add_argument('lane',choices=LANES);a.add_argument('state',choices=('ready','blocked','shared'))
    a=sub.add_parser('working');a.add_argument('lane',choices=LANES)
    a=sub.add_parser('enqueue');a.add_argument('lane',choices=LANES);a.add_argument('rev');a.add_argument('image',type=Path);a.add_argument('sha')
    a=sub.add_parser('ack');a.add_argument('ids',nargs='+',type=int)
    a=sub.add_parser('review');a.add_argument('id',type=int)
    a=p.parse_args();op=a.op
    if op=='init':init();return
    c=db()
    if op=='status':
        print('PAUSED' if flag(c) else 'ACTIVE');
        for sql in ['select name,state,rev from lanes','select id,lane,state,rev from queue order by id desc limit 10','select id,token,sent from events where acked=0 order by id']:
            for r in c.execute(sql):print(*r,sep='\t')
        return
    if op=='tick':tick(c,config());return
    if op=='review':
        from run_case import review
        review(c,config(),a.id);return
    with c:
        c.execute('begin immediate')
        if op in ('pause','resume'):c.execute("update flags set v=? where k='paused'",('1' if op=='pause' else '0',))
        elif op=='ack':c.executemany('update events set acked=1 where id=?',[(i,) for i in a.ids])
        elif op=='report':
            checkout=Path(config()['workers'][a.lane]['tree']);need(Path(call(['git','rev-parse','--show-toplevel']))==checkout,'wrong worker checkout');rev=call(['git','rev-parse','HEAD']);need(a.state!='ready' or not call(['git','status','--porcelain']),'commit first');change(c,a.lane,a.state,rev)
        elif op=='working':need(lane(c,a.lane)['state'] not in ('testing','queued','qualified','review-needed','uncertain'),'lane frozen');setlane(c,a.lane,'working',lane(c,a.lane)['rev'])
        elif op=='enqueue':
            repo=config()['repo'];need(a.image.is_absolute() and a.image.resolve(strict=True)==a.image and a.image.is_file() and not a.image.stat().st_mode&0o222,'read-only image required');call(['git','-C',repo,'merge-base','--is-ancestor',a.rev,'origin/feature/p0-debian13-slice']);add(c,a.lane,a.rev,str(a.image),a.sha,NOW())
    if op not in ('pause','ack','working'):poke()

if __name__=='__main__':
    try:main()
    except (OSError,sqlite3.Error,KeyError,ValueError,sp.SubprocessError) as e:
        sys.exit(str(e) if type(e)==ValueError else 'coordination action refused; inspect board state')
