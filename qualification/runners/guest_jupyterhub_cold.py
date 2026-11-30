"""Read-only post-fsck observation of the cycle's *selected* partitionless target.
No mount, guest RPC, arbitrary debugfs command, credential or database export.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import sqlite3
import stat
import subprocess
import tempfile
import uuid

PHASES = ('install', 'reboot', 'restore')
ROLES = ('alice', 'bob', 'outsider')
CODE = 'print(sum(range(11)))'
NAME = r'p0v3-[0-9a-f]{24}\.ipynb'
HEX = r'[0-9a-f]{64}'
UID = r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'


def need(ok):
    if not ok:
        raise ValueError('Hub target observation refused')


def sha(raw): return hashlib.sha256(raw).hexdigest()


def pack(obj): return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()


def decode(raw):
    def unique(items):
        d = dict(items); need(len(d) == len(items)); return d
    return json.loads(raw, object_pairs_hook=unique)


def saved(raw, obs):
    need(64 <= len(raw) <= 1048576 and re.fullmatch(NAME, obs['name']))
    doc = decode(raw); c, = doc['cells']; out, = c['outputs']
    def text(v): return ''.join(v) if isinstance(v, list) else v
    need(doc['nbformat'] == 4 and c['cell_type'] == 'code' and text(c['source']) == CODE and
         re.fullmatch(r'[\w-]{8,128}', c['id'], re.ASCII) and c['id'] == obs['id'] and
         type(c['execution_count']) is type(obs['count']) is int and c['execution_count'] == obs['count'] > 0 and
         out['output_type'] == 'stream' and out['name'] == 'stdout' and text(out['text']) == '55\n')
    return sha(raw)


def db_users(raw):
    need(4096 <= len(raw) <= 16*1048576 and raw.startswith(b'SQLite format 3\0'))
    # An immutable *cold* copy with no dirty journal/WAL. No migrations, tokens or SELECT *.
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp)/'hub.sqlite'; file.write_bytes(raw); file.chmod(0o400)
        with contextlib.closing(sqlite3.connect(file.as_uri()+'?immutable=1&mode=ro', uri=True)) as db:
            db.execute('PRAGMA trusted_schema=OFF'); db.execute('PRAGMA query_only=ON')
            need(db.execute("SELECT name,type FROM sqlite_schema WHERE name IN ('users','spawners') ORDER BY name").fetchall() == [('spawners','table'),('users','table')])
            rows = db.execute('SELECT id,name,admin FROM users ORDER BY name LIMIT 4').fetchall()
            need([r[1] for r in rows] == list(ROLES) and all(type(i) is int and i > 0 and a == 0 for i,_,a in rows))
            ids = {r:i for i,r,_ in rows}; need(len(set(ids.values())) == len(ROLES))
            workers = db.execute('SELECT user_id,name,server_id FROM spawners LIMIT 4').fetchall()
            need(len(workers)<=3 and len({i for i,_,_ in workers})==len(workers) and
                 all(i in ids.values() and name=='' and server is None for i,name,server in workers) and
                 {ids['alice'],ids['bob']} <= {i for i,_,_ in workers})
            return ids


class Ext4:
    def __init__(self, fd): self.fd = fd

    def _read(self, cmd, limit):
        # Bare inode numbers only. A symlink in the image cannot redirect a path walk.
        def bound(): resource.setrlimit(resource.RLIMIT_FSIZE, (limit+1,limit+1))
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            p = subprocess.run(['/usr/sbin/debugfs','-R',cmd,f'/proc/self/fd/{self.fd}'], pass_fds=(self.fd,),
                               stdin=subprocess.DEVNULL, stdout=out, stderr=err, env={'LC_ALL':'C'},
                               preexec_fn=bound, timeout=15)
            need(not p.returncode and out.tell()<=limit and err.tell()<=256)
            err.seek(0); need(re.fullmatch(rb'debugfs [^\n]{1,127}\n',err.read()))
            out.seek(0); return out.read(limit+1)

    def entries(self, ino):
        need(type(ino) is int and ino>0); result={}
        for line in self._read(f'ls -p <{ino}>',65536).splitlines():
            if not line: continue
            # debugfs ls -p: /inode/mode/uid/gid/name/size/ (size empty for dir).
            m=re.fullmatch(rb'/([0-9]+)/([0-7]+)/[0-9]+/[0-9]+/([^/\0\r\n]*)/([0-9]*)/',line); need(m)
            n,mode,name,size=m.groups(); n=int(n)
            if n==0: continue
            name=name.decode(); need(name and name not in result)
            result[name]=(n,int(mode,8),int(size or 0))
        return result

    def dir(self, parent, name):
        i,m,_=self.entries(parent)[name]; need(stat.S_ISDIR(m)); return i

    def stamp(self, parent, name):
        i,mode,size=self.entries(parent)[name];need(stat.S_ISREG(mode) and size>0)
        data=self._read(f'stat <{i}>',16384)
        generation=re.search(rb'^Generation: (\d+)\s',data,re.M)
        change=re.search(rb'^\s*ctime: (0x[0-9a-fA-F]+:[0-9a-fA-F]+) --',data,re.M)
        need(generation and change and re.search(rb'^Links: 1\s',data,re.M))
        return [i,int(generation[1]),change[1].decode(),size]

    def file(self, parent, name, limit):
        i,m,size=self.entries(parent)[name]; need(stat.S_ISREG(m) and 0<size<=limit)
        data=self._read(f'cat <{i}>',limit); need(len(data)==size); return data


def observe(fs, site, obs):
    need(fs.file(2,'site-id',64)==(site['siteId']+'\n').encode() and sha(fs.file(2,'commission.policy',49152))==site['policySha256'])
    vol=fs.dir(2,'volumes'); alice,bob,hub=(fs.dir(vol,k) for k in ('alice','bob','hub'))
    need(len({alice,bob,hub})==3)
    for h in (alice,bob):
        need(fs.file(h,'.p0-hub-state',64)==b'stopped\n' and '.p0-hub-state.pending' not in fs.entries(h))
    aw,bw=fs.dir(alice,'work'),fs.dir(bob,'work'); need(aw!=bw and obs['name'] not in fs.entries(bw))
    hashed=saved(fs.file(aw,obs['name'],1048576),obs)
    entries=fs.entries(hub)
    for n in ('hub.sqlite-wal','hub.sqlite-journal'):
        need(n not in entries or (stat.S_ISREG(entries[n][1]) and entries[n][2]==0))
    db=fs.file(hub,'hub.sqlite',16*1048576)
    # Check the marker, never open the Hub cookie secret.
    _,mode,size=entries['cookie-secret']; need(stat.S_ISREG(mode) and 0<size<=4096)
    return {'rawSha256':hashed,'dbSha256':sha(db),'users':db_users(db),'inodes':[alice,bob,hub,aw,bw],
            'originalFiles':[fs.stamp(bob,'.p0-hub-state'),fs.stamp(aw,obs['name'])]}


def disk_state(disk, fs_uuid, site, obs, check_site):
    # Called only outside QEMU, with the exact disk argument used by run_phase. The
    # existing cycle holds a separate WRITE lease on the stopped source for RESTORE.
    need(disk.is_absolute() and disk.resolve()==disk)
    fd=os.open(disk,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    def conflict(*_): raise ValueError('Hub target in use')
    previous=signal.signal(signal.SIGIO, conflict)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600)
        fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_RDLCK)
        check_site(fd);need(str(uuid.UUID(bytes=os.pread(fd,16,1024+104)))==fs_uuid)
        result=observe(Ext4(fd),site,obs)
        need(fcntl.fcntl(fd,fcntl.F_GETLEASE)==fcntl.F_RDLCK and os.path.samestat(st,disk.lstat()) and os.fstat(fd).st_ctime_ns==st.st_ctime_ns)
        return result
    finally:
        os.close(fd);signal.signal(signal.SIGIO,previous)
