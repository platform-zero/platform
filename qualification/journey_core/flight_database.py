"""Diagnostic database counters only. No query, actor, row or schema text on the wire."""
import hashlib
import os
import signal
import select
import threading
from pathlib import Path
import subprocess as sp
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from progress import event,finish

# Only numeric counters leave the DB. Avoid pg_stat_statements, statement
# logging and any change to server policy or application permissions.
PG=b'''BEGIN READ ONLY;
SELECT 1,coalesce(sum(xact_commit),0),coalesce(sum(xact_rollback),0),coalesce(sum(deadlocks),0)
FROM pg_stat_database;
SELECT 2,coalesce(sum(tup_inserted),0),coalesce(sum(tup_updated),0),coalesce(sum(tup_deleted),0)
FROM pg_stat_database;
SELECT 3,count(*),count(*) filter (where wait_event_type='Lock'),
 coalesce(greatest(0,max(extract(epoch from (clock_timestamp()-query_start))*1000)::bigint),0)
FROM pg_stat_activity WHERE state='active' AND pid<>pg_backend_pid();
ROLLBACK;
'''
# The existing TLS callback principal can read global counters, not the
# privileged process list. Read only the fixed status set, never table data.
MARIA=b'''from contextlib import closing
import runpy
ledger=runpy.run_path('/run/secrets/office_callback_guard.py')['CallbackLedger']()
def observe(db):
    with db.cursor() as cur:
        cur.execute('START TRANSACTION READ ONLY')
        try:
            cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
            if not cur.fetchone()[1]:raise RuntimeError
            cur.execute("SHOW GLOBAL STATUS WHERE Variable_name IN ('Com_select','Com_insert','Com_update','Com_delete','Innodb_row_lock_waits','Innodb_row_lock_time')")
            values={key.lower():int(value) for key,value in cur.fetchall()}
        finally:db.rollback()
    print(4,values['com_insert'],values['com_update'],values['com_delete'])
    print(5,values['com_select'],values['innodb_row_lock_waits'],values['innodb_row_lock_time'])
with closing(ledger.connect()) as db:
    if 'poll' not in globals():observe(db)
    else:
        while poll.readline(3)==b'1\\n':
            observe(db)
            print('END',flush=True)
'''


def counters(output, expected):
    result=[]
    for line,index in zip(output.splitlines(),expected,strict=True):
        values=list(map(int,line.split()))
        if len(values)!=4 or values[0]!=index or not all(0<=x<1<<63 for x in values):raise ValueError
        result.append(values)
    return result


class ReadOnlyPostgres:
    """One pipe for this active generation, never an open transaction between samples."""
    engine=1
    expected=(1,2,3)
    header=b''
    request=PG+b'\\echo END\n'

    def __init__(self,command):
        self.command=command;self.proc=None

    def sample(self):
        # Re-entering Podman for each sample can itself block on storage.
        # Keep psql, not a snapshot or transaction, alive. A missing sentinel
        # invalidates this sample and the pipe. Never consume stale replies.
        request=self.request
        if self.proc is None:
            self.proc=sp.Popen(self.command,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL,bufsize=0)
            request=self.header+request
        proc=self.proc
        if proc.stdin.write(request)!=len(request):raise OSError('short sampler request')
        deadline=time.monotonic()+15;data=bytearray()
        while not data.endswith(b'END\n'):
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([proc.stdout],[],[],remaining)[0]:
                raise sp.TimeoutExpired(['counter-sample'],15)
            part=os.read(proc.stdout.fileno(),512)
            if not part or len(data)+len(part)>512:raise ValueError
            data.extend(part)
        return counters(data[:-4],self.expected)

    def close(self):
        proc,self.proc=self.proc,None
        if proc is None:return
        proc.stdin.close();proc.stdout.close()
        try:status=proc.wait(timeout=5)
        except sp.TimeoutExpired:
            proc.kill();proc.wait();status=-1
        if status:event(13,10,self.engine,7,0,0)


class ReadOnlyMaria(ReadOnlyPostgres):
    # One dedicated verified TLS connection per observer generation. No
    # transaction spans polls. Discard the entire connection on any error.
    engine=2
    expected=(4,5)
    header=MARIA
    request=b'1\n'

    def __init__(self,command):
        # The existing stdin-only fixture must not appear in argv or logs.
        # Accept exactly its pinned bytes, never commands from the poll loop.
        loader=(f'import hashlib,sys\nf=sys.stdin.buffer\ns=f.read({len(MARIA)})\n'
                f'if hashlib.sha256(s).hexdigest()!={hashlib.sha256(MARIA).hexdigest()!r}:sys.exit(1)\n'
                'probe=compile(s,"<counter>","exec")\n'
                'exec(probe,{"poll":f})')
        super().__init__([*command,'-c',loader])


class LocalMaria(ReadOnlyPostgres):
    # Observe the database, not the lifetime of one of its consumers. During
    # the deliberate Valkey replacement Seafile is stopped while MariaDB is
    # still serving. Use the same socket-only, unprivileged health identity
    # as native readiness. This is not an application TLS witness.
    engine=2
    expected=(4,5)
    command_args=['p0v3-vm-mariadb','/bin/sh','-ec',
                  'export MYSQL_PWD="${MARIADB_HEALTH_PASSWORD:?}"; '
                  'exec mariadb --no-defaults --protocol=socket --socket=/tmp/mysql.sock '
                  '-u health --batch --skip-column-names --unbuffered --skip-reconnect']
    request=b'''START TRANSACTION READ ONLY;
SELECT 4,MAX(IF(VARIABLE_NAME='COM_INSERT',VARIABLE_VALUE,NULL)),
 MAX(IF(VARIABLE_NAME='COM_UPDATE',VARIABLE_VALUE,NULL)),
 MAX(IF(VARIABLE_NAME='COM_DELETE',VARIABLE_VALUE,NULL))
 FROM information_schema.GLOBAL_STATUS;
SELECT 5,MAX(IF(VARIABLE_NAME='COM_SELECT',VARIABLE_VALUE,NULL)),
 MAX(IF(VARIABLE_NAME='INNODB_ROW_LOCK_WAITS',VARIABLE_VALUE,NULL)),
 MAX(IF(VARIABLE_NAME='INNODB_ROW_LOCK_TIME',VARIABLE_VALUE,NULL))
 FROM information_schema.GLOBAL_STATUS;
ROLLBACK;
SELECT 'END';
'''


def collect(engine, command, program, expected,session=None):
    start=time.monotonic_ns()
    try:
        if session is not None:rows=session.sample()
        else:
            result=sp.run(['podman','exec','-i',*command],input=program,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=15,check=True)
            rows=counters(result.stdout,expected)
        for values in rows:event(11,*values,time.monotonic_ns()-start)
        return True
    except (OSError,ValueError,sp.SubprocessError) as exc:
        reason=1 if isinstance(exc,sp.TimeoutExpired) else 2 if isinstance(exc,ValueError) else 3 if isinstance(exc,OSError) else 4
        event(13,10,engine,reason,0,0)
        if session is not None:session.close()
        return False


def observe(stop,engine,unit,command,program,expected):
    # A sampler cannot hold up the other engine. Do not connect before the
    # deployed container is active or exercise a recovery cut.
    active=False;cycles=0
    session=(ReadOnlyPostgres if engine==1 else LocalMaria)(['podman','exec','-i',*command])
    event(12,engine,0,0,0,0)
    while not stop.is_set():
        if not active:
            # Admission only. Once attached, check the actual database on its
            # original pipe, not systemd responsiveness during an OCI import.
            # Neither client reconnects across a lost session. A failed sample
            # emits a gap and destroys its pipe before any new admission.
            try:
                active=not sp.run(['systemctl','is-active','--quiet','p0v3-vm-'+unit+'.service'],
                                  timeout=5,stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode
            except (OSError,sp.SubprocessError):
                event(13,10,engine,5,0,0)
            if not active:
                event(12,engine,2,cycles,0,0);stop.wait(2);continue
            event(12,engine,1,0,0,0)
        active=collect(engine,command,program,expected,session)
        if active:cycles+=1
        stop.wait(10 if active else 2)
    if session is not None:session.close()
    event(12,engine,3,cycles,0,0)
    finish()


if __name__=='__main__':
    stop=threading.Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    while not os.path.exists('/run/p0-flight.sock'):
        if stop.wait(.1):sys.exit(1)
    sources=[(1,'postgres',['--user','999','p0v3-vm-postgres','psql','-XqAtw','-F',' ','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres'],PG,[1,2,3]),
             (2,'mariadb',LocalMaria.command_args,LocalMaria.request,LocalMaria.expected)]
    workers=[threading.Thread(target=observe,args=(stop,*source)) for source in sources]
    for worker in workers:worker.start()
    for worker in workers:worker.join()
