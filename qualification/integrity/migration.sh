#!/bin/bash
# Disposable fixture only. No application schema, grant or secret is touched.
set -euo pipefail
umask 077
exec 3<>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
printf '\nCUT-START\n' >&3
trap 'printf "CUT-FAIL %d\n" "$LINENO" >&3' ERR
for ((n=0;n<120;n++)); do systemctl is-active -q ssh.service && break; sleep 1; done
systemctl is-active -q ssh.service
mountpoint -q /work
test -f /work/ssh/disposable_ca
python3 -IB - "$1" >&3 <<'PY'
from pathlib import Path
import hashlib,os,sqlite3,sys,time
mode=sys.argv[1]
path=Path('/work/.p0-disposable-migration.db')
if mode=='seed':
    with path.open('xb'): pass
else:
    assert path.is_file() and not path.is_symlink()
db=sqlite3.connect(f'file:{path}?mode=rw',uri=True,isolation_level=None)
db.execute('PRAGMA synchronous=EXTRA')
assert db.execute('PRAGMA synchronous').fetchone()==(3,)
assert db.execute('PRAGMA journal_mode=DELETE').fetchone()==('delete',)
if mode=='seed':
    db.execute('BEGIN IMMEDIATE')
    db.execute('CREATE TABLE ledger(id INTEGER PRIMARY KEY, value BLOB NOT NULL)')
    db.executemany('INSERT INTO ledger(value) VALUES(?)',((os.urandom(1024),) for _ in range(256)))
    db.execute('PRAGMA user_version=1')
    db.commit()
    fd=os.open('/work',os.O_DIRECTORY|os.O_RDONLY);os.fsync(fd);os.close(fd)
assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
version=db.execute('PRAGMA user_version').fetchone()[0]
assert version==(2 if mode=='verify' else 1)
def witness():
    cols=[r[1] for r in db.execute('PRAGMA table_info(ledger)')]
    assert cols==(['id','value','revision'] if version==2 else ['id','value'])
    if version==2:assert db.execute('SELECT COUNT(*) FROM ledger WHERE revision=2').fetchone()==(256,)
    data=db.execute('SELECT id,value FROM ledger ORDER BY id').fetchall()
    assert len(data)==256
    return hashlib.sha256(b''.join(i.to_bytes(4,'big')+v for i,v in data)).hexdigest()
pin=witness()
if mode in ('migrate','interrupt'):
    db.execute('PRAGMA cache_size=4')
    db.execute('BEGIN IMMEDIATE')
    db.execute('ALTER TABLE ledger ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
    db.execute('UPDATE ledger SET revision=2 WHERE id<=128')
    if mode=='interrupt':
        assert Path(str(path)+'-journal').stat().st_size>4096
        os.sync()
        print('CUT-INTERRUPT',pin,flush=True)
        time.sleep(90)
        raise RuntimeError('power loss not injected')
    db.execute('UPDATE ledger SET revision=2 WHERE id>128')
    db.execute('PRAGMA user_version=2')
    db.commit();version=2
    assert witness()==pin
assert mode in ('seed','recover','migrate','verify')
db.close()
print('CUT-LEDGER',pin,flush=True)
PY
# Do not drop the final bytes by closing the UART immediately after write.
IFS= read -r -t 10 -N 1 receipt <&3
[[ $receipt == + ]]
