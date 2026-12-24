"""Disposable task readback shared with the independent cold integrity rehearsal."""
from pathlib import Path
import runpy
import subprocess as sp

from shared_vm import matches_receipt

COMPLETION=Path(__file__).resolve().parents[1]/'integrity/completion.py'


def verify(home,uid):
    if uid<=0:
        raise PermissionError('untrusted task client')
    def sql(query):
        # This synthetic-only query is owned by the integrity procedure. No
        # title, actor, ID or SQL comes from the browser or the Worklane.
        command=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql',
                 '-XqAtw','-v','ON_ERROR_STOP=1','-U','postgres','-d','donetick']
        text="BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; SET LOCAL search_path=pg_catalog; "
        result=sp.run(command,input=(text+query+'; ROLLBACK;').encode(),capture_output=True,timeout=12,check=True)
        return result.stdout.splitlines()
    _,digest=runpy.run_path(str(COMPLETION))['completion_record'](sql)
    if not matches_receipt(home/'donetick.sha256',digest.encode('ascii'),uid=uid):
        raise RuntimeError('browser and database disagree on the completed assignment')
