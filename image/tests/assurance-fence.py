"""Independent disposable observer. Never mint another permit, repair or retry."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import time


CASES={'returning-assignment':('donetick.read-assignment','.reads.pending',('.actors','.reads')),
       'returning-decisions':('crowdsec.native-decisions','.pending',('.last',))}


def digest(raw):return hashlib.sha256(raw).hexdigest()


def witness(run,site,key,expected,prior,boot,identity):
    report=(run/'p0-ca.json').read_bytes()
    result=json.loads(report)
    # These two fixed direct graphs have distinct inventories. No Android
    # media is attached: the declared DoneTick phone remains unavailable on
    # every assessment. Never accept that state for an unrelated dependency.
    checks={key:expected,'postgres.temp-transaction':'passed','provider.postgres':'blocked',
            'availability.p0v3-vm-postgres':'passed'}
    if key=='donetick.read-assignment':
        checks.update({'availability.p0v3-vm-caddy':'passed','availability.p0v3-vm-donetick':'passed',
                       'postgres.binding-donetick':'passed','provider.caddy':'blocked',
                       'donetick.complete-task':'blocked','donetick.phone-complete':'unavailable'})
    else:
        assert key=='crowdsec.native-decisions'
        checks.update({'availability.p0v3-vm-guard':'passed','postgres.binding-crowdsec':'passed'})
    assert result['checks']==checks
    if prior:
        last=json.loads(prior[-1])
        assert result['timestamp']>=last['timestamp'] and result['planSha256']==last['planSha256']
        assert result['checks']=={**last['checks'],key:expected}
    rows=[*prior,report]
    assert (run/'p0-ca-history.jsonl').read_bytes().splitlines()==rows
    history=(site/'ca-history.jsonl').read_bytes().splitlines()
    assert [json.loads(line) for line in history]==[
        dict(siteSha256=digest(identity),bootSha256=digest(boot),report=json.loads(row)) for row in rows]
    if (run.parent/'usr/libexec/p0/vm-metrics').is_file():
        prefix='p0_ca_result{check="'+key+'",status="'
        lines=(run/'p0-metrics/assurance.prom').read_text().splitlines()
        assert [line for line in lines if line.startswith(prefix)]==[prefix+expected+'"} 1']
    return rows


def fingerprint(path):
    st=path.lstat()
    assert st.st_mode==0o100400 and st.st_uid==os.geteuid() and st.st_nlink==1 and 0<st.st_size<=96*1024
    return st.st_dev,st.st_ino,st.st_ctime_ns,digest(path.read_bytes())


def probe(case,run,site,boot,identity,assess):
    key,suffix,keep=CASES[case]
    claims=site/'ca-claims';pending=claims/(key+suffix)
    original={claims/(key+ext) for ext in keep}
    assert set(claims.iterdir())==original
    pins={p:fingerprint(p) for p in original}
    history=witness(run,site,key,'passed',[],boot,identity)
    for state in ('blocked','unknown'):
        assert not os.path.lexists(run/'p0-ca-grants')
        if state=='unknown':
            # A single, deliberately torn publication on this throwaway disk.
            # No real authority or native state in the marker. Never unlink it.
            with (run/'p0-ca.lock').open('r+b') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with os.fdopen(os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o400),'wb') as out:
                    out.write(b'{');out.flush();os.fsync(out.fileno())
                fd=os.open(claims,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
                pins[pending]=fingerprint(pending)
        assess()
        assert not os.path.lexists(run/'p0-ca-grants') and set(claims.iterdir())==set(pins)
        assert {p:fingerprint(p) for p in pins}==pins
        history=witness(run,site,key,state,history,boot,identity)


def main():
    assert not os.getuid() and not os.geteuid() and not any(Path('/sys/class/net').glob('*/device'))
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    case=(creds/'p0-ca-journey').read_bytes().decode('ascii')
    assert case in CASES and (creds/'p0-ca-disruptive').read_bytes()==case.encode()
    assert (creds/'p0-ca-mode').read_bytes()==b'direct' and (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1'
    run=Path('/run');site=Path('/var/lib/p0')
    identity=(site/'site-id').read_bytes()
    assert identity==(run/'p0-ca-site').read_bytes()==(run/'p0-ca-first-boot').read_bytes()
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
    def assess():
        assert time.monotonic()<840
        sp.run(['systemctl','start','p0-ca.service'],timeout=120,check=True,capture_output=True)
    probe(case,run,site,boot,identity,assess)


if __name__=='__main__':main()
