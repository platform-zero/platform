"""Bounded private protocol for one disposable Grafana trial; never a release score."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE),str(ROOT/'image/doctor')]
import doctor
from inventory import encode, fingerprint, require
import history


def observer(target, inventory):
    from shared_vm import observer as base
    base(target,{},owner_empty=True)
    text=target.read_text()
    require(text.endswith('\nexit 0\n'))
    guest=(HERE/'guest.sh').read_text()
    sources=[]
    for path in (HERE.parent/'full_stack/grafana_probe.py', HERE/'grafana.py'):
        source=path.read_text()
        require('DOCTOR_SOURCE_END' not in source)
        sources.append(f"cat >\"$lab/{path.name}\" <<'DOCTOR_SOURCE_END'\n{source}\nDOCTOR_SOURCE_END")
    require(guest.count('@SOURCES@')==1)
    guest=guest.replace('@SOURCES@','\n'.join(sources))
    target.write_text(text[:-7]+guest)
    subprocess.run(['bash','-n',target],check=True)


def browser(session,tmp,port,mail,sample,run_id,units):
    from disposable_vm import accept_item, install_site_trust
    session.ack(b'OWNER-TEST\n')
    deadline=time.monotonic()+60
    match=re.fullmatch(rb'SUBJECT ([a-f0-9]{64})',session.line(deadline))
    require(match)
    items={'owner-issuer','owner-mailbox','mail-ca.pem','edge-ca.pem'}
    for _ in range(4):
        accept_item(tmp,items,session.line(deadline))
    require(not items and session.line(deadline)==b'OWNER-READY' and not session.pending)
    for path in tmp.iterdir():
        path.chmod(0o400)
    install_site_trust(tmp,('edge',))
    env=dict(PYTHONDONTWRITEBYTECODE='1',PATH='/usr/local/bin:/usr/bin:/bin',HOME=str(tmp),LANG='C.UTF-8',
             USER=os.environ['USER'],PW_SITE=str(tmp),PW_REAL_DOMAIN='yes',PW_JOURNEY_SITE='disposable',
             PW_WEB_PORT=str(port),PW_MAIL_PORT=str(mail),EXPECTED_SUBJECT_DIGEST=match[1].decode(),DOCTOR_RUN=run_id,EXPECTED_UNITS=str(units))
    def witness(name):
        path=tmp/name
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1 and
                path.stat().st_size<128 and path.read_text()==run_id+' '+name+'\n')
    client=subprocess.Popen(['node',HERE/'browser.cjs'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        deadline=time.monotonic()+360
        while not (tmp/'issuer-navigation-failed').exists() and client.poll() is None and time.monotonic()<deadline:
            time.sleep(.2)
        if client.poll() is not None:
            raise RuntimeError('browser stopped before witness')
        witness('issuer-navigation-failed')
        session.ack(b'SSO\n')
        sample('signin','issuer-navigation-failed')
        with (tmp/'observed').open('x') as ack:
            ack.write(run_id)
        code=client.wait(timeout=120)
        if code:
            raise RuntimeError('browser stage '+(str(code) if 40<=code<=52 else 'unknown'))
        witness('editor-verified')
    finally:
        if client.poll() is None:
            os.killpg(client.pid,signal.SIGKILL)
            client.wait()


def exercise(session,tmp,port,mail,output,inv,release,spec,*,soak_disk=None):
    run_id=fingerprint(dict(site=session.site_id, release=release, inventory=fingerprint(inv),nonce=secrets.token_hex(32)))
    records={}
    def row():
        return session.line(time.monotonic()+65)
    def sample(name,witness='not-run'):
        line=row()
        prefix=f'DOCTOR {name} '.encode()
        require(line.startswith(prefix) and len(line)<2048)
        record=doctor.collect('grafana',release,spec,history.decode(line[len(prefix):]),witness)
        if records:
            doctor.compare(records[next(reversed(records))],record)
        require(record['observed']['boot']==sweep['boot'] and record['observed']['tick']>sweep['tick'])
        records[name]=record
        history.publish(output/(name+'.json'),encode(record))
    session.ack(b'DOCTOR-BEGIN\n')
    line=row()
    require(line.startswith(b'SWEEP '))
    sweep=history.validate(inv, history.decode(line[6:]))
    history.publish(output/'sweep.json',encode(sweep))
    sample('baseline')
    require(doctor.explain(records['baseline'],records['baseline']['observed']['utc'])['finding']=='native-ready')
    session.ack(b'BLOCK-TEST-DATABASE\n')
    for name in ('immediate','outage','restored'):
        sample(name)
    session.ack(b'PRESSURE\n')
    event=re.fullmatch(rb'CPU ([1-9][0-9]{0,7})',row())
    require(event)
    sample('afterpressure')
    browser(session,tmp,port,mail,sample,run_id,len(inv['units']))
    session.ack(b'VERIFIED\n')
    sample('final','editor-verified')
    verify(records)
    from heartbeat import Watch
    watch=Watch(time.monotonic())
    transitions=[]
    for _ in range(12):
        try:
            line=session.line(time.monotonic()+46)
        except RuntimeError:
            session.timeline.event('heartbeat-unavailable')
            raise
        event_tick=re.fullmatch(rb'HEARTBEAT ([1-9][0-9]{0,18})',line)
        require(event_tick)
        now=time.monotonic()
        for state in (watch.observe(now),watch.observe(now,int(event_tick[1]))):
            if state:
                session.timeline.event('heartbeat',state=state)
                transitions.append(state)
    require(transitions==['peer-observed','observer-stalled','peer-observed'])
    sample('disabled')
    disabled=records['disabled']
    require(doctor.explain(disabled,disabled['observed']['utc'])['finding']=='native-ready')
    duration=None
    if soak_disk is not None:
        from soak import run
        duration=run(session,inv,output,sweep['boot'],soak_disk)
        sample('postsoak')
        post=records['postsoak']
        require(doctor.explain(post,post['observed']['utc'])['finding']=='native-ready')
    else:
        session.ack(b'FINISH\n')
    require(row()==b'DOCTOR-END' and not session.pending)
    # A passing Grafana sequence cannot turn missing stack evidence into a pass.
    require(not history.findings(sweep))
    return dict(run=run_id, release=release, inventory=fingerprint(inv), sweep=fingerprint(sweep),soak=duration,
                siteSha256=hashlib.sha256(session.site_id.encode()).hexdigest(),
                browserSha256=hashlib.sha256((HERE/'browser.cjs').read_bytes()).hexdigest(),
                cpuThrottles=int(event[1]), observations={k:v['id'] for k,v in records.items()})


def verify(records):
    require(list(records)==['baseline','immediate','outage','restored','afterpressure','signin','final'])
    findings={key:doctor.explain(row,row['observed']['utc'])['finding'] for key,row in records.items()}
    previous=None
    for row in records.values():
        if previous:
            doctor.compare(previous,row)
        previous=row
    require(findings['baseline']==findings['final']=='native-ready')
    require(findings['immediate']==findings['outage']=='dependency-path-failed')
    require(records['outage']['observed']['http']=='http-5xx')
    require(records['restored']['observed']['postgres_tcp']=='connected')
    require(findings['signin']=='signin-path-failed' and records['final']['witness']=='editor-verified')
