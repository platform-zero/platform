#!/usr/bin/env python3
"""Run one approved, frozen case. A process loss leaves the recorded slot occupied."""
import hashlib, os, subprocess as sp, sys
from pathlib import Path
import coord as b


def path(cfg,i):return Path(cfg['runroot'])/f'a{i:05d}'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def intent(p):
    with p.open('xb') as f:f.write(b'one fresh site; never replay uncertain effects\n');f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY);os.fsync(fd);os.close(fd)
def any_vm():
    for f in Path('/proc').glob('[0-9]*/comm'):
        try:
            if f.read_bytes().startswith(b'qemu-system-'):return True
        except (FileNotFoundError,ProcessLookupError):pass
    return False

def run():
    os.umask(0o077);cfg=b.config();c=b.db()
    with b.lock('vm.lock'):
        with c:q=b.claim(c,b.NOW())
        if not q:return
        w=path(cfg,q['id']);src=w/'source';case=w/'case';outcome='uncertain'
        try:
            w.mkdir(mode=0o700);log=(w/'runner.log').open('xb',buffering=0)
            env={**os.environ,'JAVA_HOME':cfg['java'],'PATH':cfg['path'],'GIT_TERMINAL_PROMPT':'0'}
            def cmd(args,cwd,timeout):
                sp.run(args,cwd=cwd,env=env,stdin=sp.DEVNULL,stdout=log,stderr=sp.STDOUT,timeout=timeout,check=True)
            b.need(not any_vm(),'VM slot occupied')
            cmd(['git','worktree','add','--detach',src,q['rev']],cfg['repo'],90)
            qdir=src/'qualification';cmd(['./gradlew','--offline','--no-daemon','--max-workers=2','--console=plain',
                '-Dorg.gradle.jvmargs=-Xmx4g','-Pkotlin.compiler.execution.strategy=in-process','installDist'],qdir,900)
            cli=qdir/'build/install/p0-v3-acceptance/bin/p0-v3-acceptance';image=Path(q['image']);b.need(sha(image)==q['sha'],'release pin mismatch')
            args=[qdir/'cases/manifest.json',q['lane']+'--workflow--web--browser',image,q['sha'],case,cfg['browser'],cfg['browserpin'],cfg['playwright'],cfg['notice']]
            cmd([cli,'check-appliance-browser-case',*args,'--no-effects'],src,600)
            b.need(not case.exists() and not b.call(['git','status','--porcelain'],cwd=src),'dirty admission')
            with c:
                c.execute('begin immediate');b.need(not b.flag(c) and not any_vm(),'dispatch paused or occupied');intent(w/'dispatch.intent')
            # The scoped executor owns all phase/boot/runner/cold/shutdown deadlines.
            cmd([cli,'execute-appliance-browser-case',*args,'--accept-disposable-qbt-notice'],src,None)
            b.need(all((case/n).is_file() for n in ('install-result.json','reboot-check.json','restore-result.json')) and not (case/'stopped.json').exists(),'missing receipts')
            outcome='review-needed'
        except (OSError,ValueError,sp.SubprocessError):
            if not (w/'dispatch.intent').exists() or ((case/'stopped.json').is_file() and not any_vm()):outcome='stopped'
        with c:b.finish(c,q,outcome)
    b.poke()

def review(c,cfg,i):
    q=c.execute('select * from queue where id=?',(i,)).fetchone();b.need(q and q['state']=='review-needed','not reviewable');w=path(cfg,i);src=w/'source';reviewer=src/'qualification/scripts'/('review-'+q['lane']+'-appliance.py')
    b.need(reviewer.resolve()==reviewer and reviewer.is_file() and b.call(['git','rev-parse','HEAD'],cwd=src)==q['rev'] and not b.call(['git','status','--porcelain'],cwd=src),'reviewer not in clean pinned source')
    with (w/'review.log').open('ab',buffering=0) as f:
        ok=sp.run([sys.executable,'-IB',reviewer,w/'case',q['image']],cwd=src,stdin=sp.DEVNULL,stdout=f,stderr=f).returncode==0
    with c:
        c.execute('begin immediate');state='qualified' if ok else 'stopped';b.need(c.execute("update queue set state=? where id=? and state='review-needed'",(state,i)).rowcount==1,'review state changed');b.setlane(c,q['lane'],state,q['rev']);b.event(c,f'attempt:{i}:{state}')
    b.need(ok,'independent review refused')

if __name__=='__main__':run()
