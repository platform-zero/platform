#!/usr/bin/python3 -IB
"""Fresh native component only. Default operation is read-only admission; no resume mode."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE)) # only committed lane-local siblings under -IB
from admission import REPO, BUNDLE, ELF, RUNNERS, GIB, Refusal, admit, digest, git, need, public_tree, sha
from engine import Engine, SITE, TOOLS, run
from network import listeners
from state import born, keycloak_witness, original, pki, prepare, tree
from stopped_tree import FORMAT, verify_copy, verify_unchanged

STEP='arguments'

def stage(s):
    global STEP;STEP=s

def namespaces():
    return ','.join(os.readlink('/proc/self/ns/'+n) for n in ('user','pid','mnt','net'))


def scope():
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    need(cg.name=='p0-seafile-component.scope' and (cg/'memory.max').read_text().strip()==str(16*GIB) and
         (cg/'memory.swap.max').read_text().strip()=='0' and int((cg/'pids.max').read_text())<=4096,'component-slot')


def isolate(pw):
    need(json.loads(run('ip','-j','link',out=True))[0]['ifname']=='lo' and len(json.loads(run('ip','-j','link',out=True)))==1,'no-uplink')
    run('mount','--make-rprivate','/');run('ip','link','set','lo','up')
    for target,opts in [('/run','size=512m,mode=755'),('/tmp','size=1024m,mode=1777'),('/var/lib','size=32m,mode=755'),('/dev/shm','size=256m,mode=1777')]:
        run('mount','-t','tmpfs','-o',opts+',nodev,nosuid','tmpfs',target)
    # Keep host system helpers visible, without creating /usr/libexec/p0 on the host.
    origin=Path('/run/sf-libexec');origin.mkdir();run('mount','--bind','/usr/libexec',origin)
    run('mount','-o','remount,bind,ro',origin);run('mount','-t','tmpfs','-o','size=16m,mode=755,nodev,nosuid','tmpfs','/usr/libexec')
    for n in ('podman','containers'):
        if (origin/n).is_dir():
            dest=Path('/usr/libexec')/n;dest.mkdir();run('mount','--bind',origin/n,dest)
    run('ip','netns','add','sf-browser');run('ip','-n','sf-browser','link','set','lo','up')
    need([v['ifname'] for v in json.loads(run('ip','-n','sf-browser','-j','link',out=True))]==['lo'],'browser-namespace')
    # Check required native recovery fence support before creating any site.
    run('ip','netns','exec','sf-browser','/usr/sbin/nft','-f','-',input=b'add table inet test\nadd counter inet test probe\ndelete table inet test\n')
    code=Path('/tmp/sf-code');code.mkdir();code.chmod(0o755)
    for f in RUNNERS:
        d=code/f;shutil.copyfile(REPO/'qualification/runners'/f,d);d.chmod(0o444)
    shutil.copyfile(HERE/'worker.py',code/'worker.py');(code/'worker.py').chmod(0o444)
    modules=Path('/tmp/node_modules');modules.mkdir();modules.chmod(0o755)
    for n in ('playwright','playwright-core'):
        d=modules/n;d.mkdir();run('mount','--bind',pw.parent/n,d);run('mount','-o','remount,bind,ro,nodev,nosuid',d)
    hosts=Path('/tmp/sf-hosts');born(hosts,b'127.0.0.1 localhost mail\n');hosts.chmod(0o444)


def checked_browser(first,w):
    need(isinstance(w,dict) and set(w)==({'identity','file','settledMail'} if first else {'identity','file'}) and
         all(isinstance(s,str) and re.fullmatch('[a-f0-9]{64}',s) for s in w.values()),'worker-witness')
    return w


def browser(engine,phase,p,creds,native,roots,pins,*,original_issuer):
    # Gate the only handoff, not merely its current caller. No relay/pipe,
    # credentials or repair on a refused preflight in either recovery phase.
    if phase=='install':need(original_issuer is None and creds is not None,'install-handoff')
    else:
        need(phase in ('reboot','restore') and creds is None and isinstance(original_issuer,str) and
             re.fullmatch('[a-f0-9]{64}',original_issuer),'recovery-handoff')
        engine.no_mail()
        need(keycloak_witness(engine,p)==original_issuer,'issuer-state-changed')
    packet={'phase':phase,'p':p,'native':native,'roots':{k:v for k,v in roots.items() if k!='mail' or phase=='install'},
            'pins':pins,'browserPin':ELF}
    if phase=='install':packet['credentials']=creds
    with listeners(engine,phase=='install'):
        reply=run('ip','netns','exec','sf-browser','unshare','-m','--propagation','private','/bin/sh','-ec',
            'mount --bind /tmp/sf-hosts /etc/hosts; cd /tmp; exec setpriv --reuid=13000 --regid=13000 --clear-groups --bounding-set=-all --no-new-privs env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -IB /tmp/sf-code/worker.py',
            input=json.dumps(packet).encode(),out=True,seconds=1600)
    need(len(reply)<400,'worker-reply');return checked_browser(phase=='install',json.loads(reply))


def component_header(label):
    need(label in ('install','restart','stopped-copy'),'component-stage')
    return {'schema':'seafile-component-only-v2','componentOnly':True,'treeFormat':FORMAT,'stage':label}


def publish_component(work,label,prior,rev,p,store,mail_tree,issuer,frozen,w):
    # Fixed component namespace and fields; no case/invocation ID, appliance
    # assertions, phase-result filenames or caller-supplied output type.
    record=json.dumps({**component_header(label),'prior':prior,'revision':rev,'bundle':BUNDLE,
        'projection':sha(json.dumps(p,sort_keys=True).encode()),'stoppedInstall':store,'mailStore':mail_tree,
        'nativeCredentialState':issuer,'frozenRestartSource':frozen,'browser':checked_browser(label=='install',w)},sort_keys=True).encode()
    born(work/(label+'.component-witness'),record);return sha(record)


def inside(b,pw,work,rev,outer):
    need(os.getpid()==1 and os.getuid()==0 and os.geteuid()==0 and len(outer.split(','))==4 and
         all(a!=b for a,b in zip(namespaces().split(','),outer.split(','))) and
         all(int(row.split()[1])!=0 for row in Path('/proc/self/uid_map').read_text().splitlines()) and
         git('rev-parse','HEAD')==rev and not os.path.lexists(work),'mapped-isolation');scope()
    os.umask(0o077);os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4]);stage('private-namespaces');isolate(pw)
    stage('public-closure');public_tree(b);ids=dict(l.split('\t') for l in (b/'images.tsv').read_text().splitlines())
    work.mkdir(mode=0o700);intent=work/'component-only.intent';born(intent,('seafile-v4-native-component-only\n'+rev+'\n'+BUNDLE+'\n').encode())
    engine=Engine(b,work);stage('local-images-and-networks');engine.load(ids)
    # Even preflight/tool failure is terminal for this new work name. Do not remove an intent.
    stage('commission-v4');prepare(b,work);p,creds,native=original()
    for name in ('sf-records','sf-files'):
        d=work/name;d.mkdir();os.chown(d,13000,13000);t=Path('/tmp')/name;t.mkdir();run('mount','--bind',d,t)
    pins={};prior=None;source_pin=None;mail_tree=store=issuer=frozen=None
    for phase,label in [('install','install'),('reboot','restart'),('restore','stopped-copy')]:
        first=phase=='install'; stage(label+'-admission')
        born(work/(label+'.component-intent'),json.dumps({'componentOnly':True,'stage':label,'prior':prior}).encode())
        if phase=='restore':
            # No processes remain on source; mount a DIFFERENT directory, copied
            # while INSTALL was stopped. Never copy newer restart effects onto it.
            frozen=tree(SITE);run('umount',SITE)
            src=work/'original';run('mount','--bind',src,src);run('mount','-o','remount,bind,ro,nodev,nosuid',src)
            run('mount','--bind',work/'copy',SITE)
        if not first:
            source=(work/'install.component-witness').read_bytes();src_record=json.loads(source)
            need(sha(source)==source_pin and component_header('install').items()<=src_record.items() and
                 src_record['browser']['identity']==pins['install'] and src_record['browser']['file']==pins['file'] and
                 src_record['nativeCredentialState']==issuer and src_record['stoppedInstall']==store and src_record['mailStore']==mail_tree and
                 digest(work/'original-projection.json')==src_record['projection'] and json.loads((work/'original-projection.json').read_bytes())==p,'source-witness')
            if phase=='restore':
                prev=(work/'restart.component-witness').read_bytes();record=json.loads(prev)
                need(sha(prev)==prior and component_header('restart').items()<=record.items() and record['prior']==source_pin and
                     record['browser']=={'identity':pins['reboot'],'file':pins['file']},'restart-witness')
                verify_copy(src,SITE,frozen,store)  # mounted target vs actual read-only restart source
            else:need(tree(SITE)==store,'original-stopped-store')
            need(tree(SITE/'volumes/mail-store')==mail_tree,'original-mail-store')
            run(TOOLS/'site-commission','verify',SITE);need((SITE/'site-id').read_text().strip()==p['site'] and digest(SITE/'commission.policy')==p['policySha256'],'original-policy')
        engine.start(first,lambda n:stage(label+'-'+n))
        stage(label+'-original-tls');end=time.monotonic()+45
        while True:
            try:eps,mail,roots=pki();break
            except FileNotFoundError:
                if not first or time.monotonic()>=end:raise
                time.sleep(.5)
        if first:
            p.update(endpoints=eps,mail=mail);born(work/'original-projection.json',json.dumps(p,sort_keys=True).encode())
        else:
            need(eps==p['endpoints'] and mail==p['mail'],'original-issuance')
        stage(label+'-browser');w=browser(engine,phase,p,creds,native,roots,pins,original_issuer=issuer)
        if first:creds=None; pins={'file':w['file'],'install':w['identity']}
        else:
            need(w['file']==pins['file'],'file-changed');engine.no_mail()
            if phase=='reboot':pins['reboot']=w['identity']
        stage(label+'-issuer-readback');observed=keycloak_witness(engine,p)
        if first:issuer=observed
        else:need(observed==issuer,'credential-change')
        stage(label+'-stop');engine.stop();run('sync','-f',SITE)
        if first:
            store=tree(SITE);mail_tree=tree(SITE/'volumes/mail-store');stage('independent-copy')
            cp=work/'copy';cp.mkdir();run('rsync','-aHAX','--numeric-ids',str(SITE)+'/',str(cp)+'/',seconds=900);run('sync','-f',cp)
            verify_copy(SITE,cp,store,store)  # re-read source after rsync as well as the new copy
        if phase=='restore':verify_unchanged(work/'original',frozen)
        prior=publish_component(work,label,prior,rev,p,store,mail_tree,issuer,frozen,w)
        if first:source_pin=prior
        print('seafile-component-only-'+label+'-ok',flush=True)


def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));need(__debug__ and len(sys.argv)>=6,'usage');op,rev,*args=sys.argv[1:];b,pw,work=map(Path,args[:3]);tail=args[3:]
    if op=='_component':
        need(len(tail)==2 and tail[0]=='--slot-and-notice-approved','inside-arguments');inside(b,pw,work,rev,tail[1]);return
    need((op=='admit' and not tail) or (op=='fresh' and tail==['--slot-and-notice-approved']),'operation')
    stage('read-only-admission');admit(b,pw,work,rev)
    if op=='admit':print('seafile-v4-component-preflight-ok (no effects)');return
    stage('component-scope');scope();out=namespaces();env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','LC_ALL':'C'}
    # Private PID 1 stops all descendants on error/timeout, including local conmon.
    os.execve('/usr/bin/timeout',['timeout','-k','15','7200','/usr/bin/unshare','-r','--map-auto','-nmpif','--mount-proc','--kill-child',
        '--propagation','private','/usr/bin/python3','-IB',__file__,'_component',rev,b,pw,work,*tail,out],env)


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        # Only static source-owned labels. Never echo a CLI exception, native logs or argv.
        reason=str(e) if isinstance(e,Refusal) else 'refused'
        print('seafile-component-stop:',STEP,reason,file=sys.stderr);sys.exit(1)
