#!/usr/bin/python3 -IB
"""Fresh native component only. Default operation is read-only admission; no resume mode."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE)) # only committed lane-local siblings under -IB
from admission import REPO, BUNDLE, ELF, RUNNERS, GIB, Refusal, admit, digest, git, need, public_tree, sha, source_closure
from engine import Engine, SITE, TOOLS, run
from network import listeners
from operator_policy import LOGINS, install_input, receipt, slot_custody
from state import born, keycloak_witness, original, pki, prepare, tree
from stopped_tree import FORMAT, policy_seals, verify_copy, verify_unchanged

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


def browser_custody(work):
    # These two host directories never come from the copied site. Commit to ALL
    # original role records, actions and the file oracle after the worker exits.
    return sha((tree(work/'sf-records')+tree(work/'sf-files')).encode('ascii'))


def browser(engine,phase,p,creds,native,roots,pins,*,original_issuer,work,custody_pin,approved):
    # Gate the only handoff, not merely its current caller. No relay/pipe,
    # credentials or repair on a refused preflight in either recovery phase.
    roles=('owner','reader','outsider')
    need(p['policySha256']==approved and tuple(p['actors'][r]['login'] for r in roles)==LOGINS and
         set(native)==set(roles) and {r:sha(v.encode('ascii')) for r,v in native.items()}==p['nativeCredentialSha256'],'original-handoff')
    if phase=='install':need(original_issuer is None and custody_pin is None and creds is not None,'install-handoff')
    else:
        need(phase in ('reboot','restore') and creds is None and isinstance(original_issuer,str) and
             re.fullmatch('[a-f0-9]{64}',original_issuer),'recovery-handoff')
        need(browser_custody(work)==custody_pin,'original-browser-custody')
        engine.no_mail()
        need(keycloak_witness(engine,p)==original_issuer,'issuer-state-changed')
    packet={'phase':phase,'p':p,'native':native,'roots':{k:v for k,v in roots.items() if k!='mail' or phase=='install'},
            'pins':pins,'browserPin':ELF}
    if phase=='install':packet['credentials']=creds
    encoded=json.dumps(packet).encode();need(len(encoded)<=16384,'worker-input-size')
    with listeners(engine,phase=='install'):
        reply=run('ip','netns','exec','sf-browser','unshare','-m','--propagation','private','/bin/sh','-ec',
            'mount --bind /tmp/sf-hosts /etc/hosts; cd /tmp; exec setpriv --reuid=13000 --regid=13000 --clear-groups --bounding-set=-all --no-new-privs env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -IB /tmp/sf-code/worker.py',
            input=encoded,out=True,seconds=1600)
    need(len(reply)<400,'worker-reply');return checked_browser(phase=='install',json.loads(reply))


def component_header(label):
    need(label in ('install','restart','stopped-copy'),'component-stage')
    return {'schema':'seafile-component-only-v3','componentOnly':True,'treeFormat':FORMAT,'stage':label}


def publish_component(work,label,prior,rev,p,store,mail_tree,issuer,frozen,w,custody_pin):
    # Fixed component namespace and fields; no case/invocation ID, appliance
    # assertions, phase-result filenames or caller-supplied output type.
    record=json.dumps({**component_header(label),'prior':prior,'revision':rev,'bundle':BUNDLE,
        'projection':sha(json.dumps(p,sort_keys=True).encode()),'stoppedInstall':store,'mailStore':mail_tree,
        'nativeCredentialState':issuer,'frozenRestartSource':frozen,'browserCustody':custody_pin,'browser':checked_browser(label=='install',w)},sort_keys=True).encode()
    born(work/(label+'.component-witness'),record);return sha(record)


def inside(b,pw,work,rev,outer,binding_pin):
    need(os.getpid()==1 and os.getuid()==0 and os.geteuid()==0 and len(outer.split(','))==4 and
         all(a!=b for a,b in zip(namespaces().split(','),outer.split(','))) and
         all(int(row.split()[1])!=0 for row in Path('/proc/self/uid_map').read_text().splitlines()) and
         git('rev-parse','HEAD')==rev and not os.path.lexists(work),'mapped-isolation');scope()
    os.umask(0o077);os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4])
    with slot_custody(work) as custody, ExitStack() as lifetime:
        component_lifecycle(b,pw,work,rev,custody,lifetime,binding_pin)


def component_lifecycle(b,pw,work,rev,custody,lifetime,binding_pin):
    stage('public-closure');source_closure();public_tree(b);ids=dict(l.split('\t') for l in (b/'images.tsv').read_text().splitlines())
    stage('install-policy-admission')
    approved,policy=install_input(custody,work,rev,binding_pin,qbt_required='qbt-legal' in (b/'site-policy.list').read_text().splitlines())
    stage('private-namespaces');isolate(pw)
    intent=work/'component-only.intent';born(intent,('seafile-v4-native-component-only\n'+rev+'\n'+BUNDLE+'\n'+approved+'\n').encode())
    engine=Engine(b,work);stage('local-images-and-networks');engine.load(ids)
    # Even preflight/tool failure is terminal for this new work name. Do not remove an intent.
    stage('commission-v4');prepare(b,work,policy,approved);del policy
    for name in ('sf-records','sf-files'):
        d=work/name;d.mkdir();os.chown(d,13000,13000);t=Path('/tmp')/name;t.mkdir();run('mount','--bind',d,t)
    run_phases(work,rev,lifetime,engine,approved,*original(approved))


def mount_copy(work):
    src=work/'original';need(SITE.samefile(src),'restart-source-mount')
    run('umount',SITE);run('mount','--bind',src,src);run('mount','-o','remount,bind,ro,nodev,nosuid',src)
    run('mount','--bind',work/'copy',SITE)
    need(SITE.samefile(work/'copy') and os.statvfs(src).f_flag & os.ST_RDONLY,'stopped-mount-fence')
    return SITE


def run_phases(work,rev,lifetime,engine,approved,p,creds,native):
    active=SITE;src=work/'original'
    pins={};prior=None;source_pin=None;mail_tree=store=issuer=frozen=custody_pin=None
    for phase,label in [('install','install'),('reboot','restart'),('restore','stopped-copy')]:
        first=phase=='install'; stage(label+'-admission')
        born(work/(label+'.component-intent'),json.dumps({'componentOnly':True,'stage':label,'prior':prior}).encode())
        if phase=='restore':
            # No processes remain on source; mount a DIFFERENT directory, copied
            # while INSTALL was stopped. Never copy newer restart effects onto it.
            need(active.samefile(src),'restart-source-mount');verify_unchanged(active,frozen,src_seals)
            active=mount_copy(work)
        if not first:
            source=(work/'install.component-witness').read_bytes();src_record=json.loads(source)
            need(sha(source)==source_pin and component_header('install').items()<=src_record.items() and
                 src_record['browser']['identity']==pins['install'] and src_record['browser']['file']==pins['file'] and
                 src_record['nativeCredentialState']==issuer and src_record['stoppedInstall']==store and src_record['mailStore']==mail_tree and
                 digest(work/'original-projection.json')==src_record['projection'] and json.loads((work/'original-projection.json').read_bytes())==p,'source-witness')
            if phase=='restore':
                prev=(work/'restart.component-witness').read_bytes();record=json.loads(prev)
                need(sha(prev)==prior and component_header('restart').items()<=record.items() and record['prior']==source_pin and
                     record['frozenRestartSource']==frozen and record['browserCustody']==custody_pin and record['browser']=={'identity':pins['reboot'],'file':pins['file']},'restart-witness')
                verify_copy(src,active,frozen,store,src_seals,copy_seals)
            else:
                need(src_record['browserCustody']==custody_pin and active.samefile(src),'restart-source-mount');verify_unchanged(active,store,src_seals)
            need(tree(active/'volumes/mail-store')==mail_tree,'original-mail-store')
            need((active/'site-id').read_text().strip()==p['site'] and p['policySha256']==approved,'original-site')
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
        stage(label+'-browser');w=browser(engine,phase,p,creds,native,roots,pins,original_issuer=issuer,
            work=work,custody_pin=custody_pin,approved=approved)
        if first:creds=None; pins={'file':w['file'],'install':w['identity']}
        else:
            need(w['file']==pins['file'],'file-changed');engine.no_mail()
            if phase=='reboot':pins['reboot']=w['identity']
        stage(label+'-issuer-readback');observed=keycloak_witness(engine,p)
        if first:issuer=observed
        else:need(observed==issuer,'credential-change')
        stage(label+'-stop');engine.stop(recovery=not first);run('sync','-f',active)
        if first:
            store=tree(active);mail_tree=tree(active/'volumes/mail-store');stage('independent-copy')
            cp=work/'copy';cp.mkdir();run('rsync','-aHAX','--numeric-ids',str(active)+'/',str(cp)+'/',seconds=900);run('sync','-f',cp)
            # Hold leases through the underlying directory, NOT through the
            # SITE bind mount that must be unmounted before stopped-copy.
            src_seals=lifetime.enter_context(policy_seals(work/'original',approved))
            copy_seals=lifetime.enter_context(policy_seals(cp,approved))
            verify_copy(active,cp,store,store,src_seals,copy_seals)
        if phase=='reboot':frozen=tree(active,src_seals)  # seal BEFORE publishing restart, not at copy admission
        if phase=='restore':verify_unchanged(work/'original',frozen,src_seals)
        custody_pin=browser_custody(work)
        prior=publish_component(work,label,prior,rev,p,store,mail_tree,issuer,frozen,w,custody_pin)
        if first:source_pin=prior
        print('seafile-component-only-'+label+'-ok',flush=True)


def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));need(__debug__ and len(sys.argv)>=6,'usage');op,rev,*args=sys.argv[1:];b,pw,work=map(Path,args[:3]);tail=args[3:]
    fresh_args=len(tail)>=3 and tail[:2]==['--fresh-slot-approved','--admission-sha256'] and re.fullmatch('[0-9a-f]{64}',tail[2])
    if op=='_component':
        need(fresh_args and len(tail)==4,'inside-arguments');inside(b,pw,work,rev,tail[3],tail[2]);return
    need((op=='admit' and len(tail)==2 and tail[0]=='--approved-policy-sha256') or
         (op=='fresh' and fresh_args and len(tail)==3),'operation')
    binding=receipt(work,rev,tail[1]) if op=='admit' else None
    stage('read-only-admission');admit(b,pw,work,rev)
    if op=='admit':sys.stdout.buffer.write(binding);return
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
