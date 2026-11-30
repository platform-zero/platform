#!/usr/bin/env python3
"""Throwaway public source projection; no VM, Chromium, product, socket, site or receipts.
Only the console/machine/TLS, native Forgejo binary and Playwright I/O are modeled.
Do not add this control, its fake module or machine hooks to the signed case closure.
"""
import asyncio
from contextlib import nullcontext, asynccontextmanager, contextmanager, redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
PATCHES = ROOT/'qualification/coordination/browser-audit/proposals'
KEY = 'forgejo--workflow--web--browser'
HOST = 'forgejo.p0.home.arpa'
ROLES = ('owner','collaborator','nonmember')
PEOPLE = ('fjowner','fjcollab','fjvisitor')
HEX = lambda b: hashlib.sha256(b).hexdigest()
CA = b'-----BEGIN CERTIFICATE-----\nb2ZmbGluZQ==\n-----END CERTIFICATE-----\n'
LEAF = b'offline peer, not an X.509 object'
SITE = '02020202-0202-4202-8202-020202020202'


def need(b):
    if not b: raise AssertionError('offline Forgejo control refused')


def apply_sources(stage):
    def copy(name):
        p=stage/name; p.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(ROOT/name,p)
    for f in ('forgejo-fresh-roster.patch','forgejo-v2-binding.patch'):
        diff=PATCHES/f
        for s in diff.read_text().splitlines():
            if s.startswith('--- a/'): copy(s[6:])
        subprocess.run(['git','apply',str(diff)],check=True,cwd=stage)
    for name in ('image/ovmf_test.py','image/cold-site.py'): copy(name)
    manifest=stage/'qualification/cases/manifest.json'; suite=manifest.parents[1]; doc=json.loads(manifest.read_bytes())
    row,=[r for r in doc['cases']+doc['applianceCases'] if (r['serviceId'],r['variant'])==('forgejo','BROWSER')]
    names=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
    for n in names:
        if not (suite/n).exists(): copy('qualification/'+n)
    pins=''.join(f'{n}\t{HEX((suite/n).read_bytes())}\n' for n in names)
    return HEX(manifest.read_bytes()),HEX(pins.encode())


def bash(script,args=(),*,ok=True,env=None):
    # Synthetic inputs only; discard shell diagnostics and artifact contents on failure.
    result=subprocess.run(['bash','-c','set -euo pipefail; umask 077\n'+script,'control',*args],
                          capture_output=True,env=env)
    need((result.returncode==0)==ok); return result.stdout


def console(stage,tmp,work,pw,notice,policy):
    """Run the proposed parser, guarded native issuer, owner-result handoff and actual
    observer's Perl frame encoder in scratch. No enrollment, root login or mount."""
    site=tmp/'model'; site.mkdir(); kit=tmp/'console'; kit.mkdir(mode=0o700); b=kit/'bin'; b.mkdir()
    policy_file=site/'commission.policy'
    subprocess.run([sys.executable,'-B',stage/'image/commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid',
                    '--planka-notice',notice,'--forgejo-roster',policy_file],check=True)
    need(policy_file.read_bytes()==policy and b'qbittorrent=not-accepted\n' in policy)
    parser=(stage/'image/guest/site-commission.sh').read_text(); validate=parser[parser.index('declare -A people'):parser.index('has_site_history()')]
    pre="fail() { exit 1; }; export LC_ALL=C\n"+validate
    for bad in (policy.replace(b'FORGEJO1',b'UNKNOWN1'),policy.replace(b'forgejo-roster=owner-collaborator-nonmember',b'wiki-roster=on'),
                policy.replace(b'nonmember\n',b'nonmember\nowner-mail=private-delivery\n')):
        p=kit/'invalid';p.write_bytes(bad);bash(pre+'validate "$1"',[p],ok=False)
    need(bash(pre+'validate "$1"; printf %s "$forgejo_roster"',[policy_file])==b'enrolled')
    # Guest value lookup uses the same parser; site envelope/owner/mount checks
    # belong to the unavailable VM. Never address the real /var/lib/p0.
    comm=b/'commission';comm.write_text('#!/bin/bash\nset -eu\n'+pre+'[[ $1 == value && $3 == forgejo-roster ]]; validate "$2/commission.policy"; printf %s "$forgejo_roster"\n');comm.chmod(0o700)
    boot=site/'volumes/forgejo-bootstrap'; boot.mkdir(parents=True); state=site/'initializers'; state.mkdir();
    unit='p0v3-vm-forgejo-owner-init';ident=HEX(b'fixture process identity');plan=kit/'initializers.tsv'
    plan.write_text(unit+'\t'+ident+'\n');shutil.copyfile(plan,state/'plan.tsv');(state/(unit+'.started')).write_text(ident+'\n')
    stub=b/'forgejo';stub.write_text('''#!/usr/bin/env python3
import sys,hashlib,json,pathlib
args=sys.argv[1:]; name=args[args.index('--username')+1]
assert name in ('fjowner','fjcollab','fjvisitor') and args==['--work-path','/data','--config','/etc/forgejo/app.ini','admin','user','create','--username',name,'--email',name+'@localhost.invalid','--random-password','--random-password-length','64','--admin=false','--must-change-password=true']
p=("test-'\\\\-"+name).ljust(64,'x'); store=pathlib.Path(sys.argv[0]).parent/'users'; users=json.loads(store.read_bytes()) if store.exists() else {};assert name not in users
users[name]={'first':True,'pw':hashlib.sha256(p.encode()).hexdigest()};store.write_text(json.dumps(users))
print("generated random password is '"+p+"'");print("New user '"+name+"' has been successfully created!")
''');stub.chmod(0o700)
    compiler=(stage/'compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt').read_text(); start=compiler.index('if [ "${\'$\'}{P0_FORGEJO_ROSTER:-off}"');end=compiler.index('""".trimIndent()',start)
    issue=compiler[start:end].replace("${'$'}",'$').replace('/bootstrap',str(boot)).replace('/usr/local/bin/forgejo',str(stub)); prefix='set -C; sync() { :; }; '
    bash(prefix+issue);need(not list(boot.iterdir())); bash(prefix+'P0_FORGEJO_ROSTER=mixed; '+issue,ok=False)
    bash(prefix+'P0_FORGEJO_ROSTER=fresh-disposable-v1; '+issue);bash(prefix+'P0_FORGEJO_ROSTER=fresh-disposable-v1; '+issue,ok=False)
    (state/(unit+'.completed')).write_text(ident+'\n');(pw/'state').write_text(json.dumps({'users':json.loads((b/'users').read_text()),'writes':[],'denied':[]}))
    # Run actual role selection, CLI ACK parser, one-use marker and exclusive
    # destination publish. Replace only trusted-console UID/mount/ownership facts.
    owner=(stage/'image/guest/owner-access.sh').read_text(); owner=owner[owner.index('case $1 in'):]
    meta='''stat() { local f=${!#}; case $2 in
'%u:%g:%a') case $f in */forgejo-people) printf '1000:1000:';; *) printf '0:0:';; esac; command stat -c %a -- "$f";;
'%u:%a:%h') printf '1000:'; command stat -c %a:%h -- "$f";; *) command stat "$@";; esac; }
'''
    access=b/'owner-access';access.write_text('#!/bin/bash\nset -euo pipefail; umask 077; export LC_ALL=C\nfail(){ exit 1; }; site='+str(site)+'\n'+meta+
        owner.replace('/usr/libexec/p0/site-commission',str(comm)).replace('/usr/share/p0/initializers.tsv',str(plan)));access.chmod(0o700)
    observer=(stage/'image/tests/private-browser-transport.sh').read_text(); start=observer.index('forgejo_handoff()');handoff=observer[start:observer.index('\n}',start)+2].replace('/usr/libexec/p0/owner-access',str(access))
    perl=observer.split("<<'PERL'\n",1)[1].split('if (defined $public_pins)',1)[0];(kit/'codec.pl').write_text(perl)
    ca=kit/'ca';ca.write_bytes(CA)
    def frame(phase):
        # Physical serial I/O replaced with a scratch regular file. Use actual
        # guest payload collection and the actual binary frame encoder, not JSON success.
        hand=kit/'frame'; serial=kit/'serial';serial.write_bytes(b'')
        script=handoff+'\nprivate=$1; ca=$2; phase=$3; site_id=$4; policy_hash=$5; leaf=$6; forgejo_handoff'
        hand.write_bytes(bash(script,[str(kit),str(ca),phase,SITE,HEX(policy),HEX(LEAF)]))
        subprocess.run(['/usr/bin/perl',kit/'codec.pl',serial,'127.0.0.1',hand,'J' if phase=='first-use' else 'K'],check=True,capture_output=True)
        data=serial.read_bytes();serial.unlink();need(not hand.exists());return data
    return frame


def jvm_selector(stage, args):
    # Optional check of the actual outer v2 MainKt using only locally cached
    # suite/compiler jars: one bounded compilation, no Gradle daemon or acquisition.
    cache=Path.home()/'.gradle/caches/modules-2/files-2.1'
    def jar(group,name,ver):
        found=list((cache/group/name/ver).glob('*/'+name+'-'+ver+'.jar'))
        need(len(found)==1); return str(found[0])
    def kotlin(name,ver='2.2.20'):return jar('org.jetbrains.kotlin',name,ver)
    deps=[kotlin('kotlin-stdlib'),jar('org.jetbrains','annotations','13.0')]+[
        jar('org.jetbrains.kotlinx','kotlinx-serialization-'+a+'-jvm','1.9.0') for a in ('json','core')]
    tools=deps+[kotlin(n) for n in ('kotlin-compiler-embeddable','kotlin-script-runtime','kotlin-daemon-embeddable')]+[
        kotlin('kotlin-reflect','1.6.10'),jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.8.0')]
    out=stage/'classes'; src=stage/'qualification/src/main';shutil.copytree(ROOT/'qualification/src/main',src,dirs_exist_ok=True,
        ignore=lambda directory,names:[n for n in names if n.endswith('.kt') and (src/Path(directory).relative_to(ROOT/'qualification/src/main')/n).exists()])
    java='/usr/lib/jvm/java-21-openjdk-amd64/bin/java'; need(Path(java).is_file())
    subprocess.run([java,'-XX:ActiveProcessorCount=2','-Xmx620m','-cp',os.pathsep.join(tools),'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
        '-jvm-target','21','-no-stdlib','-no-reflect','-Xplugin='+kotlin('kotlin-serialization-compiler-plugin-embeddable'),
        '-classpath',os.pathsep.join(deps),'-d',out,*src.rglob('*.kt')],check=True,timeout=150)
    subprocess.run([java,'-XX:ActiveProcessorCount=2','-Xmx192m','-cp',os.pathsep.join([str(out),*deps]),
        'net.datamancy.acceptance.MainKt','check-appliance-browser-case',stage/'qualification/cases/manifest.json',KEY,*args],
        check=True,timeout=20)


def selected(stage,manifest,closure,tmp,root,pw,notice,elf):
    args=[str(tmp/'unused.qcow2'),HEX(b'no release selected'),str(root),str(elf),HEX(elf.read_bytes()),str(pw),str(notice),'--no-effects']
    if sys.argv[1:]==['--jvm']:jvm_selector(stage,args)
    runner=runpy.run_path(str(stage/'qualification/scripts/qualified-runner.py'))
    return runner['appliance_browser'](['--check-appliance-browser',KEY,manifest,closure,*args])


class Peer:
    def wrap_socket(self,sock,server_hostname):need(server_hostname==HOST);return nullcontext(self)
    def getpeercert(self,binary_form=False):return LEAF if binary_form else {'subjectAltName':[('DNS',HOST)]}


def run_host(tr, cmd, phase, root, frame, source, worker):
    work=root/phase;work.mkdir(mode=0o700,exist_ok=True); args=SimpleNamespace(boot_seconds=5,runner_seconds=30,forgejo=True,searxng=False)
    ns=tr['namespace_command'](args,work,Path(cmd[8]),phase,root,cmd[6],list(cmd),source or '-')
    need(ns[:2]==['unshare','-Urnmpf'] and '--forgejo' in ns)
    class IO:
        def close(self): pass
        async def wait_closed(self): pass
    async def connect(path,budget):
        need(path==work/'browser.sock');reader=asyncio.StreamReader();reader.feed_data(frame);return reader,IO()
    @asynccontextmanager
    async def listener(): yield
    async def listen(_,host,port,**kw): need((host,port)==('127.0.0.1',443));return listener()
    async def child(*argv,**kw):
        prefix=('unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--');need(argv[:len(prefix)]==prefix and list(argv[len(prefix):-1])==list(cmd) and argv[-1]==(source or '-'))
        proc=SimpleNamespace(returncode=None)
        async def communicate(raw):
            # Execute the selected Python entry. Only external namespace, TLS
            # peer and NSS tools are simulated. Real /usr/bin/node and private pipes.
            g=worker['guest']; need(Path(cmd[2])==Path(worker['__file__']))
            def local(*params):
                if params[0]=='/usr/bin/ip':return b'[{"ifname":"lo","flags":["LOOPBACK","UP"]}]'
                need(params[0]=='/usr/bin/certutil');return b''
            with patch.dict(g.bind_namespace.__globals__,local_command=local),patch.object(g,'local_command',local),patch.object(g,'trust_context',lambda p:Peer()),patch('socket.create_connection',lambda target,timeout:nullcontext() if target==('127.0.0.1',443) else None):
                worker['main'](list(argv[len(prefix)+3:]),io.BytesIO(raw));proc.returncode=0
        proc.communicate=communicate;return proc
    # No other process is allowed; only the Python worker's own pinned child driver runs.
    env=tr['main'].__globals__
    with patch.dict(env,namespace_setup=lambda w,n,mail:need(w==work and not mail),connect=connect),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',child),patch.object(sys,'argv',ns[ns.index('--isolated')-1:]):
        need(tr['main']()==0)


def run():
    with tempfile.TemporaryDirectory(prefix='forgejo-source-') as d:
        t=Path(d);stage=t/'src';stage.mkdir();manifest,closure=apply_sources(stage)
        root=t/'case';pw=t/'node_modules/playwright';pw.mkdir(parents=True);shutil.copyfile(Path(__file__).with_name('forgejo_playwright_double.cjs'),pw/'index.js')
        elf=t/'inert';elf.write_bytes(b'\x7fELF-not-a-browser');elf.chmod(0o700);notice=t/'notice';notice.write_text('Offline control only; no acceptance.\n')
        cmds=selected(stage,manifest,closure,t,root,pw,notice,elf);need(not root.exists() and len(cmds)==3)
        work=root/'vm';work.mkdir(parents=True,mode=0o700);sys.path.insert(0,str(stage/'image'))
        try:tr=runpy.run_path(str(stage/'image/test-private-browser-transport.py'))
        finally:sys.path.pop(0)
        policy=tr['policy'](notice,forgejo=True,accepted=False); frames=console(stage,t,work,pw,notice,policy)
        worker=runpy.run_path(cmds[0][2]); snapshots=[]; saved=work/'saved-source'; observations=[]
        src=pw/'state'; target=pw/'restored'; image=t/'model-image'; image.write_bytes(b'not a disk')
        class Sink:
            # External receipt/lease boundary: capture only digests in memory. Never
            # invoke an evidence writer, set verified flags, or issue a phase receipt.
            binding={'case':KEY,'policySha256':HEX(policy)}; image_sha=HEX(image.read_bytes())
            def begin(self,p): need(tr['PHASES'][len(observations)]==p)
            @contextmanager
            def source_fence(self,path):
                need(path==src and not path.samefile(target)); before=HEX(path.read_bytes())
                yield
                need(HEX(path.read_bytes())==before)
            def completed(self,p,sitepin,witness,sourcepin,*,forgejo):
                need(sitepin==HEX((work/'site-custody.json').read_bytes()) and
                     sourcepin==(HEX(src.read_bytes()) if p=='restore' else None) and
                     (not observations or forgejo==observations[0][0]) and witness not in [x[1] for x in observations]); observations.append((forgejo,witness))
        def cold_copy(_,path,seconds):
            need(path==src and not target.exists());shutil.copyfile(path,target)
            return target,tr['file_identity'](src),HEX(src.read_bytes())
        def machine(args,img,browser,phase_dir,disk,uuid,commission,cmd,*,phase,custody_root,policy_sha,forgejo_pin):
            i=len(observations);need(custody_root==work and phase_dir==work/phase and list(cmd)==list(cmds[i]) and
                commission==(policy if i==0 else None) and policy_sha==HEX(policy) and
                forgejo_pin==(observations[0][0] if i else '-') and disk==(target if i==2 else src))
            if i==2:(pw/'use-restored').touch(exist_ok=False)
            before=json.loads(disk.read_bytes()); run_host(tr,cmd,phase,work,frames(phase),forgejo_pin,worker)
            state=json.loads(disk.read_bytes());need(state['repo']['author']=='fjcollab' and state['repo']['private'] and
                state['repo']['cid']=='81' and state['denied']==before['denied']+['fjvisitor']*2 and
                state['loginRedirects']==before.get('loginRedirects',0)+2 and len(state['writes'])==7)
            if i==0:snapshots.append(disk.read_bytes());shutil.copytree(work/'forgejo',saved)
            else: need(state['writes']==before['writes'] and state['repo']==before['repo'])
        args=SimpleNamespace(forgejo=True,run=work,planka_notice=notice,accept_disposable_qbt_notice=False,
                             playwright_module=pw,chromium_sha256=HEX(elf.read_bytes()),cold_seconds=5)
        with patch.dict(tr['cycle'].__globals__,cold_copy=cold_copy,run_phase=machine):
            tr['cycle'](args,image,elf,work,src,SITE,policy,case=Sink())
        need(len(observations)==3); original=observations[0][0]; (pw/'use-restored').unlink()
        # Replay the same read-only command on isolated copies of the original
        # custody; wrong author, foreign pin, and a page attempting a recovery
        # collaboration POST must each stop with no business write or readback.
        for kind in ('wrong-author','foreign-pin','recovery-write'):
            alternate=t/kind;alternate.mkdir(mode=0o700);shutil.copytree(saved,alternate/'forgejo');shutil.copyfile(work/'site-custody.json',alternate/'site-custody.json');(alternate/'site-custody.json').chmod(0o600)
            model=json.loads(snapshots[0]);
            if kind=='wrong-author': model['repo']['author']='fjvisitor'
            if kind=='recovery-write': model['recoveryWrite']=True
            (pw/'state').write_text(json.dumps(model));cmd=list(cmds[1]);cmd[5]=str(alternate/'forgejo');data=frames('reboot')
            with redirect_stderr(io.StringIO()):
                try:run_host(tr,cmd,'reboot',alternate,data,'0'*64 if kind=='foreign-pin' else original,worker)
                except (ValueError,RuntimeError,AssertionError):pass
                else:raise AssertionError('negative admitted')
            after=json.loads((pw/'state').read_bytes())
            need(not (alternate/'forgejo/reboot.readback').exists() and after['writes']==model['writes'])
            need((alternate/'forgejo/reboot.attempt').exists()==(kind!='foreign-pin'))
            if kind=='recovery-write':need(after.get('blocked')=={'path':'/fjowner/'+model['repo']['name']+'/settings/collaboration','method':'POST'})
            if kind=='wrong-author':need(after.get('lastIssueReader')=='fjcollab')
        print('OK: staged selector -> private host frame -> actual guest driver; INSTALL/reboot/restore, original comment and denial; 3 negatives. External I/O simulated.')

if __name__=='__main__':
    need(sys.argv[1:] in ([],['--jvm'])); run()
