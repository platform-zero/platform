"""Run the proposed v2 host phase command, guest frame producer, worker and JS driver.
External systemd/owner-access, virtio, namespace/TLS/Chromium/product are doubles;
there is no site allocation, login, legal acceptance, VM or outer appliance receipt.
"""
import asyncio
import base64
from contextlib import asynccontextmanager, nullcontext
import io
import hashlib
import json
import os
from pathlib import Path
import pty
import resource
import runpy
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import tty
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from mastodon_source_tree import QUAL, REPO, stage
from mastodon_worker_io import CA, LEAF


def sha(data): return hashlib.sha256(data).hexdigest()


def guest_frame(tree, boot, site, site_id, policy, slots):
    """Run the exact proposed guest roster packer AND its checked Perl virtio encoder.
    No sockets/guest commands. PTY only receives the first bounded frame (no opens).
    The doubles expose original slots on INSTALL only; even asking later fails.
    """
    src=(tree/'image/tests/private-browser-transport.sh').read_text()
    body=src[src.index('mastodon_handoff() {'):src.index('\npublic_pins=()',src.index('mastodon_handoff() {'))]
    shell=r'''
set -eu; umask 077; phase=$1; site=$2; private=$site; site_id=$3; policy_hash=$4; leaf=$5; ca=$site/ca
function /usr/libexec/p0/site-commission() { [[ $* == "value $site mastodon-roster" ]]; printf enrolled; }
function /usr/libexec/p0/owner-access() { [[ $phase == first-use && $2 == "$private/actor" ]]; cp "$site/$1.in" "$2"; }
timeout() {
  case "$*" in
    '5 systemctl is-active --quiet p0v3-vm-'*.service) return 0;;
    '5 podman inspect --format {{json .Config.Cmd}} p0v3-vm-mastodon-rss-publisher') printf '%s' '["-I","/usr/local/libexec/p0-rss/publisher.py","serve-disabled"]';;
    *) exit 1;;
  esac
}
'''
    if slots:
        for service, email, slot in zip(('mastodon','mastodon-recipient-password','mastodon-outsider-password'),
                ('labowner@p0.invalid','socialrecipient@localhost.invalid','socialoutsider@localhost.invalid'),slots,strict=True):
            (site/(service+'.in')).write_text('login='+email+'\ninitial-password='+slot+'\n')
    (site/'ca').write_bytes(CA)
    op=subprocess.check_output(['bash','-c',shell+body+'\nmastodon_handoff\nprintf %s "$op"','control',
        boot,site,site_id,policy,sha(LEAF)],stderr=subprocess.DEVNULL)
    for f in site.glob('*.in'): f.unlink()
    assert op==(b'S' if slots else b'T')
    perl=src.split(" <<'PERL'\n",1)[1].split('\nPERL\n',1)[0]
    master,slave=pty.openpty()
    try:
        tty.setraw(slave)
        with subprocess.Popen(['perl','-',os.ttyname(slave),'unused',site/'handoff',op.decode()],stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
            try:
                proc.stdin.write(perl.encode());proc.stdin.close()
                def take(count):
                    raw=b''
                    while len(raw)<count:
                        if not select.select([master],[],[],3)[0]: raise ValueError('guest frame not emitted')
                        raw+=os.read(master,count-len(raw))
                    return raw
                header=take(9); n=int.from_bytes(header[5:],'big')
                assert header[:5]==op+b'\x00'*4 and 0<n<=16384
                return header+take(n)
            finally: proc.terminate()
    finally: os.close(master);os.close(slave)


class NullTX:
    def close(self): pass
    async def wait_closed(self): pass


def host_argv(tr,args,browser,phase,work,command,policy):
    """Intercept the two OS launches in run_phase, without running a VM or
    synthesizing shutdown/initializer/receipt evidence. Use its actual argv."""
    class Captured(Exception): pass
    ns=[]
    def capture(words,**kwargs):
        if words[0]=='qemu-system-x86_64':
            values={s.partition('binary:')[2].partition('=')[0]:base64.b64decode(s.partition('binary:')[2].partition('=')[2])
                    for s in words if isinstance(s,str) and s.startswith('type=11,value=io.systemd.credential.binary:')}
            unit=values['systemd.extra-unit.p0-cold-observe.service'].decode()
            assert unit.split('ExecStart=')[1].splitlines()[0].endswith(' mastodon')
            assert values['p0-cold-script']==tr['GUEST'].read_bytes() and ('p0-commission-v1' in values)==(phase=='first-use')
            if phase=='first-use': assert sha(values['p0-commission-v1'])==policy
            return nullcontext(SimpleNamespace(stdout=io.BytesIO(),poll=lambda:1))
        assert words[0]=='unshare' and '--isolated' in words
        ns.extend(words[words.index('--isolated')-1:]);raise Captured
    # Empty public firmware-file stand-in; no disk or firmware is opened by a guest.
    (work/'OVMF_VARS_4M.fd').touch()
    with patch.dict(tr['run_phase'].__globals__,FIRMWARE=work),patch.object(subprocess,'Popen',capture):
        try:
            tr['run_phase'](args,work/'no-image',browser,work,work/'no-disk','offline',
                tr['policy'](args.planka_notice,social=True) if phase=='first-use' else None,command,
                phase=phase,custody_root=args.run,policy_sha=policy)
        except Captured: pass
    assert ns and ns[-len(command):]==command
    return ns


def host_entry(tr,args,browser,phase,frame,command,policy):
    """--isolated dispatch with the real handoff framing, mode guard and subprocess protocol.
    Stub ONLY external namespace setup, start_server/connect, and the uid-map process launcher.
    The launcher starts the requested worker in isolated Python via the OS-I/O shim.
    """
    work=args.run/phase; work.mkdir(mode=0o700)
    @asynccontextmanager
    async def listener(): yield
    async def start(handler,host,port,**kwargs):
        assert host=='127.0.0.1' and port==443; return listener()
    async def connect(p):
        assert p==work/'browser.sock'; reader=asyncio.StreamReader(); reader.feed_data(frame)
        return reader, NullTX()
    orig_spawn=asyncio.create_subprocess_exec
    async def child(*argv,**kwargs):
        cut=argv.index('--')+1
        assert argv[:cut]==('unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--')
        assert list(argv[cut:])==command and command[:2]==['/usr/bin/python3','-IB'] and Path(command[2]).name=='guest_mastodon_worker.py'
        return await orig_spawn(*command[:2],str(REPO/QUAL/'tests/mastodon_worker_io.py'),*command[2:],**kwargs)
    argv=host_argv(tr,args,browser,phase,work,command,policy)
    def ns(w,net,mail): assert (w,net,mail)==(work,os.readlink('/proc/self/ns/net'),False)
    previous=os.umask(0o077)
    try:
        with patch.dict(tr['isolated'].__globals__,namespace_setup=ns),patch.object(asyncio,'start_server',start),\
             patch.object(asyncio,'open_unix_connection',connect),patch.object(asyncio,'create_subprocess_exec',child),\
             patch.object(resource,'setrlimit') as limits,patch.object(sys,'argv',argv):
            result=tr['main']()
            limits.assert_called_once_with(resource.RLIMIT_CORE,(0,0))
            return result
    finally: os.umask(previous)


class IntegratedSocial(unittest.TestCase):
    def test_host_to_stock_composer_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); tree=base/'checkout'; stage(tree)
            with patch.object(sys,'path',[str(tree/'image'),*sys.path]): tr=runpy.run_path(str(tree/'image/test-private-browser-transport.py'))
            worker=runpy.run_path(str(tree/QUAL/'runners/guest_mastodon_worker.py'))
            elf=base/'unexecuted'; elf.write_bytes(b'\x7fELFfake byte identity only');elf.chmod(0o500)
            mod=base/'playwright';mod.mkdir();shutil.copy(REPO/QUAL/'tests/mastodon_playwright_double.cjs',mod/'index.js')
            notice=base/'notice';notice.write_text('Offline parser control.\n')
            run=base/'private';run.mkdir(mode=0o700)
            args=SimpleNamespace(run=run,playwright_module=mod,planka_notice=notice,chromium_sha256=sha(elf.read_bytes()),
                mastodon=True,wikijs=False,searxng=False,account_ui_readback=False,accept_disposable_qbt_notice=False,
                no_issuer_trace=True,boot_seconds=1,runner_seconds=20,init_grace_seconds=1,cpus=1,memory_mib=1)
            record=tr['policy'](notice,social=True,social_notice_accepted=False)
            self.assertIn(b'qbittorrent=not-accepted\n',record); policy=sha(record)
            op=base/'operator'; subprocess.run([sys.executable,'-IB',tree/'image/commission-policy.py','--owner-login','labowner',
                '--owner-email','labowner@p0.invalid','--mastodon-roster','--planka-notice',notice,op],check=True)
            self.assertEqual(op.read_bytes(),record)
            slots=[secrets.token_hex(32) for _ in range(3)]
            model=base/'model-device.json';accounts={name:dict(acct=name,email=email,id=str(601+i),slot=sha(secret.encode()))
                for i,(name,email,secret) in enumerate(zip(('labowner','socialrecipient','socialoutsider'),
                    ('labowner@p0.invalid','socialrecipient@localhost.invalid','socialoutsider@localhost.invalid'),slots,strict=True))}
            model.write_text(json.dumps({'accounts':accounts}));site_id='5b1de188-e777-4845-8781-aa07ecce4413'; root=run/'mastodon'
            saved=None; oracle=None
            for i,phase in enumerate(tr['PHASES']):
                if phase=='restore':
                    # Independent product-model copy. Never derive restored content from the worker oracle.
                    held=base/'held-model';model.rename(held);shutil.copyfile(held,model);self.assertFalse(held.samefile(model))
                work=base/phase;work.mkdir(mode=0o700)
                wire=guest_frame(tree,phase,work,site_id,policy,slots if i==0 else None)
                cmd=tr['runner_command'](args,elf,phase)
                self.assertEqual(cmd[3:6],[tr['SEARCH_PHASE'][phase],str(root),policy]);self.assertEqual(host_entry(tr,args,elf,phase,wire,cmd,policy),0)
                sitepin=sha((run/'site-custody.json').read_bytes()); original=worker['checks'](root,tr['SEARCH_PHASE'][phase],sitepin)
                if not i:
                    oracle=original; saved=model.read_bytes(); self.assertEqual(json.loads(saved)['post']['mentions'],[{'id':'602','acct':'socialrecipient'}])
                else: self.assertEqual((original,model.read_bytes()),(oracle,saved))
            self.assertEqual(held.read_bytes(),saved)
            self.assertEqual(set(p.name for p in root.glob('*-publish.intent')),{'install-poster-publish.intent'})
            self.assertEqual(set(p.name for p in root.glob('*-upload.intent')),{'install-poster-upload.intent'})
            # Faulted independent restore from the SAME pre-restore evidence; never resume a tried phase.
            # Use a new disposable source-copy branch of the control only (no actual site or receipt).
            other=base/'drift';other.mkdir(mode=0o700);failed_args=SimpleNamespace(**(vars(args)|{'run':other})); dest=other/'mastodon';dest.mkdir(mode=0o700)
            for p in root.iterdir():
                if not p.name.startswith('restore'):shutil.copy(p,dest/p.name)
            shutil.copy(run/'site-custody.json',other/'site-custody.json');before=json.loads(saved);before['accounts']['socialrecipient']['id']='991';model.write_text(json.dumps(before));drift=model.read_bytes()
            cmd=tr['runner_command'](failed_args,elf,'restore');rc=host_entry(tr,failed_args,elf,'restore',wire,cmd,policy)
            self.assertNotEqual(rc,0);self.assertTrue((dest/'restore-recipient-login.intent').exists()); self.assertFalse((dest/'restore.result.json').exists());self.assertEqual(model.read_bytes(),drift)


if __name__=='__main__': unittest.main()
