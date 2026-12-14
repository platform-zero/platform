#!/usr/bin/env python3
"""One disposable qBittorrent site with no guest NIC and opaque TLS byte pipes."""
import argparse,base64,contextlib,json,os,re,secrets,shutil,subprocess as sp,sys,tempfile,time
from pathlib import Path
from bridge import host
from native import run as native_journey
HERE=Path(__file__).resolve().parent;IMAGE=HERE.parents[2]/'image';sys.path.insert(0,str(IMAGE))
from ovmf_test import diagnostics,FIRMWARE,powerdown
import qbt_notice
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
from scoped import web as scoped_web


def run(root,scratch,direct=False,sso=False):
    if not qbt_notice.saved(): raise SystemExit('No saved operator acknowledgement of the qBittorrent notice')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='qbt-site-',dir=scratch) as tmp,tempfile.TemporaryDirectory(prefix='qbt-ui-',dir='/dev/shm') as private:
        work,p=Path(tmp),Path(private);disk=work/'site.raw';wire=p/'wire';qmp=p/'qmp';vs=work/'vars.fd'
        with disk.open('xb') as fp:fp.truncate(48<<30)
        sp.run(['mke2fs','-q','-F','-m','0','-L','P0SITE','-t','ext4',disk],check=True)
        (p/'notice').write_text('Disposable browser test.\n')
        profile=([] if direct else ['--private-owner-mail','--prometheus-roster'] if sso else ['--private-owner-mail','--qbittorrent-private-peer'])
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',p/'notice',*profile,'--smbios',p/'policy'],check=True)
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd',vs);cid=10000+secrets.randbelow(2**30)
        helpers={'p0-qbt-bridge':(HERE/'bridge.py').read_bytes(),
                 'p0-qbt-browser':(HERE/('native-guest.py' if direct or sso else 'guest.py')).read_bytes()}
        if not direct and not sso: helpers['p0-qbt-actor']=(IMAGE/'tests/qbittorrent-actor.py').read_bytes()
        args=['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6','-m','16384','-display','none','-monitor','none','-serial','null','-serial',f'file:{wire}','-qmp',f'unix:{qmp},server=on,wait=off','-nic','none','-device',f'vhost-vsock-pci,guest-cid={cid}', '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={vs}','-drive',f'if=virtio,format=qcow2,readonly=on,file={root}','-drive',f'if=virtio,format=raw,file={disk}','-smbios',(p/'policy').read_text().strip(),*diagnostics('qbt-direct' if direct else 'qbt-sso' if sso else 'qbt',HERE/'guest.sh',1200,independent=True,observer_uart=True,public_credentials=helpers,import_credentials=tuple(helpers))]
        start=time.monotonic();proc=sp.Popen(args)
        def observe(marker,timeout):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline and proc.poll() is None:
                data=wire.read_bytes() if wire.exists() else b''
                if len(data)>49152:raise RuntimeError('oversized handoff')
                fail=re.search(rb'FAILED (line [0-9]+|p0[-a-z0-9.]+)\r?\n',data)
                if fail:
                    trace=re.search(rb'TRACE ([A-Za-z]+ [a-zA-Z0-9_:,<>]+)\r?\n',data)
                    raise RuntimeError(fail[0].strip().decode()+' '+(trace[1].decode() if trace else ''))
                if marker in data:return data
                time.sleep(.5)
            raise RuntimeError('VM exited or observation timed out')
        try:
            data=observe(b'READY\n',900);seen=set();required={'edge-ca.pem'}
            if not sso: required.add('owner-native')
            if not direct: required|={'owner-mailbox','owner-issuer','mail-ca.pem','identity-ca.pem'}
            if sso: required|={'outsider-issuer','outsider-mailbox'}
            if not direct and not sso: required.add('qbt-source')
            for m in re.finditer(rb'ITEM ([a-z.-]+) ([A-Za-z0-9+/=]+)\n',data):
                key=m[1].decode();assert key in required-seen;seen.add(key);(p/key).write_bytes(base64.b64decode(m[2],validate=True))
            assert seen==required
            if direct:
                print(f'VM ready ({time.monotonic()-start:.1f}s)',flush=True)
                with host(cid,4430) as web: native_journey(web,p)
                return
            nss=p/'.pki/nssdb';nss.mkdir(parents=True);sp.run(['certutil','-N','-d',f'sql:{nss}','--empty-password'],check=True)
            for ca in ['edge','identity']:sp.run(['certutil','-A','-d',f'sql:{nss}','-t','C,,','-n',ca,'-i',p/f'{ca}-ca.pem'],check=True)
            alias=p/'.local/share/pki/nssdb';alias.parent.mkdir(parents=True);alias.symlink_to(nss)
            print(f'VM ready ({time.monotonic()-start:.1f}s)',flush=True)
            with host(cid,4430) as web,host(cid,29930) as mail:
                env={**os.environ,'HOME':private,'PW_SITE':private,'PW_WEB_PORT':str(web),'PW_MAIL_PORT':str(mail)}
                if sso: scoped_web(HERE,env)
                else: sp.run(['node',HERE/'client.cjs'],env=env,timeout=350,check=True)
            if sso: return
            source=json.loads((p/'qbt-source').read_bytes());expected=f"QBT-BYTES {source['infoHash']} 131072 {source['sha256']}\n".encode();observe(expected,20)
            print(json.dumps(dict(journey='qbittorrent-private-transfer',infoHash=source['infoHash'],bytes=131072,sha256=source['sha256'],gatewayOnly=403,peerRemoved=True)),flush=True)
        finally:
            if proc.poll() is None:
                try:powerdown(qmp,deadline=time.monotonic()+5);proc.wait(timeout=45)
                except (OSError,RuntimeError,sp.TimeoutExpired):proc.kill();proc.wait()

if __name__=='__main__':
    if not __debug__: raise SystemExit('optimized checks are not evidence')
    a=argparse.ArgumentParser(description=__doc__);m=a.add_mutually_exclusive_group();m.add_argument('--direct',action='store_true');m.add_argument('--sso',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);v=a.parse_args();run(v.image.resolve(strict=True),v.scratch.resolve(strict=True),v.direct,v.sso)
