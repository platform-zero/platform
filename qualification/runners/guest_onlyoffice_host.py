"""Internal host phase for the existing v2 owner, not a site controller.

The check-only selector and phase preflight share the same concrete driver. An
unattributed editor transport stops BEFORE disk intents, TLS, first use or login.
No caller-supplied credential-release, child-attach, ticket or socket callback.
"""
import base64
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
H = SimpleNamespace(**runpy.run_path(str(HERE/'guest_onlyoffice_custody.py')))
I, R, F = H.IDENTITY, H.RELAY, H.FILES
DRIVER = HERE/'guest_onlyoffice_driver.cjs'
HOLD = b'Office child not admitted; no attributed pre-forward socket\n'


class TransportHeld(ValueError):
    pass


def preflight(packet=None):
    """No effects. Do not load Playwright, Chromium, site inputs or a result adapter."""
    proc = subprocess.run(['/usr/bin/node',str(DRIVER),'limits' if packet is None else 'admit'],
        input=b'' if packet is None else F.raw(packet)+b'\n', env={'PATH':'/usr/bin:/bin','LANG':'C'},
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
    if proc.returncode==78 and ((proc.stdout,proc.stderr)==(HOLD,b'') if packet is None else
                                (proc.stdout,proc.stderr)==(b'',HOLD)):
        raise TransportHeld('Office frame and pre-forward socket authority not admitted')
    # No alternate success protocol on this pin. A changed guard/exit is not
    # authority to launch; review both ends when the prerequisite is supplied.
    raise ValueError('unrecognized Office admission result')


def packet(phase,p,source,source_pin,policy_bytes,edit_dir):
    H.identity_projection(p);H.policy(phase,p,policy_bytes)
    if phase=='install': H.need(source is None and source_pin is None and edit_dir is not None)
    else: H.need(H.oracle(source,p)==source_pin and edit_dir is None)
    return {'phase':phase,'site':p['site'],'actors':p['actors'],'policyPin':p['policySha256'],'bundlePin':p['bundleSha256'],
            'policy':base64.b64encode(policy_bytes).decode('ascii') if policy_bytes is not None else None,
            'source':None if source is None else source.decode('ascii'),'sourcePin':source_pin,
            'installRecords':None if edit_dir is None else str(edit_dir)}


def start(phase,p,source_pin,install_pin,reboot_pin):
    return {'phase':phase,'projection':H.digest(F.raw(p)),'source':source_pin,
            'installResult':install_pin,'rebootResult':reboot_pin}


def prior(records,fd,p,phase,source_pin,result_pin,install_pin=None):
    """Verify chain and born-only records. A target cannot supply its own anchor."""
    H.need(phase in ('install','reboot') and F.match(F.HEX,result_pin))
    data=I.private(fd,phase+'.result.json');H.need(H.digest(data)==result_pin)
    result=I.read_json(data);source=I.private(fd,'original.json')
    expected=H.check_records(records,fd,phase,p,source,source_pin,result['identity'])
    intent=F.raw(start(phase,p,None if phase=='install' else source_pin,install_pin,None))
    H.need(I.private(fd,phase+'.intent.json')==intent and
           result==dict(expected,intent=H.digest(intent)) and data==F.raw(result))
    return source,result['identity']


def worker(*,phase,p,roots,records,module,browser,browser_pin,policy_bytes=None,initial=None,native=None,
           source_pin=None,install_result=None,reboot_result=None):
    """Inside pinned loopback transport only. No argv or imported site/receipt mode.
    Original public projection and original result pins come from the v2 owner.
    Fresh-site native passwords enter only on INSTALL; never adopt target credentials.
    """
    first=phase=='install';H.identity_projection(p);H.policy(phase,p,policy_bytes)
    H.need(phase in F.PHASES and first==(source_pin is None) and first==(install_result is None) and
           (phase=='restore')==(reboot_result is not None) and first==(initial is not None) and first==(native is not None))
    source=identity_install=identity_reboot=None
    root=Path(records);H.need(root.is_absolute() and root.resolve()==root)
    ids,edits=root/'identities',root/'edits'
    if first:
        H.need(not os.path.lexists(root));F.install_inputs(H.seats(initial));H.need(set(native)==set(H.SEATS) and
            {r:H.digest(v.encode('ascii')) for r,v in native.items()}==p['nativeCredentialSha256'] and
            not ({v for c in initial.values() for v in c.values()} & set(native.values())))
    else:
        with I.fixture(root) as fd:
            source,identity_install=prior(root,fd,p,'install',source_pin,install_result)
            if phase=='restore': _,identity_reboot=prior(root,fd,p,'reboot',source_pin,reboot_result,install_result)
    wire=packet(phase,p,source,source_pin,policy_bytes,edits if first else None)
    preflight(wire)  # MUST precede any TLS/mail/credential extraction/use or new record
    I.bind_namespace();R.admit_browser(browser,browser_pin,module)
    if first:
        root.mkdir(mode=0o700);ids.mkdir(mode=0o700);edits.mkdir(mode=0o700)
    helper=I.browser_helper()
    with I.fixture(root) as fd:
        # Recheck original chain under the lease, BEFORE allocating a phase intent.
        if not first:
            source,identity_install=prior(root,fd,p,'install',source_pin,install_result)
            if phase=='restore': _,identity_reboot=prior(root,fd,p,'reboot',source_pin,reboot_result,install_result)
        for later in F.PHASES[F.PHASES.index(phase):]:
            I.absent(fd,later+'.intent.json',later+'.login.intent.json',later+'.result.json')
        anchor=I.save(helper,root,fd,phase+'.intent.json',start(phase,p,source_pin,install_result,reboot_result))
        if first:I.save(helper,root,fd,'native.json',native)
        else:native=I.read_json(I.private(fd,'native.json'))
        H.need(set(native)==set(H.SEATS) and {r:H.digest(v.encode('ascii')) for r,v in native.items()}==p['nativeCredentialSha256'])
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='p0office-') as scratch:
            d=Path(scratch)
            with I.isolated_environment(d) as dbs:
                trusts=R.relay_trust(I,d,p['endpoints'],{k:roots[k] for k in ('identity','caddy','seafile','office')})
                I.issuer_discovery(trusts['identity'][1]);I.empty_nss(dbs)
                with R.driver(I,DRIVER,module,browser,'untrusted') as io:H.need(io.receive(120)=={'untrusted':'four-private-origins'})
                # Office TLS and the negative-trust check precede even the FIRST issuer/mail action.
                identity_pin=H.first_use(ids,p,roots,phase,module,browser,browser_pin,policy_bytes=policy_bytes,initial=initial,
                                         install_pin=identity_install,reboot_pin=identity_reboot)
                for ca,_ in trusts.values():
                    for db in dbs:I.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
                with R.driver(I,DRIVER,module,browser,'journey') as io:
                    got=H.exchange(io,p=p,native=native,phase=phase,records=root,fd=fd,identity_dir=ids,
                        phase_pin=identity_pin,source=source,source_pin=source_pin,install_pin=identity_install,
                        reboot_pin=identity_reboot,policy_bytes=policy_bytes,edit_dir=edits if first else None)
        if first:
            # Preserve the exact canonical Node oracle, including trailing newline.
            with os.fdopen(os.open('original.json',os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600,dir_fd=fd),'wb') as f:
                f.write(got);f.flush();os.fsync(f.fileno())
            os.fsync(fd);source_pin=H.oracle(got,p)
        observed=H.check_records(root,fd,phase,p,I.private(fd,'original.json'),source_pin,identity_pin)
        return source_pin,I.save(helper,root,fd,phase+'.result.json',dict(observed,intent=anchor))
