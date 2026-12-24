#!/usr/bin/env python3
"""Disposable Web PoC only. No DNS lease, host ingress or attach-to-site option."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'full_stack'),str(HERE.parents[1]/'image/domain')]
from shared_vm import fresh, verify_private_lan
from catalog import required_cases
from disposable_vm import fixture, fixture_inputs, install_site_trust
from plan import CUMULATIVE, plan, runner_digest


def protocol(stream, expected):
    # Browser stdout/stderr and subprocess exception text are not a protocol.
    line = stream.readline(96)
    if line != (expected+'\n').encode():
        fields=line.decode(errors='replace').strip().split()
        steps={'start','state','context','task','native-login','query-page','query-window','query-operator'}
        steps.add('response-fenced')
        steps.update(name for _,name in json.loads((HERE.parent/'full_stack/failure-steps.json').read_bytes())['donetick'])
        if (len(fields)!=3 or fields[0] not in {'failed-plan','failed-prepare','failed-read','failed-stop'}
            or fields[1] not in steps or fields[2] not in {'timeout','assertion','other'}):
            raise RuntimeError('worker protocol failure')
        raise RuntimeError(' '.join(fields)+' (waiting for '+expected+')')


def reader_env(env,site,roster):
    # private-lan starts with env -i. Unlike scored run_client, the returning
    # worker gets its handoff directly; bind both selectors from its plan.
    selectors={'PW_JOURNEY_SITE':site,'PW_CASE_ROSTER':roster}
    if site!='disposable' or any(k in env and env[k]!=v for k,v in selectors.items()):
        raise ValueError('conflicting integrated reader handoff')
    return {**env,**selectors}


@contextmanager
def worker(profile, app, suite, env):
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='p0-poc-web-') as home:
        # Keep ONLY public trust material for the read passes. The guest handoff
        # directory (first-use secrets) goes away before the integrated reads.
        if suite!='donetick-sso':
            for name in fixture_inputs(suite)[2]:
                cert = name+'-ca.pem'; shutil.copyfile(Path(env['PW_SITE'])/cert, Path(home)/cert)
            install_site_trust(Path(home), fixture_inputs(suite)[2])
        parent, child = socket.socketpair()
        with parent, child:
            parent.settimeout(440)
            proc = sp.Popen(['node', HERE/'worker.cjs', profile, app, str(child.fileno())],
                stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, pass_fds=(child.fileno(),),
                env={**env, 'HOME':home}, start_new_session=True)
            child.close()
            try:
                with parent.makefile('rb') as stream:
                    protocol(stream,'prepared')
                    def read_once(n):
                        parent.settimeout(75)
                        parent.sendall(f'read {n}\n'.encode())
                        protocol(stream,f'observed {n}')
                    yield read_once
                    parent.sendall(b'stop\n'); protocol(stream,'stopped')
                    if proc.wait(timeout=20): raise RuntimeError('worker exit')
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid,signal.SIGTERM)
                    try: proc.wait(timeout=10)
                    except sp.TimeoutExpired:
                        os.killpg(proc.pid,signal.SIGKILL); proc.wait(timeout=10)


def verify_direct_lan():
    devices=json.loads(sp.check_output(['ip','-d','-j','addr','show']))
    if {d['ifname'] for d in devices}!={'lo','private0'}: raise ValueError('not a direct isolate')
    local=next(d for d in devices if d['ifname']=='private0')
    addresses=[(a['local'],a['prefixlen']) for a in local['addr_info'] if a['family']=='inet']
    if (local.get('linkinfo',{}).get('info_kind')!='dummy' or 'LOWER_UP' not in local['flags'] or
            addresses!=[('192.0.2.1',32)]): raise ValueError('unexpected isolated direct interface')
    for family in ('-4','-6'):
        if sp.check_output(['ip',family,'route','show','table','all','default']): raise ValueError('unexpected uplink')


def run(args):
    if args.profile not in ('small-direct','integrated-sso'):
        raise ValueError('disposable readers only')
    selection=plan(args.profile,args.read or (),reads=True,route='private',site=os.environ.get('PW_JOURNEY_SITE','disposable'))
    if args.profile=='integrated-sso' and selection['site']!='disposable':
        raise ValueError('managed leaf is bound to the reviewed site')
    selected={(row['service'],'web'):row['prepareOnce']['fixture'] for row in selection['selected']}
    image=args.image.resolve(strict=True); scratch=args.scratch.resolve(strict=True)
    if (os.geteuid()==0 or not scratch.is_dir() or scratch.stat().st_uid!=os.getuid() or
        scratch.stat().st_mode & 0o077 or any(scratch.iterdir()) or os.environ.get('SSLKEYLOGFILE')):
        raise ValueError('new, empty private scratch as non-root required; no TLS logging')
    # Both profiles verify bytes once, under exclusive admission and an
    # unbroken descriptor lease. The small profile receives no managed leaf.
    pin=args.sha256
    if args.image!=image or not image.is_file() or image.stat().st_uid!=os.getuid() or \
            image.stat().st_nlink!=1 or image.stat().st_mode & 0o222:
        raise ValueError('expected a canonical immutable reader image')
    if args.profile=='integrated-sso' and (pin!='65a8134d1ebef6082af6a9e89a9f1bd2ba1d771bcefc90a574797bdf3b05ae43' or args.crl is None):
        raise ValueError('managed leaf only for the reviewed read-only disposable image and signed CRL')
    if args.profile=='small-direct' and args.crl is not None: raise ValueError('unexpected CRL')
    # No uplink; even browser setup cannot reach a production host.
    if args.profile=='small-direct': verify_direct_lan()
    else: verify_private_lan()
    if shutil.disk_usage(scratch).free < 178*(1<<30): raise RuntimeError('178 GiB free scratch required')
    os.umask(0o077)
    out=scratch/'poc.json'
    report=dict(tier='disposable-web-readback-poc',profile=args.profile,imageSha256=pin,
                siteProfile=selection['site'],runnerSha256=selection['runnerSha256'],
                planSha256=selection['planSha256'],behaviors=[r['id'] for r in selection['selected']],
                status='incomplete',prepared=[],passes=[],production=False)
    def save():
        tmp=scratch/'receipt.tmp'
        with tmp.open('x') as stream:
            json.dump(report,stream,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
        tmp.replace(out)
        directory=os.open(scratch,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
    def repeat(workers):
        for n in (1,2):
            row={'number':n,'observed':[]};report['passes'].append(row);save()
            for app,read in workers.items():
                row['pending']=app;save()
                read(n)
                row['observed'].append(row.pop('pending'));save()
                print(f'{app}: existing resource read, pass {n}',flush=True)
    save()
    if args.profile=='small-direct':
        ((app,_),suite),=selected.items()
        with fixture(image,scratch,suite,reader_pin=pin) as env:
            with worker(args.profile,app,suite,env) as read:
                report['prepared'].append(app);save();repeat({app:read})
    else:
        flags={'rtc':True,**CUMULATIVE}
        casts={row['service']:row['prepareOnce']['roster'] for row in selection['selected']}
        # The approved DoneTick SSO image requires the managed TLS leaf device.
        # No public gateway: domain_mux connects only to the restricted VM forwards.
        with fresh(image,1,scratch,selected,domain=True,crl=args.crl,private_pin=pin,elastic_base_gib=8,
                   exclusive=True,**flags) as site, ExitStack() as children:
            report['siteId']=site.site_id;save();workers={}
            for i,case in enumerate(required_cases(True)):
                if case not in selected: site.advance(i,False);continue
                suite=selected[case]; app=case[0]
                with site.handoff(i,suite) as env:
                    bound=reader_env(env,selection['site'],casts[app])
                    workers[app]=children.enter_context(worker(args.profile,app,suite,bound))
                report['prepared'].append(app);save();print(app+': fixture prepared once',flush=True)
            repeat(workers)
    if selection['runnerSha256']!=runner_digest(): raise RuntimeError('runner changed during diagnostic')
    report.update(status='passed',lifecycle='clean');save()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=('small-direct','integrated-sso'));p.add_argument('image',type=Path)
    p.add_argument('--read',action='append',metavar='ID',help='restrict to a registered reader (repeatable)')
    p.add_argument('scratch',type=Path);p.add_argument('--sha256',required=True);p.add_argument('--crl',type=Path);run(p.parse_args())
