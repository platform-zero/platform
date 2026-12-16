#!/usr/bin/python3 -IB
"""Explicit disposable same-host cold trials. Never a release selector or live launcher."""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(HERE))
import generation as g


VM_RESERVE = 178 * 1024**3


def check_capacity(parent, files):
    # A successful first preflight is insufficient: the trial copies both
    # roots and the populated extents of both disks *before* admitting a VM.
    # Keep per-boot checks too. st_blocks is a local estimate, not a lease
    # on free space, and a boot may allocate additional extents.
    needed = sum(path.stat().st_blocks * 512 for path in files)
    free = shutil.disk_usage(parent).free
    g.require(free >= VM_RESERVE + needed,
              f'insufficient room for standalone copies: {free} free, {needed} allocated input bytes, '
              f'{VM_RESERVE} required free at boot')


def available_kib():
    value, = (line.split() for line in Path('/proc/meminfo').read_text().splitlines()
              if line.startswith('MemAvailable:'))
    g.require(len(value)==3 and value[2]=='kB' and value[1].isdigit(), 'invalid available memory')
    return int(value[1])


def preflight(destination, *, before_boot=False):
    # Wait only before creating any work/evidence for a new phase. Do not
    # retry a launch, a guest request, or a rejected non-memory prerequisite.
    deadline = time.monotonic() + (300 if before_boot else 0)
    while True:
        check_destination(destination)
        if available_kib() >= 40 * 1024**2:
            return
        remaining = deadline - time.monotonic()
        g.require(remaining > 0, 'low host memory')
        time.sleep(min(10,remaining))


def check_destination(destination):
    g.require(os.getuid()!=0 and sp.run(['pgrep','-x','qemu-system-x86'],stdout=sp.DEVNULL).returncode==1,
              'need unprivileged exclusive VM lifecycle')
    g.require(destination.is_absolute() and destination.resolve()==destination and
              destination.is_relative_to('/mnt/stack') and len(destination.parts)>=5,'private stack only')
    volume=destination if destination.exists() else destination.parent
    g.require(sp.check_output(['findmnt','-no','SOURCE,FSTYPE','-T',volume]).split()==[b'/dev/sdb1',b'ext4'],
              'wrong rehearsal storage')
    g.require(shutil.disk_usage(volume).free>=VM_RESERVE, 'low scratch space')


def completion_script(source, completion):
    marker = 'raise SystemExit(1)  # @COMPLETION@'
    check = (HERE/'completion.py').read_text()
    g.require(isinstance(completion,str) and re.fullmatch('[a-f0-9]{64}',completion), 'missing owner completion witness')
    g.require(source.count(marker)==1 and '\n'+marker+'\n' in source and '=acknowledged(' in source and
              check.count('@OWNER_COMPLETION@')==1 and "assert digest == '@OWNER_COMPLETION@'" in check and
              'PY' not in check.splitlines(), 'changed completion witness framing')
    return source.replace(marker, check.replace('@OWNER_COMPLETION@', completion))


def run(stage, evidence, phase, *, chat=None, completion=None):
    # Restore alone doesn't need the VM driver or any of its dependencies.
    sys.path[:0]=[str(ROOT/'image'),str(HERE.parent/'full_stack')]
    from elastic_memory import full_policy, verify_telemetry
    preflight(stage, before_boot=True)
    work=stage/'run'
    work.mkdir(mode=0o700)
    for path in ('image/ovmf_test.py','image/virtio_mem.py','qualification/journey_core/disposable_vm.py',
                 'qualification/full_stack/elastic_memory.py','qualification/full_stack/elastic_guest.py',
                 'qualification/full_stack/database_probe.py','qualification/journeys/seafile/guest.sh','qualification/integrity/guest_trial.py',
                 'qualification/integrity/migration.sh',
                 'qualification/integrity/restore_device.py'):
        (work/path).parent.mkdir(exist_ok=True,parents=True)
        shutil.copyfile(ROOT/path, work/path)
    if phase=='return' or phase.startswith('db-'):
        name='observe.sh' if phase=='return' else 'schema.sh'
        script=completion_script((HERE/name).read_text(), completion)
        (work/'qualification/integrity'/name).write_text(script)
    else:g.require(completion is None, 'unexpected maintenance witness')
    (work/'disposable').touch(mode=0o600)
    out=evidence/phase
    g.require(not os.path.lexists(out),'no phase replay')
    try:
        with (work/'log').open('xb') as log, ExitStack() as stack:
            descriptors=[]
            if chat is not None:
                g.require(phase=='return', 'chat fixture only on paired boot')
                read,write=os.pipe()
                stack.callback(os.close,read)
                with os.fdopen(write,'wb') as writer:
                    data=g.canonical(chat)
                    g.require(len(data)<4096,'oversize sealed input')
                    writer.write(data)
                descriptors.append(read)
            sp.run([HERE.parent/'private-destination.sh',stage,'python3','-IB',
                    'run/qualification/integrity/guest_trial.py',phase,*map(str,descriptors)],check=True,
                   pass_fds=descriptors,stdin=sp.DEVNULL,stdout=log, stderr=sp.STDOUT)
    finally:
        work.rename(out)
    log=(out/'log').read_text()
    roles=['services','workplace'] if phase=='return' else ['services' if phase.startswith('db-') else 'workplace']
    cut=phase in ('interrupt','db-interrupt')
    end='injected-SIGKILL' if cut else 'clean'
    g.require(sorted(line for line in log.splitlines() if line.startswith('STOP ')) ==
              sorted(f'STOP {role} {end}' for role in roles), 'incomplete or unexpected guest stop')
    for role in roles:
        verify_telemetry(g.bounded_bytes(out/(role+'.jsonl'),1024**2),full_policy(8),cut=cut)
        if not cut:
            audit = role == 'services' and phase == 'return'
            _, report = g.stopped_disk(stage/(role+'.raw'), role, audit=audit)
            if audit:
                g.durable(out/'inventory.json', g.canonical(report))
    print('witness',phase,flush=True)
    return log


def extract(log, label):
    line,=[s.split()[1:] for s in log.splitlines() if s.startswith('CUT-'+label+' ')]
    return line


def ledger(stage, evidence, phase, expected=None):
    log=run(stage,evidence,phase)
    pin,=extract(log,'INTERRUPT' if phase=='interrupt' else 'LEDGER')
    g.require(re.fullmatch('[0-9a-f]{64}',pin) and (expected is None or pin==expected),'acknowledged rows changed')
    return pin


def schema(stage, evidence, phase, task, expected):
    log=run(stage,evidence,phase,completion=expected)
    title,record=extract(log,'PARTIAL' if phase=='db-interrupt' else 'SCHEMA')
    g.require(title==task and re.fullmatch('[a-f0-9]{64}',record) and expected==record,
              'different acknowledged application completion')
    return record


def original(run_dir, pin):
    receipt=run_dir/'stopped.json'
    g.private(run_dir,True)
    data=g.pinned_json(receipt,pin)
    attempt, images = g.paired_attempt(run_dir, expected=data['attempt'])
    g.require(data['format']=='p0-paired-source-1' and attempt == data['attempt'] and
              images == {role: entry['image'] for role, entry in data['roles'].items()}, 'wrong run or image pair')
    return data


def observe(stage, evidence, chat=None, *, completion):
    log=run(stage,evidence,'return',chat=chat,completion=completion)
    site,title,notebook,issuer,accounts,shared=extract(log,'SERVICES')
    g.require(re.fullmatch('[a-f0-9]{64}',shared), 'missing shared application receipt')
    research,parked,matrix,actors=extract(log,'WORKPLACE')
    proof=dict(site=str(UUID(site)),task=title,notebook=notebook,research=research,parked=parked,
               matrix=matrix,actors=actors,issuer=issuer,accounts=accounts,shared=shared)
    if chat is not None:
        decrypted,=extract(log,'DECRYPTED')
        g.require(decrypted==chat['digest'], 'different encrypted question')
        proof['decrypted']=decrypted
    else:g.require('CUT-DECRYPTED' not in log,'unsolicited chat result')
    return proof


def returning(stage, evidence, run_dir, task, prior, chat=None, *, completion):
    from archive import records as registry
    proof=observe(stage,evidence,chat,completion=completion)
    registry(run_dir/'bindings',proof)
    # registry() already checks the signed-in actor and native-ID digests on
    # bounded, private files. Do not reopen those receipts through a second path.
    g.require(all(g.bounded_bytes(run_dir/name,36)==proof[label].encode('ascii')
                  for name,label in [('lane.id','research'),('parked.id','parked')]), 'changed lanes')
    g.require(proof['task']==hashlib.sha256(task.encode()).hexdigest(),'changed DoneTick record')
    if prior is not None:g.require(proof==prior,'changed returning state')
    return proof


class CheckCopies:
    """Optional, invocation-local temporary clones for non-publishing checks.

    No path from an earlier trial is eligible. Never reclaim on failed checks,
    unexpected contents, changed inodes, a competing opener or selector drift.
    """
    def __init__(self, store):
        self.store=store
        self.files={}

    def register(self, pairs):
        stage=pairs['services'].disk.parent
        g.require(not self.files and stage.parent==self.store and re.fullmatch(r'\.trial-[a-f0-9]{32}',stage.name),
                  'not a fresh check directory')
        g.private(stage,True)
        g.require(pairs=={role:g.paths(stage,role) for role in g.LABELS},'not a matched scratch pair')
        self.stage=stage
        self.directory=stage.lstat()
        for p in pairs.values():
            for path in (p.disk,p.image):
                g.private(path)
                self.files[path]=path.lstat()

    def finish(self, expected):
        with g.locked(self.store) as parent, ExitStack() as stack:
            g.require(g.current(self.store)[0]==expected,'selection changed during check')
            with g.locked(self.stage) as fd:
                g.require(os.path.samestat(self.directory,os.fstat(fd)) and set(self.stage.iterdir())==set(self.files),
                          'changed check directory')
                for path,original in self.files.items():
                    g.private(path)
                    g.require(os.path.samestat(original,path.lstat()),'replaced check file')
                    if path.suffix=='.raw':
                        disk=stack.enter_context(g.cold['opened'](path,os.O_RDWR | os.O_NONBLOCK))
                        stack.enter_context(g.cold['cold_lease'](disk))
                for path in self.files:
                    os.unlink(path.name,dir_fd=fd)
                os.fsync(fd)
            os.rmdir(self.stage.name,dir_fd=parent)
            os.fsync(parent)


def rehearse(args):
    from archive import recovery_proof, trial_proof
    from sqlite_audit import paired_inventory
    os.umask(0o077)
    store=args.store.absolute()
    preflight(store)
    source=args.source.absolute()
    receipt=original(source,args.receipt)
    g.require('inventory' in receipt, 'stopped inventory required for standalone trials')
    completion=receipt.get('completion')
    g.require(isinstance(completion,str) and re.fullmatch('[a-f0-9]{64}',completion), 'missing owner completion witness')
    roles=receipt['roles']
    chat=None
    g.require(('device' in receipt)==bool(args.identity), 'sealed device fixture and identity must be paired')
    if args.identity:
        from chat import open_fixture
        chat=open_fixture(source/'device.age',args.identity,receipt['device'])
    first=args.mode=='install'
    g.require(not args.temporary_check or args.mode in ('verify','interrupt'),'only non-publishing checks can be temporary')
    scratch=CheckCopies(store) if args.temporary_check else None
    g.require(first==(args.previous is None),'need previous cut for return')
    g.require(re.fullmatch(r'Water basil [0-9a-f]{10}',args.task),'wrong task')
    disks={role:(source/name,roles[role]['disk']) for role,name in [('services','services.raw'),('workplace','work.raw')]}
    releases={role:(getattr(args,role),getattr(args,role+'_sha256')) for role in g.LABELS}
    baseline=None
    if first:
        g.require(all(pin==roles[r]['image'] for r,(_,pin) in releases.items()),'install image drift')
    else:
        g.require(re.fullmatch('[0-9a-f]{64}',args.previous),'bad previous id')
        cut=store/args.previous/'cut.json'
        manifest=g.pinned_json(cut,args.previous,4095)
        baseline=recovery_proof(manifest)
        g.require(baseline['source']==args.receipt and baseline['completion']==completion and
                  baseline.get('device')==receipt.get('device') and
                  baseline['apps']['task']==hashlib.sha256(args.task.encode()).hexdigest(),'prior witness mismatch')
        same=all(manifest['roles'][r]['image']==pin for r,(_,pin) in releases.items())
        g.require(same==(args.mode=='verify'), 'expected a replacement for upgrade or identical roots for verify')
        if args.mode!='verify':g.require(baseline['version']==1, 'migration already committed')
    copies = [root for root, _ in releases.values()]
    copies.extend(path if first else g.paths(store/args.previous,role).disk for role,(path,_) in disks.items())
    check_capacity(store.parent,copies)
    if first:g.initialize(store)
    g.private(store,True)
    evidence=Path(tempfile.mkdtemp(prefix='evidence-',dir=store))
    print('evidence',evidence,flush=True)
    witness=dict(source=args.receipt,version=1 if first else 2)
    if chat:witness['device']=receipt['device']
    def trial(pairs):
        stage=pairs['services'].disk.parent
        if scratch:scratch.register(pairs)
        print('isolating destination',stage.name,flush=True)
        if first:
            g.require(all(g.filesystem_uuid(pair.disk, role) == roles[role]['uuid'] for role, pair in pairs.items()),
                      'stopped filesystem identity mismatch')
            g.require(g.canonical(paired_inventory(pairs['services'].disk))==g.canonical(receipt['inventory']),
                      'stopped inventory differs on installation copy')
            witness['apps']=returning(stage,evidence,source,args.task,None,chat,completion=completion)
            witness['completion']=schema(stage,evidence,'db-check',witness['apps']['task'],completion)
            witness['ledger']=ledger(stage,evidence,'seed')
            ledger(stage,evidence,'recover',witness['ledger'])
        else:
            ack=baseline['ledger']
            task,record=baseline['apps']['task'],baseline['completion']
            if args.mode=='interrupt':
                ledger(stage,evidence,'interrupt',ack)
                ledger(stage,evidence,'recover',ack)
                schema(stage,evidence,'db-interrupt',task,record)
                schema(stage,evidence,'db-reverse',task,record)
                schema(stage,evidence,'db-check',task,record)
                # Even a recovered candidate is not eligible after an interruption.
                raise InjectedLoss
            ledger(stage,evidence,'recover' if baseline['version']==1 else 'verify',ack)
            if args.mode=='upgrade':
                ledger(stage,evidence,'migrate',ack)
                ledger(stage,evidence,'verify',ack)
                schema(stage,evidence,'db-up',task,record)
            witness['ledger']=ack
            witness['apps']=returning(stage,evidence,source,args.task,baseline['apps'],chat,completion=record)
            version=2 if args.mode=='upgrade' else baseline['version']
            witness['completion']=schema(stage,evidence,'db-verify' if version==2 else 'db-check',task,record)
            if args.mode=='verify':raise VerifiedCopy
        trial_proof(witness)
        return True
    try:
        token=g.publish(store,args.previous,releases,trial,install=disks if first else None,proof=witness,
                        checkpoint=lambda s:print(s,flush=True))
    except (InjectedLoss,VerifiedCopy) as result:
        if scratch:
            scratch.finish(args.previous)
            print('finished temporary check copies',flush=True)
        else:g.require(g.selected(store)[0]==args.previous,'rollback selection changed')
        print(type(result).__name__,'prior cut still selected and intact',flush=True)
        return
    print('cut',token,flush=True)


class InjectedLoss(Exception): pass
class VerifiedCopy(Exception): pass


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('install','interrupt','upgrade','verify'))
    parser.add_argument('store',type=Path)
    parser.add_argument('source',type=Path)
    parser.add_argument('--identity',type=Path,help='only for the independently sealed disposable chat fixture')
    parser.add_argument('--temporary-check',action='store_true',
                        help='only for verify/interrupt: ephemeral trial clones, retain evidence and failed attempts')
    for role in g.LABELS:
        parser.add_argument('--'+role,type=Path,required=True)
        parser.add_argument('--'+role+'-sha256',required=True)
    for option in ('receipt','task','previous'):
        parser.add_argument('--'+option,required=option in ('receipt','task'))
    rehearse(parser.parse_args())
