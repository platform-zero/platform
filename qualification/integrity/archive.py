#!/usr/bin/python3 -IB
"""Encrypted, matched recovery rehearsal. Synthetic generation store only.

Root images are public pinned inputs. All persistent state uses age, even the
controller's local native-ID registry. No extraction of archive-supplied paths.
The independently retained pack digest is mandatory: age recipients are public.
"""
from contextlib import ExitStack
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'workplace')]
import generation as g
import principals


def stream(source, target, **options):
    try:
        g.cold['compressed_stream'](source, target, **options)
    except (g.cold['Refused'], sp.TimeoutExpired):
        raise g.Invalid('authenticated archive pipeline failed') from None


def descriptor_pin(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), 'rb') as f:
        pin = hashlib.file_digest(f, 'sha256').hexdigest()
    os.lseek(fd, 0, os.SEEK_SET)
    return pin


def unpack_file(archive, key, output, entry):
    g.private(archive)
    with g.cold['opened'](archive, os.O_RDONLY | os.O_NONBLOCK) as encrypted:
        g.require(descriptor_pin(encrypted) == entry['cipher'], 'unexpected encrypted input')
        with g.cold['new_output'](output) as target:
            os.lseek(key, 0, os.SEEK_SET)
            stream(encrypted, target, identity=key, size=entry['size'])
            inode = os.fstat(target)
            g.require(inode.st_size == entry['size'] and descriptor_pin(target) == entry['plain'],
                      'restored data does not match stopped source')
        # Linking the unnamed inode changes ctime. Bind its new stamp to
        # the exact descriptor authenticated above, before checking other files.
        published = g.stamp(output)
        g.require(published[:2] == (inode.st_dev, inode.st_ino), 'changed restored output')
        return published


def records(directory, apps):
    g.private(directory, True)
    names = [str(UUID(apps[label]))+'.json' for label in ('research','parked')]
    rows = []
    for name in sorted(names):
        path = directory/name
        row = json.loads(g.bounded_bytes(path, 4096))
        g.require(row['lane']+'.json' == name, 'wrong lane receipt')
        rows.append(row)
    g.require(hashlib.sha256(g.canonical(rows).rstrip()).hexdigest() == apps['actors'], 'changed actor receipts')
    path = directory/principals.FILE
    g.private(path)
    g.require(set(p.name for p in directory.iterdir()) == {*names, path.name}, 'unexpected registry state')
    native = principals.records(directory)
    actors = {(r['actor']['issuer'],r['actor']['sub']) for r in rows}
    g.require(len(actors)==2 and len(native)==4, 'wrong registry size')
    for service, dns in [('searxng','websearch'),('planka','planka')]:
        bound = [(issuer,subject,uid) for app,origin,issuer,subject,uid in native
                 if (app,origin)==(service,f'https://{dns}.p0.home.arpa')]
        g.require({(i,s) for i,s,_ in bound}==actors and len({uid for _,_,uid in bound if uid})==2,
                  'incomplete native bindings')
    ids = []
    for row in rows:
        actor=row['actor']
        label,=[name for name in ('research','parked') if apps[name]==row['lane']]
        for service,_,issuer,subject,uid in native:
            if (issuer,subject)!=(actor['issuer'],actor['sub']):continue
            login='lane'+row['lane'].replace('-','')[:24] if service=='planka' else 'service-account-p0-search-'+label
            ids.append([login,uid])
    g.require(hashlib.sha256(g.canonical(sorted(ids)).rstrip()).hexdigest()==apps['accounts'],
              'native IDs do not match independent application accounts')
    return [*names, path.name], hashlib.sha256(g.canonical(native)).hexdigest()


def exact(path, pin):
    return g.pinned_json(path, pin, 8192)


def recovery_proof(cut):
    """Reject incomplete or obsolete diagnostics before exporting or booting a pair."""
    g.require(cut['format']=='p0-cold-trial-1' and set(cut['roles'])==g.LABELS.keys(), 'wrong pair')
    return trial_proof(cut['proof'])


def trial_proof(proof):
    """Use the same witness contract before selection as during recovery."""
    g.require(isinstance(proof,dict) and type(proof.get('version')) is int and proof['version'] in (1,2),
              'unknown trial version')
    pins = {'source','completion','ledger'}
    records = {'task','notebook','matrix','actors','issuer','accounts','shared'}
    if 'device' in proof:
        pins.add('device')
        records.add('decrypted')
    g.require(set(proof)==pins|{'apps','version'}, 'incomplete trial proof')
    apps = proof['apps']
    ids = {'site','research','parked'}
    g.require(isinstance(apps,dict) and set(apps)==records|ids, 'incomplete application proof')
    for obj, fields in ((proof,pins),(apps,records)):
        g.require(all(isinstance(obj[k],str) and re.fullmatch('[a-f0-9]{64}',obj[k]) for k in fields),
                  'invalid recovery digest')
    g.require(all(isinstance(apps[k],str) and str(UUID(apps[k]))==apps[k] and UUID(apps[k]).int for k in ids)
              and len({apps[k] for k in ids})==3,'invalid recovery identities')
    return proof


def pack(store, expected, bindings, out, recipient):
    g.require(re.fullmatch('age1[a-z0-9]{58}',recipient), 'need synthetic X25519 recipient')
    g.private(out.parent, True)
    out.mkdir(mode=0o700)
    # The registry publishes by rename. An inode lease alone cannot fence
    # its writer; share the commissioning directory lock until publication.
    with g.locked(store), principals.locked(bindings, write=False), ExitStack() as custody:
        watched, published = {}, {}
        token, roles = g.current(store, watched=watched)
        g.require(token == expected, 'wrong generation')
        source = store/token
        cut = exact(source/'cut.json', token)
        recovery_proof(cut)
        watched.update({p: g.stamp(p) for p in bindings.iterdir()})
        files, registry = records(bindings, cut['proof']['apps'])
        entries = {}
        names = [r+'.raw' for r in g.LABELS] + files
        held = {}
        for name in names:
            p = (bindings if name in files else source)/name
            fd = custody.enter_context(g.cold['opened'](p, os.O_RDWR | os.O_NONBLOCK))
            custody.enter_context(g.cold['cold_lease'](fd))
            g.require(os.path.samestat(os.fstat(fd), p.lstat()) and g.stamp(p) == watched[p],
                      'backup source changed during admission')
            held[name] = fd
        for name, fd in held.items():
            pin = descriptor_pin(fd) if name in files else roles[name.removesuffix('.raw')]['disk']
            # Disk equality is checked under the lease on the actual bytes encrypted.
            if name not in files:
                g.require(descriptor_pin(fd)==pin, 'source changed before backup')
            encrypted = out/(name+'.age')
            with g.cold['new_output'](encrypted) as target:
                stream(fd, target, recipient=recipient)
                entries[name] = dict(plain=pin, size=os.fstat(fd).st_size, cipher=descriptor_pin(target))
                inode = os.fstat(target)
            published[encrypted] = g.stamp(encrypted)
            g.require(os.path.samestat(inode, encrypted.lstat()), 'changed encrypted output')
            print('encrypted', 'receipt' if name in files else name, flush=True)
        for role, entry in roles.items():
            dest = out/(role+'.qcow2')
            g.clone(source/dest.name, dest)
            published[dest] = g.stamp(dest)
            g.require(g.digest(dest)==entry['image'], 'root changed during export')
        if 'device' in cut['proof']:
            device = bindings.parent/'device.age'
            g.durable(out/device.name, g.pinned_bytes(device, cut['proof']['device'], 4095))
            published[out/device.name] = g.stamp(out/device.name)
        g.durable(out/'cut.json', g.canonical(cut))
        published[out/'cut.json'] = g.stamp(out/'cut.json')
        body = g.canonical(dict(format='p0-synthetic-recovery-1',cut=token,registry=registry,entries=entries))
        g.cut_members(source)
        g.require(set(p.name for p in bindings.iterdir()) == set(files) and
                  all(g.stamp(p) == value for p, value in watched.items()), 'backup sources changed')
        g.require(all(fcntl.fcntl(fd,fcntl.F_GETLEASE)==fcntl.F_WRLCK for fd in held.values()),'lease broken')
        with g.cold['new_output'](out/'pack.json') as fd:
            g.require(os.write(fd,body)==len(body),'short pack receipt')
            g.require(set(out.iterdir()) == set(published) and all(g.stamp(p) == v for p,v in published.items()),
                      'backup outputs changed')
        with g.cold['opened'](out.parent,os.O_DIRECTORY | os.O_RDONLY) as fd:
            os.fsync(fd)
    return hashlib.sha256(body).hexdigest()


def verified_device(directory, identity, proof):
    """An opaque ciphertext copy doesn't prove it opens with this recovery key."""
    from chat import open_fixture
    present = 'device' in proof
    g.require(present == ('decrypted' in proof['apps']) == os.path.lexists(directory/'device.age'),
              'inconsistent sealed device proof')
    if present:
        try:
            device = open_fixture(directory/'device.age', identity, proof['device'])
        except sp.CalledProcessError:
            raise g.Invalid('cannot authenticate original device fixture') from None
        g.require(device['digest'] == proof['apps']['decrypted'], 'different sealed question')
        return device


def check_bindings(directory, receipt, apps):
    files, registry = records(directory, apps)
    g.require(registry == receipt['registry'], 'wrong native accounts')
    for name in files:
        entry = receipt['entries'][name]
        limit = principals.LIMIT if name == principals.FILE else 4096
        raw = g.pinned_bytes(directory/name, entry['plain'], limit)
        g.require(len(raw) == entry['size'], 'wrong binding size')


def restore(source, expected, identity, out):
    # No source VM, original VMs' firmware, runner, live service, or build tree needed.
    g.private(source, True)
    inputs = {p:g.stamp(p) for p in (identity,source/'pack.json',source/'cut.json')}
    pack_info = exact(source/'pack.json',expected)
    g.require(pack_info['format']=='p0-synthetic-recovery-1', 'unknown format')
    cut = exact(source/'cut.json',pack_info['cut'])
    apps = recovery_proof(cut)['apps']
    files = [str(UUID(apps[label]))+'.json' for label in ('research','parked')] + [principals.FILE]
    names = [r+'.raw' for r in g.LABELS] + files
    entries = pack_info['entries']
    g.require(set(entries)==set(names), 'incomplete recovery')
    members = {source/'pack.json',source/'cut.json'} | {source/(name+'.age') for name in names}
    members.update(source/(role+'.qcow2') for role in g.LABELS)
    if 'device' in cut['proof']:
        members.add(source/'device.age')
    g.require(set(source.iterdir()) == members, 'unexpected pack files')
    g.require(not out.resolve().is_relative_to(source.resolve()), 'restore outside the pack')
    inputs.update({p:g.stamp(p) for p in members if p not in inputs})
    g.private(out.parent, True)
    # A new private directory on the same filesystem. Never overwrite, boot
    # or auto-retry a partially restored set. READY is the only ready marker.
    out.mkdir(mode=0o700)
    disks = out/'disposable'
    disks.mkdir(mode=0o700)
    bindings = out/'bindings'
    bindings.mkdir(mode=0o700)
    watched = {}
    if 'device' in cut['proof']:
        device = out/'device.age'
        g.durable(device, g.pinned_bytes(source/device.name, cut['proof']['device'], 4095))
        watched[device] = g.stamp(device)
    # Do not publish READY for a pack addressed to a different age identity
    # from the separately sealed device, even if both raw disks authenticate.
    verified_device(out, identity, cut['proof'])
    with g.cold['opened'](identity,os.O_RDONLY | os.O_NONBLOCK) as key:
        g.cold['check_file'](key)
        for name in names:
            path = (bindings if name in files else disks)/name
            watched[path] = unpack_file(source/(name+'.age'),key,path,entries[name])
            print('authenticated exact', 'receipt' if name in files else name,flush=True)
    for role, entry in cut['roles'].items():
        pair = g.paths(disks,role)
        g.require(entries[pair.disk.name]['plain']==entry['disk'], 'disk from different cut')
        g.clone(source/pair.image.name,pair.image)
        watched[pair.image] = g.stamp(pair.image)
        g.require(g.digest(pair.image)==entry['image'], 'root pin mismatch')
        g.standalone(pair.image)
        ident,_ = g.stopped_disk(pair.disk,role,expected=entry['disk'])
        g.require(ident==entry['uuid'], 'filesystem mismatch')
    check_bindings(bindings, pack_info, apps)
    for directory in (bindings,disks,out.parent):
        with g.cold['opened'](directory,os.O_RDONLY | os.O_DIRECTORY) as fd:
            os.fsync(fd)
    with g.cold['new_output'](out/'READY') as fd:
        body = g.canonical(cut)
        g.require(os.write(fd,body)==len(body), 'incomplete recovery receipt')
        g.require(set(source.iterdir()) == members and all(g.stamp(p) == v for p,v in inputs.items()),
                  'recovery inputs changed')
        g.require(set(out.iterdir()) == {bindings, disks, *(p for p in watched if p.parent == out)} and
                  set(disks.iterdir()) | set(bindings.iterdir()) == {p for p in watched if p.parent != out} and
                  all(g.stamp(p) == value for p, value in watched.items()), 'restored files changed before READY')
    return pack_info['cut']


def boot(source, expected, identity, out):
    # source: pack directory. out: existing verified restored files. No
    # references to the earlier store, paired run or issuing installation.
    import rehearse
    out = out.absolute()
    rehearse.preflight(out)
    g.private(out,True)
    g.private(source,True)
    g.private(identity)
    receipt = exact(source/'pack.json', expected)
    g.require(receipt['format']=='p0-synthetic-recovery-1', 'unknown format')
    with g.locked(out), principals.locked(out/'bindings', write=False):
        g.require(not os.path.lexists(out/'boot'), 'never retry a used destination')
        ready = out/'READY'
        watched = {ready:g.stamp(ready)}
        cut = exact(ready, receipt['cut'])
        proof = recovery_proof(cut)
        disks,bindings,evidence = out/'disposable',out/'bindings',out/'boot'
        g.private(disks,True)
        if 'device' in proof:
            watched[out/'device.age'] = g.stamp(out/'device.age')
        top = {*watched,disks,bindings}
        roots = {disks/(r+'.qcow2') for r in g.LABELS}
        raw_paths = {disks/(r+'.raw') for r in g.LABELS}
        def check_storage(*, started):
            g.private(disks,True)
            g.require(set(out.iterdir()) == (top|{evidence} if started else top) and
                      set(disks.iterdir()) == roots|raw_paths, 'unexpected restored storage')
        check_storage(started=False)
        watched.update({p:g.stamp(p) for p in [*roots,*bindings.iterdir()]})
        raw = {p:g.stamp(p) for p in raw_paths}
        for role in g.LABELS:
            entry = cut['roles'][role]
            g.require(g.inspect(g.paths(disks,role),role,entry)==entry['uuid'],'unexpected restored disk')
        check_bindings(out/'bindings', receipt, proof['apps'])
        device = verified_device(out, identity, proof)
        check_storage(started=False)
        g.require(all(g.stamp(p) == value for p, value in {**watched,**raw}.items()), 'restored files changed before boot')
        evidence.mkdir(mode=0o700)
        with g.cold['opened'](out,os.O_RDONLY | os.O_DIRECTORY) as fd:
            os.fsync(fd)
        apps = rehearse.observe(disks,evidence,device,completion=proof['completion'])
        g.require(apps==proof['apps'], 'restored readback differs from original')
        phase = {1:'recover',2:'verify'}[proof['version']]
        rehearse.ledger(disks,evidence,phase,proof['ledger'])
        rehearse.schema(disks,evidence,'db-check' if proof['version']==1 else 'db-verify',
                        apps['task'],proof['completion'])
        check_bindings(bindings, receipt, apps)
        check_storage(started=True)
        # The returning guests write their raw disks, but must not replace them
        # or alter the roots, READY, sealed fixture or original bindings.
        g.require(all(g.stamp(p) == v for p,v in watched.items()) and
                  all(g.stamp(p)[:2] == v[:2] for p,v in raw.items()), 'restored files changed during boot')
        with g.cold['new_output'](evidence/'checked.json') as fd:
            body = g.canonical(dict(cut=receipt['cut'],apps=apps,registry=receipt['registry']))
            g.require(os.write(fd,body)==len(body),'short checked receipt')
    return receipt['cut']


if __name__ == '__main__':
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    ops = cli.add_subparsers(required=True)
    for action, fields in [(pack, ('store','expected','bindings','out','recipient')),
                           (restore, ('source','expected','identity','out')),
                           (boot, ('source','expected','identity','out'))]:
        command = ops.add_parser(action.__name__)
        command.set_defaults(action=action)
        for field in fields:
            command.add_argument(field, type=str if field in ('recipient','expected') else Path)
    args = vars(cli.parse_args())
    mode = args.pop('action')
    print(mode.__name__, mode(**args))
