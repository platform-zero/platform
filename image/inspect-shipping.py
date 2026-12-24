#!/usr/bin/python3
"""Report installed bytes from a trusted, standalone P0 QCOW2. No mount or boot.

Output: JSON lines. New templates include ext4 inode metadata and file hashes.
Historic live media retain the original squashfs-tools pseudo-file format.
This is an independent observation, NOT an allowlist or proof of admission.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile


def digest(stream, size):
    h = hashlib.sha256()
    while size:
        data = stream.read(min(size, 1 << 20))
        if not data:
            raise ValueError('truncated file data')
        size -= len(data)
        h.update(data)
    return h.hexdigest()


def file_record(path, name):
    with path.open('rb') as stream:
        size = path.stat().st_size
        return dict(file=name, bytes=size, sha256=digest(stream, size))


def root_records(stream):
    # -pf avoids unpacking privileged nodes or losing original ownership under
    # an unprivileged account. Fail on unknown data layout rather than shifting
    # every following file's digest. Keep metadata as emitted, including links.
    rows = []
    for line in stream:
        if line == b'#\n':
            break
        rows.append(line.removesuffix(b'\n'))
    if stream.readline() != b'# START OF DATA - DO NOT MODIFY\n' or stream.readline() != b'#\n':
        raise ValueError('unexpected unsquashfs pseudo-file header')
    offset = 0
    for row in rows:
        record = dict(root=row.decode('utf-8', 'surrogateescape'))
        regular = re.fullmatch(rb'(?:\\.|[^ \\])+ R \d+ [0-7]+ \d+ \d+ (\d+) (\d+) [01]', row)
        if regular:
            size, start = map(int, regular.groups())
            if start != offset:
                raise ValueError('unexpected SquashFS data offset')
            record['sha256'] = digest(stream, size)
            offset += size
        elif re.match(rb'(?:\\.|[^ \\])+ R ', row):
            raise ValueError('unknown regular-file metadata')
        yield record
    if stream.read(1):
        raise ValueError('unaccounted SquashFS data')


def debug(work, commands):
    # Pass only numeric inode references to debugfs, never guest paths. Its
    # exit code alone does not report all failed reads.
    result = sp.run(['/usr/sbin/debugfs','-f','-','media'],cwd=work,check=True,
                    input=('\n'.join(commands)+'\n').encode('ascii'),capture_output=True,
                    env={'LC_ALL':'C','TZ':'UTC'})
    if not re.fullmatch(rb'debugfs [^\n]+\n',result.stderr):
        raise ValueError('ext4 inspection error')
    chunks = result.stdout.split(b'debugfs: ')
    if chunks.pop(0) or len(chunks)!=len(commands):
        raise ValueError('unexpected debugfs framing')
    for cmd,chunk in zip(commands,chunks,strict=True):
        header,_,body = chunk.partition(b'\n')
        if header!=cmd.encode('ascii'):
            raise ValueError('unexpected debugfs command')
        yield body


def ext4_records(work):
    # Breadth first, with bounded extraction. No device nodes or guest links
    # are created on the host; long symlink targets need their own data read.
    pending = [(2,'')]
    seen = set()
    while pending:
        dirs,pending = pending[:128],pending[128:]
        rows = []
        for (directory,parent),listing in zip(dirs,debug(work,[f'ls -p <{i}>' for i,_ in dirs]),strict=True):
            if directory in seen:
                raise ValueError('directory loop')
            seen.add(directory)
            for line in listing.splitlines():
                if not line:
                    continue
                _,number,mode,owner,group,name,size,_ = line.split(b'/')
                ino = int(number)
                if not ino or name==b'..' or (name==b'.' and parent):
                    continue
                path = parent+name.decode('utf-8','surrogateescape')
                kind = {4:'D',8:'R',10:'S',2:'C',6:'B',1:'I',12:'P'}[int(mode,8)>>12]
                if kind=='D' and name!=b'.':
                    pending.append((ino,path+'/'))
                rows.append((path,ino,kind,int(size or b'0'),mode[-4:].decode(),int(owner),int(group)))
        while rows:
            batch,rows = rows[:128],rows[128:]
            commands = [f'stat <{row[1]}>' for row in batch]
            stats = list(debug(work,commands))
            files = []
            for index,(_,ino,kind,size,*_) in enumerate(batch):
                if kind=='R' or (kind=='S' and size>=60):
                    files.append(f'dump <{ino}> file-{index}')
            if files:
                list(debug(work,files))
            for index,((path,ino,kind,size,mode,uid,gid),details) in enumerate(zip(batch,stats,strict=True)):
                if not details.startswith(f'Inode: {ino} '.encode()):
                    raise ValueError('missing inode metadata')
                record = dict(root=f'{path} {kind} {mode} {uid} {gid}',path=path,inode=ino,
                              metadata=details.decode('utf-8','surrogateescape').splitlines())
                data = work/f'file-{index}'
                if kind=='R' or (kind=='S' and size>=60):
                    if data.stat().st_size!=size:
                        raise ValueError('incomplete ext4 file')
                    if kind=='S':
                        record['target']=data.read_bytes().decode('utf-8','surrogateescape')
                    else:
                        record['sha256']=file_record(data,path)['sha256']
                    data.unlink()
                yield record


def inventory(image, work):
    image = image.resolve(strict=True)
    info = json.loads(sp.check_output(['qemu-img', 'info', '-f', 'qcow2', '--output=json', image]))
    if 'backing-filename' in info or info.get('format-specific', {}).get('data', {}).get('data-file'):
        raise ValueError('expected a standalone root image')
    yield file_record(image, 'root.qcow2')
    raw = work/'disk.raw'
    sp.run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', image, raw], check=True)
    table = json.loads(sp.check_output(['/usr/sbin/sfdisk', '-J', raw]))['partitiontable']
    parts = table['partitions']
    names = [p['name'] for p in parts]
    if table['label'] != 'gpt' or table['sectorsize'] != 512 or names not in (['P0ROOT'], ['P0ESP', 'P0ROOT']):
        raise ValueError('unexpected boot layout')
    esp = f"{raw}@@{parts[0]['start'] * 512}"
    if len(parts) == 2:
        sp.run(['dd', f'if={raw}', 'of=media', 'bs=1M', 'iflag=skip_bytes,count_bytes','conv=sparse',
                f"skip={parts[1]['start'] * 512}", f"count={parts[1]['size'] * 512}", 'status=none'], cwd=work, check=True)
        sp.run(['/usr/sbin/e2fsck','-fn','media'],cwd=work,check=True,stdout=sp.DEVNULL)
        listing, = debug(work,['ls -p <2>'])
        if b'/boot//' in listing:
            dst = work/'BOOTX64.EFI'
            sp.run(['mcopy','-i',esp,'::/EFI/BOOT/BOOTX64.EFI',dst],check=True)
            yield file_record(dst,'EFI/BOOT/BOOTX64.EFI')
            raw.unlink()
            yield from ext4_records(work)
            return
    for name in ('EFI/BOOT/BOOTX64.EFI', 'EFI/BOOT/grub.cfg', 'live/vmlinuz', 'live/initrd.img', 'live/filesystem.squashfs'):
        dst = work/Path(name).name
        if len(parts) == 1 or name.endswith('.EFI'):
            sp.run(['mcopy', '-i', esp, '::/'+name, dst], check=True)
        else:
            sp.run(['/usr/sbin/debugfs', '-R', f'dump /{name} {dst.name}', 'media'], cwd=work, check=True)
        yield file_record(dst, name)
    raw.unlink()
    (work/'media').unlink(missing_ok=True)
    with sp.Popen(['unsquashfs', '-processors', '2', '-pf', '-', work/'filesystem.squashfs'], stdout=sp.PIPE) as proc:
        yield from root_records(proc.stdout)
    if proc.returncode:
        raise ValueError('SquashFS readback failed')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: inspect-shipping.py ROOT.qcow2 > inventory.jsonl')
    with tempfile.TemporaryDirectory() as tmp:
        for record in inventory(Path(sys.argv[1]), Path(tmp).resolve()):
            print(json.dumps(record, sort_keys=True))
