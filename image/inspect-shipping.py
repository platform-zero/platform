#!/usr/bin/python3
"""Report installed bytes from a trusted, standalone P0 QCOW2. No mount or boot.

Output: JSON lines. Root metadata uses squashfs-tools pseudo-file syntax
(escaped paths, inode types, timestamps, modes, UID/GID, links and xattrs).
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
        sp.run(['dd', f'if={raw}', 'of=media', 'bs=1M', 'iflag=skip_bytes,count_bytes',
                f"skip={parts[1]['start'] * 512}", f"count={parts[1]['size'] * 512}", 'status=none'], cwd=work, check=True)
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
