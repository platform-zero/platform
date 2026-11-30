"""Read the pinned public amd64 ELF AS DATA; never load or execute it."""
import hashlib
import json
from pathlib import Path
import sys

ELF = '573de72bfac6ea2df48eb846063586ba5411e94549a369f4cf5558a0b667ad8c'
IMAGE = 'a080fe345c08dd54faeb5a8121c035e74a823f111cf9209bd228b886474e15b7'
# File offsets in .rodata, not disassembled/retyped SQL. Identical to the
# string operands of user.NewSQLiteManager and message.NewSQLiteStore's fresh migrations.
SLICES = dict(auth=(0x13f0fe5,3616), cache=(0x13c57ac,1485), version=(0x1395442,119), stamp=(0x1399141,163))


def extract(path):
    b = Path(path).read_bytes()
    if hashlib.sha256(b).hexdigest() != ELF: raise ValueError('foreign native image')
    for contract in (b'NTFY_PASSWORD=... ntfy user add [--role=admin|user] USERNAME',
                     b'ntfy token add [--expires=<duration>] [--label=..] USERNAME',
                     b'token %s created for user %s, never expires\n', b'^tk_[-_A-Za-z0-9]{29}$'):
        if contract not in b: raise ValueError('foreign CLI contract')
    return json.dumps({k:b[o:o+l].decode('ascii') for k,(o,l) in SLICES.items()},sort_keys=True,separators=(',',':'))+'\n'


if __name__=='__main__': sys.stdout.write(extract(sys.argv[1]))
