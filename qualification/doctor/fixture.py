"""Attach a read-only Services sweep to the disposable observer (no installed agent)."""
from pathlib import Path
import hashlib
import json
import shlex

ROOT = Path(__file__).resolve().parents[2]


def script(inventory):
    files = {name:(ROOT/'image/doctor'/name).read_text() for name in ('inventory.py','observe.py')}
    files['inventory.json'] = json.dumps(inventory, sort_keys=True, separators=(',', ':'))+'\n'
    files['run.py'] = '''import json
from observe import sweep
with open('inventory.json') as stream:
    inventory=json.load(stream)
print(json.dumps(sweep(inventory),sort_keys=True,separators=(',',':')))
'''
    body = ['(', 'set -euo pipefail', 'umask 077', 'temp=$(mktemp -d /run/doctor-test.XXXXXXXX)',
            'cd "$temp"', 'trap \'rm -f inventory.py observe.py run.py inventory.json; rmdir "$temp"\' EXIT']
    for name, text in files.items():
        end = 'END_'+hashlib.sha256(text.encode()).hexdigest()
        body.extend([f"cat >{shlex.quote(name)} <<'{end}'",text.rstrip('\n'),end])
    body.extend(['value=$(timeout 45 python3 -EBs run.py)', 'printf "SWEEP %s\\n" "$value" >&3', ')'])
    return '\n'.join(body)+'\n'
