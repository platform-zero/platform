#!/usr/bin/python3 -IB
"""Privileged local admission boundary. Only a trusted OIDC frontend may invoke this helper."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from accounts import provision, read_roster, run, save_roster
from admission import allocate, authenticate, nonce, sign


def signing_credential():
    # Only the privileged service supplies this path. The data disk and the
    # incoming request cannot select a signer.
    directory = Path(os.environ.get('CREDENTIALS_DIRECTORY', ''))
    key = directory/'workplace-ssh-ca'
    if (not directory.is_absolute() or directory.is_symlink() or key.is_symlink()
            or not key.is_file()):
        raise PermissionError('no signing credential')
    info = key.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        raise PermissionError('unsafe signing credential')
    return key


def process(operation, request):
    state = Path('/run/workplace/challenges')
    state.mkdir(exist_ok=True, mode=0o700)
    now = int(time.time())
    if operation == 'begin':
        active = 0
        for pending in state.iterdir():
            if pending.stat().st_mtime < now-180:
                pending.unlink()
            else:
                active += 1
        if active >= 128:
            raise RuntimeError('busy')
        challenge = secrets.token_hex(32)
        digest = nonce(request['key'], challenge)
        with (state/challenge).open('x') as out:
            out.write(request['key'])
        return {'challenge':challenge, 'nonce':digest}
    rows = read_roster()
    if operation == 'suspend':
        row, = [r for r in rows if r['issuer']==request['issuer'] and r['sub']==request['sub']]
        row['enabled'] = False
        save_roster(rows)
        # Revocation must not depend on a healthy home or container store.
        (Path('/run/workplace/principals') / row['name']).unlink(missing_ok=True)
        (Path('/run/workplace/assurance') / row['name']).unlink(missing_ok=True)
        (Path('/run/workplace/providers') / str(row['uid']) / 'bedrock.json').unlink(missing_ok=True)
        run('loginctl', 'disable-linger', row['name'])
        run('loginctl', 'terminate-user', row['name'])
        return {'suspended':row['name']}
    if operation != 'complete':
        raise ValueError('unknown operation')
    challenge = request['challenge']
    if not re.fullmatch('[a-f0-9]{64}', challenge):
        raise ValueError('invalid challenge')
    pending = state/challenge
    key = pending.read_text()
    issued = int(pending.stat().st_mtime)
    pending.unlink()
    if not now-180 <= issued <= now:
        raise PermissionError('expired challenge')
    policy = json.loads(Path('/work/ssh/policy.json').read_bytes())
    issuer, subject, deadline = authenticate(policy, request['id_token'], key, challenge)
    signer = signing_credential()
    row, new = allocate(rows, issuer, subject)
    if new:
        save_roster(rows+[row])
    provision(row, create=new)
    return {'account':row['name'], 'certificate':sign(signer, row, key, deadline)}


if __name__ == '__main__':
    os.umask(0o077)
    if os.geteuid() or not os.path.ismount('/work') or len(sys.argv) != 2:
        raise SystemExit('requires local privileged caller and work disk')
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise ValueError('request too large')
        with open('/run/workplace/control.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            reply = process(sys.argv[1], json.loads(data))
        print(json.dumps(reply))
    except Exception as error:
        # Fixed categories only: never emit submitted keys, tokens, subject or exception text.
        category = type(error).__name__
        if category not in {'NotMember','InvalidSignatureError','ExpiredSignatureError','ImmatureSignatureError',
                            'MissingRequiredClaimError','InvalidAudienceError','InvalidIssuerError','PermissionError',
                            'FileNotFoundError','CalledProcessError','ValueError','TypeError','KeyError','AttributeError'}:
            category = 'refused'
        raise SystemExit('admission failed: '+category) from None
