"""Caller supplies trusted site policy, pinned Keycloak key set and an SSH CA signer.
No access token forwarding, browser sessions, user name matching or shell arguments.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

import jwt
from accounts import principal, validate


def public_key(text):
    if not isinstance(text, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}', text):
        raise ValueError('expected a bare Ed25519 public key')
    decoded = base64.b64decode(text[12:], validate=True)
    if len(decoded) != 51 or not decoded.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'):
        raise ValueError('bad SSH wire key')
    return decoded


def nonce(key, challenge):
    if not re.fullmatch('[0-9a-f]{64}', challenge):
        raise ValueError('invalid challenge')
    return hashlib.sha256(b'workplace-v1\0' + public_key(key) + bytes.fromhex(challenge)).hexdigest()


class NotMember(PermissionError):
    """Valid session without the required application grant."""


def authenticate(policy, token, key, challenge):
    """An ID token for this one PKCE client. Never discover a key from the token."""
    if not isinstance(token, str) or len(token) > 32768:
        raise ValueError('invalid proof')
    issuer = policy['issuer']
    if not issuer.startswith('https://') or policy['acr'] in ('', '0', '1'):
        raise ValueError('need HTTPS and an explicit site MFA assurance level')
    client = policy['client']
    header = jwt.get_unverified_header(token)
    keys = [k for k in policy['jwks']['keys'] if k['kid'] == header['kid'] and k.get('use') == 'sig'
            and k.get('alg') == 'RS256' and k['kty'] == 'RSA']
    if len(keys) != 1:
        raise ValueError('unknown signing key')
    claims = jwt.decode(token, jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(keys[0])),
                        algorithms=['RS256'], audience=client, issuer=issuer,
                        options={'require': ['sub','iss','aud','iat','exp','auth_time','nonce','acr','azp']})
    now = int(time.time())
    if not (claims['azp'] == claims['aud'] == client and claims['acr'] == policy['acr']
            and type(claims['auth_time']) is int and now-120 <= claims['auth_time'] <= now
            and type(claims['iat']) is int and now-120 <= claims['iat'] <= now
            and type(claims['exp']) is int and claims['exp'] > now
            and isinstance(claims['nonce'], str) and secrets.compare_digest(claims['nonce'], nonce(key, challenge))):
        raise PermissionError('workplace admission refused')
    # Keycloak omits the group mapper entirely for an ungrouped subject.
    if not isinstance(claims.get('groups'), list) or '/workspace-users' not in claims['groups']:
        raise NotMember('workspace membership required')
    return issuer, claims['sub'], min(now + 300, claims['exp'])


def allocate(roster, issuer, subject):
    rows = validate(roster)
    for row in rows:
        if (row['issuer'], row['sub']) == (issuer, subject):
            if not row['enabled']:
                raise PermissionError('suspended')
            return row, False
    # Local handles are deterministic, not editable email or preferred_username claims.
    uid = max((r['uid'] for r in rows), default=9999) + 1
    row = dict(name='wp' + principal(issuer, subject)[3:19], uid=uid,
               issuer=issuer, sub=subject, enabled=True)
    validate(rows + [row])
    return row, True


def save_roster(path, rows):
    validate(rows)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as out:
        json.dump(rows, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def sign(ca_file, row, key, deadline):
    """Local OpenSSH signer for disposable guests; no default site CA."""
    public_key(key)
    if not row['enabled'] or not 0 < deadline - int(time.time()) <= 300:
        raise PermissionError('expired grant')
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/'login.pub'
        path.write_text(key+'\n')
        subprocess.run(['ssh-keygen', '-q', '-s', str(ca_file), '-I', 'wp-'+secrets.token_hex(16),
                        '-n', principal(row['issuer'], row['sub']), '-V', f'-1s:0x{deadline:x}',
                        '-O', 'clear', '-O', 'permit-pty', str(path)],
                       stdin=subprocess.DEVNULL, check=True, timeout=5)
        return path.with_name('login-cert.pub').read_text()
