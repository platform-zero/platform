"""Verify a provisioned application principal, separately from a human SSH login.

Call only from trusted commissioning code with the site's pinned signing keys,
expected client registration and an independently established lane/owner binding.
An access token for this verifier must never be forwarded to another service.
"""
import json
from pathlib import Path
import os
import time
from uuid import UUID

import jwt


def identify(policy, client, proof):
    if not policy['issuer'].startswith('https://') or not client or client==policy['client']:
        raise ValueError('invalid workload registration')
    if not isinstance(proof,str) or len(proof)>32768:
        raise ValueError('expected a signed access token')
    kid=jwt.get_unverified_header(proof)['kid']
    key,=[key for key in policy['jwks']['keys'] if key.get('kid')==kid and key.get('alg')=='RS256'
          and key.get('kty')=='RSA' and key.get('use')=='sig']
    claims=jwt.decode(proof,jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key)),
                      algorithms=['RS256'],issuer=policy['issuer'],audience='workplace-identity',
                      options={'require':['iss','sub','azp','iat','exp','typ','aud']})
    now=int(time.time())
    if not (claims['typ']=='Bearer' and claims['azp']==client and isinstance(claims['sub'],str)
            and 0<len(claims['sub'])<=255 and type(claims['iat']) is int and type(claims['exp']) is int
            and now-60<=claims['iat']<=now<claims['exp']<=claims['iat']+300):
        raise PermissionError('unexpected workload proof')
    return {'issuer':claims['iss'],'sub':claims['sub']}


def bind(directory, lane, owner, actor, *, returning):
    """Create once under exclusive commissioning lock. Never regenerate missing bindings on return."""
    root=Path(directory)
    if root.is_symlink() or root.stat().st_uid!=os.geteuid() or root.stat().st_mode&0o077:
        raise PermissionError('unsafe binding directory')
    if str(UUID(lane))!=lane or UUID(lane).version!=4:
        raise ValueError('invalid lane ID')
    if actor['issuer']!=owner['issuer'] or actor['sub']==owner['sub']:
        raise PermissionError('requires separate same-site actor')
    record={'lane':lane,'owner':owner,'actor':actor}
    target=root/(lane+'.json')
    if returning:
        if json.loads(target.read_bytes())!=record:
            raise PermissionError('binding changed')
        return
    for other in root.glob('*.json'):
        if json.loads(other.read_bytes())['actor']==actor:
            raise PermissionError('application subject already assigned')
    with target.open('x') as out:
        json.dump(record,out)
        out.flush()
        os.fsync(out.fileno())
    fd=os.open(root,os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
