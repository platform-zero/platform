"""Offline Ed25519 observer boundary. Verifier bindings come from separate operator policy.

Only a dedicated observer key, never a site TLS, issuer, recovery or user key.
This module does not generate keys, connect to a peer or grant live access.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'image/doctor'))
from inventory import encode, checked, require, PIN
from history import decode, publish, locked, LIMIT

DOMAIN=b'p0-doctor:observer:v1\x00'


@dataclass(frozen=True)
class Binding:
    site: str
    release: str
    inventory: str
    policy: str
    source: str
    public_key: bytes
    epoch: str
    ttl: int

    def __post_init__(self):
        for pin in (self.site,self.release,self.inventory,self.policy,self.epoch):
            checked(PIN,pin)
        require(self.source in {'services','workplace','browser','android','assessment','watchdog'})
        require(type(self.public_key) is bytes and len(self.public_key)==32)
        require(type(self.ttl) is int and 1<=self.ttl<=86400)

    def context(self):
        return dict(schema=1,site=self.site,release=self.release,inventory=self.inventory,
                    policy=self.policy,source=self.source,epoch=self.epoch,
                    key=hashlib.sha256(self.public_key).hexdigest())


def message(binding, sequence, utc, payload):
    require(type(sequence) is int and 0<sequence<2**63 and type(utc) is int and 10**9<=utc<10**10)
    require(type(payload) is dict)
    return dict(binding.context(),sequence=sequence,utc=utc,payload=payload)


def seal(binding, key, sequence, utc, payload, validate):
    validate(payload)
    body=message(binding,sequence,utc,payload)
    signature=key.sign(DOMAIN+encode(body))
    Ed25519PublicKey.from_public_bytes(binding.public_key).verify(signature,DOMAIN+encode(body))
    raw=encode({'body':body,'signature':signature.hex()})
    require(len(raw)<=LIMIT)
    return raw


def verify(binding, raw, now, validate):
    envelope=decode(raw)
    require(type(envelope) is dict and set(envelope)=={'body','signature'} and encode(envelope)==raw)
    body=envelope['body']
    require(type(body) is dict and set(body)==set(binding.context())|{'utc','sequence','payload'})
    expected=message(binding,body['sequence'],body['utc'],body['payload'])
    require(encode(body)==encode(expected) and 0<=now-body['utc']<=binding.ttl)
    signature=bytes.fromhex(checked(r'[a-f0-9]{128}',envelope['signature']))
    Ed25519PublicKey.from_public_bytes(binding.public_key).verify(signature,DOMAIN+encode(body))
    validate(body['payload'])
    return body


def accept(binding, raw, now, validate, inbox):
    """One bounded private inbox per binding. Never reset a lost high-water mark.

    An independently initialized anchor of 64 lowercase hex characters plus LF
    names the binding. First record is sequence 1. The most recent envelope must
    survive rotation. Any loss of inbox integrity calls for a new approved epoch.
    """
    body=verify(binding,raw,now,validate)
    with locked(inbox) as directory:
        anchor=inbox/'binding'
        require(anchor.is_file() and not anchor.is_symlink() and anchor.stat().st_size==65 and
                anchor.read_bytes()==hashlib.sha256(encode(binding.context())).hexdigest().encode()+b'\n')
        records=[]
        for path in inbox.iterdir():
            if path==anchor or path.name=='head':
                continue
            require(len(records)<128 and path.is_file() and not path.is_symlink() and path.stat().st_nlink==1
                    and path.stat().st_size<=LIMIT)
            records.append(int(checked('[0-9]{19}',path.name)))
        head=inbox/'head'
        require(head.is_file() and not head.is_symlink() and head.stat().st_nlink==1 and head.stat().st_size==20)
        last=int(checked(r'[0-9]{19}\n',head.read_text()))
        require(sorted(records)==list(range(max(1,last-127),last+1)) and body['sequence']==last+1)
        if last:
            prior=(inbox/f'{last:019d}').read_bytes()
            previous=verify(binding,prior,decode(prior)['body']['utc'],validate)
            require(previous['sequence']==last and previous['utc']<=body['utc'])
        if len(records)==128:
            oldest=inbox/f'{min(records):019d}'
            raw_old=oldest.read_bytes()
            require(verify(binding,raw_old,decode(raw_old)['body']['utc'],validate)['sequence']==min(records))
            oldest.unlink()
            os.fsync(directory)
        # An interrupted head/record pair blocks further admission rather than
        # silently forgetting the latest observation. Never accept a gap.
        publish(inbox/'pending',f"{body['sequence']:019d}\n".encode())
        os.replace(inbox/'pending',head)
        os.fsync(directory)
        publish(inbox/f"{body['sequence']:019d}",raw)
    return body['payload']
