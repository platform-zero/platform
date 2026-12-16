"""Disposable Matrix cold witness. A synthetic device store password, never a login grant.

The test provisions the password itself *before* creating its own device. Keep
it only in a sealed fixture input, with the independent sender's public keys
and a hash of the random question. No chat history, OAuth token or signing
seed belongs in the fixture. Returning checks use no session or write API.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generation as g


def validate(row):
    g.require(set(row)=={'device','peer','room','event','password','digest'} and
              re.fullmatch('[0-9A-F]{16}',row['device']) and
              re.fullmatch(r'![A-Za-z0-9._:=-]{4,254}',row['room']) and
              re.fullmatch(r'\$[A-Za-z0-9_-]{43}',row['event']) and
              re.fullmatch('[A-Za-z0-9_-]{43}',row['password']) and
              re.fullmatch('[0-9a-f]{64}',row['digest']), 'wrong synthetic fixture')
    peer = row['peer']
    g.require(set(peer)=={'curve','signing','user','id'} and peer['user']=='@chatalice:matrix.p0.home.arpa'
              and re.fullmatch('[A-Za-z0-9_-]{4,64}',peer['id'])
              and all(re.fullmatch('[A-Za-z0-9+/]{43}',peer[k]) for k in ('curve','signing')),
              'wrong independent device')
    return row


class Fixture:
    def __init__(self, recipient):
        g.require(re.fullmatch('age1[a-z0-9]{58}',recipient), 'need disposable recipient')
        self.recipient = recipient
        self.password = secrets.token_urlsafe(32)
        self.device = None
        self.sealed = False

    def provision(self, item):
        grant = item['grant']
        g.require(grant['service']=='matrix' and grant['username']=='@chatbob:matrix.p0.home.arpa' and
                  grant['origin']=='https://matrix.p0.home.arpa', 'not the disposable Matrix actor')
        if item['args']==['init']:
            g.require(self.device is None, 'refusing repeated setup')
            self.device = grant['device']
        g.require(self.device and self.device==grant['device'], 'device changed')
        grant['key'] = self.password

    def witness(self, item, reply, output):
        if item['args'] != ['read']:
            return
        fields = item['body']
        text = reply['result']['text']
        g.require(not self.sealed and text==fields['expected'] and re.fullmatch('Review requested [a-f0-9]+',text),
                  'unexpected disposable question')
        row = validate(dict(device=self.device,peer=item['grant']['peer'],password=self.password,
                            room=fields['room'],event=fields['event'],digest=hashlib.sha256(text.encode()).hexdigest()))
        with g.cold['new_output'](output) as fd:
            sp.run(['age','-e','-r',self.recipient],input=g.canonical(row),stdout=fd,stderr=sp.DEVNULL,
                   timeout=20,check=True)
        self.sealed = True


def open_fixture(path, key, pin):
    g.private(key)
    ciphertext = g.pinned_bytes(path, pin, 4095)
    with g.cold['opened'](key,os.O_RDONLY) as fd:
        payload = sp.check_output(['age','-d','-i',f'/proc/self/fd/{fd}'],pass_fds=(fd,),input=ciphertext,
                                  stderr=sp.DEVNULL,timeout=20)
    return validate(json.loads(payload))
