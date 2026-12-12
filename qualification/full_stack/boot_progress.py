"""Local diagnostic timeline. No free-text guest fields and no qualification outcomes."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import time

UNITS = tuple(Path(__file__).with_name('boot-units.list').read_text('ascii').splitlines())
if (not 1 <= len(UNITS) <= 256 or len(set(UNITS)) != len(UNITS) or
        not all(re.fullmatch(r'p0[a-z0-9-]{1,76}\.service', u) for u in UNITS)):
    raise ValueError('invalid boot observation vocabulary')
STATES = {'-':'not-listed', 'i':'inactive', 'p':'start-pre', 's':'starting',
          'h':'start-post', 'a':'active', 'x':'active-exited', 'd':'stopping', 'f':'failed', 'o':'other'}
DIAG = {'permission','disk','memory','database-lock','provisioning','bind',
        'health-timeout','removed','early-exit','timeout'}


class Timeline:
    def __init__(self, scratch, number, phases, clock=time.monotonic):
        self.path = Path(scratch)/f'boot-site-{number}.jsonl'
        self.file = os.fdopen(os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w',buffering=1)
        self.clock, self.phases = clock, phases
        self.start = self.clock(); self.previous = None; self.since = {}
        self.heard = self.changed = None
        self.next_wait = self.start+15

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.file.close()

    def event(self, kind, **fields):
        # Callers supply enums, trusted code constants and counters only.
        row = dict(elapsed_s=round(self.clock()-self.start,1), event=kind, **fields)
        print(json.dumps(row,separators=(',',':')),file=self.file,flush=True)

    def snapshot(self, payload):
        now = self.clock()
        if payload != b'unavailable':
            if len(payload)!=len(UNITS) or any(chr(c) not in STATES for c in payload):
                raise RuntimeError('invalid boot snapshot')
            current = payload.decode('ascii')
            transitions = {}; starting = {}
            for i,(unit,c) in enumerate(zip(UNITS,current,strict=True)):
                if self.previous is None or self.previous[i]!=c:
                    self.since[unit]=now
                    if self.previous is not None or c not in '-i': transitions[unit]=STATES[c]
                if c in 'psh': starting[unit]=[STATES[c],round(now-self.since[unit],1)]
            if current != self.previous: self.changed=now
            self.previous=current
            self.event('guest-sample', counts=dict(Counter(STATES[c] for c in current)),
                       unchanged_s=round(now-self.changed,1), starting=starting, changes=transitions)
        else:
            self.event('guest-sample-unavailable')
        self.heard=now; self.next_wait=now+25

    def grafana(self, payload):
        vocab = (('unknown','database-connect','migrating','migrations-complete','http-start'),
                 ('unknown','absent','empty-or-other','nonempty'),
                 ('unknown','not-listening','listening'),
                 ('no-address','no-status','http-200','http-1xx','http-2xx','http-3xx','http-4xx','http-5xx',
                  'mixed','refused','network-error','timed-out','unavailable'))
        fields = payload.decode('ascii',errors='replace').split(' ')
        if len(fields)!=4 or not all(v in allowed for v,allowed in zip(fields,vocab)):
            raise RuntimeError('invalid Grafana observation')
        self.event('grafana-probe', log_phase=fields[0], database_file=fields[1],
                   namespace_listener=fields[2], native_http=fields[3])

    def waiting(self):
        now=self.clock()
        if now < self.next_wait: return
        self.event('waiting-for-sample', last_guest_signal_s_ago=None if self.heard is None else round(now-self.heard,1),
                   console_phases=sorted(self.phases.copy()))
        self.next_wait=now+15
