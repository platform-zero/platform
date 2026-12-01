#!/usr/bin/python3
"""Private phase callback for appliance_keycloak_case.Case, not an executor or a receipt.
Only the pinned lifecycle/relay may provide the original site projection and run the Node step.
"""
from contextlib import contextmanager
from pathlib import Path
import runpy
from hashlib import sha256
import json
import re

KEY = 'prometheus--workflow--web--browser'
PHASES = ('first-use', 'reboot', 'restore')
ACTIONS = {'temporary-password', 'change-password', 'enroll-totp', 'redeem-mail'}
WINDOW = 'prometheus-original-window.json'
SERIES = 'process_start_time_seconds{instance="prometheus:9090",job="prometheus"}'
ORIGIN = 'https://prometheus.p0.home.arpa'


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    need(check_only is True and binding['case'] == KEY and row['adapter'] == 'runners/guest_prometheus_case.py')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](
        binding, row, paths, verify, save, check_only)


def need(value):
    if not value:
        raise ValueError('Prometheus phase binding refused')


def hexpin(s):
    return isinstance(s, str) and re.fullmatch('[0-9a-f]{64}', s) is not None


def pin(value):
    return sha256(json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


@contextmanager
def excluded_mail(core, phase, actor, *, ca, ca_sha, leaf_sha, password):
    """Open only the enrolled excluded person's initially empty read-only mailbox. Never on recovery."""
    need(phase == 'first-use' and actor['login'] == 'metricsvisitor' and actor['email'] == 'metricsvisitor@p0.home.arpa' and
         re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', actor['subject']) and
         sha256(ca).hexdigest() == ca_sha and hexpin(leaf_sha))
    with core._inbox(ca, leaf_sha.encode('ascii'), password, actor['email']) as client:
        spent = False
        def link():
            nonlocal spent
            need(not spent)
            spent = True
            return core._await_link(client, 90, lambda msg: core._verification_link(msg, actor['subject'], actor['email'], 'p0v3-edge'))
        try:
            yield link
        finally:
            spent = True


def checked_oracle(o, binding, install_intent):
    need(set(o) == {'binding','installIntent','window'} and o['binding'] == binding and o['installIntent'] == install_intent)
    w = o['window']
    need(set(w) == {'end','series','samples','sha256'} and type(w['end']) is int and 10**9 <= w['end'] < 10**10 and
         w['series'] == SERIES and isinstance(w['samples'], list) and 2 <= len(w['samples']) <= 8)
    previous = w['end'] - 60
    for pair in w['samples']:
        need(isinstance(pair, list) and len(pair) == 2)
        t, value = pair
        need(type(t) in (int,float) and previous < t <= w['end'] and isinstance(value, str) and
             re.fullmatch(r'[1-9][0-9]{9}(?:\.[0-9]{1,9})?', value) and float(value) <= t)
        previous = t
    need(w['sha256'] == pin([ORIGIN, f"{SERIES}[60s] @ {w['end']}", w['samples']]))
    return pin(['prometheus-window-v1', binding, install_intent, w['sha256']])


def run_phase(case, phase, site, actors, owner_enrollment_pin, trust_pin, run):
    """After Case.begin, before Case.completed. Publish only the phase step, never v2 results.
    run(packet, acknowledge) uses the original owner/recipient custody in a fresh pinned relay;
    acknowledge is host-only, exclusive and fsynced via Case.publish -> qualified-runner.save.
    """
    need(case.binding['case'] == KEY and case.binding.get('privateOwnerDelivery') is True and hexpin(case.binding['policySha256']) and phase in PHASES and PHASES.index(phase) == case.index and
         hexpin(case.pending) and case.pending == case.records[phase+'-intent.json'] and hexpin(owner_enrollment_pin) and hexpin(trust_pin))
    need(re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', site) and set(actors) == {'operator', 'excluded'})
    for role, login, email in [('operator','labowner','labowner@p0.invalid'), ('excluded','metricsvisitor','metricsvisitor@p0.home.arpa')]:
        a = actors[role]
        need(set(a) == {'login','email','subject'} and a['login'] == login and a['email'] == email and
             re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', a['subject']))
    need(actors['operator']['subject'] != actors['excluded']['subject'])
    case.unchanged()
    first = phase == 'first-use'
    rows = [[role, actors[role]['subject'], actors[role]['login'], actors[role]['email']] for role in ('operator','excluded')]
    binding = pin([KEY, ORIGIN, site, case.records['case-intent.json'], owner_enrollment_pin, trust_pin, *rows])
    def held(name):
        raw = (case.root / name).read_bytes()  # bounded and private in Case.unchanged; check pin on these bytes too
        need(len(raw) <= 16384 and sha256(raw).hexdigest() == case.records[name]); return json.loads(raw)
    original = oracle_pin = enrolled = None
    if not first:
        install = held('install-result.json')
        need(install['case'] == KEY and install['phase'] == 'INSTALL' and install['originalPrometheusWindowSha256'] == case.records[WINDOW])
        meta = held('prometheus-excluded-custody.json')
        need(meta['installIntent'] == case.records['first-use-intent.json'] and hexpin(meta['enrolledSha256']))
        enrolled = meta['enrolledSha256']
        original = held(WINDOW)
        oracle_pin = checked_oracle(original, binding, case.records['first-use-intent.json'])
    packet = dict(phase=phase, site=site, actors=actors, policySha256=case.binding['policySha256'], caseIntent=case.records['case-intent.json'], phaseIntent=case.pending,
                  ownerEnrollmentPin=owner_enrollment_pin, trustPin=trust_pin, original=original, installOraclePin=oracle_pin,
                  excludedCustodyPin=enrolled)
    step = case.publish('prometheus-'+phase+'.intent.json', {'phaseIntent': case.pending, 'ownerEnrollment': owner_enrollment_pin,
        'sourceWindow': None if first else case.records[WINDOW]})
    spent = set()
    def acknowledge(role, action, phase_intent):
        need(first and role == 'excluded' and phase_intent == case.pending and action in ACTIONS and action not in spent)
        spent.add(action)
        return case.publish('prometheus-excluded-'+action+'.intent.json', {'step': step, 'action': action})
    result = run(packet, acknowledge if first else None)
    need(spent == (ACTIONS if first else set()) and set(result) == {'oracle', 'oraclePin', 'excludedCustodyPin'} and
         hexpin(result['excludedCustodyPin']) and (first or enrolled == result['excludedCustodyPin']))
    o = result['oracle']
    need(result['oraclePin'] == checked_oracle(o, binding, case.records['first-use-intent.json']))
    if first:
        case.publish('prometheus-excluded-custody.json', {'installIntent':case.pending, 'enrolledSha256':result['excludedCustodyPin']})
        held_pin = case.publish(WINDOW, o)
    else:
        need(original == o and result['oraclePin'] == oracle_pin)
        held_pin = case.records[WINDOW]
    checked = case.publish('prometheus-'+phase+'.checked.json', {'step': step, 'originalWindow': held_pin, 'binding': binding})
    case.unchanged()
    return checked, held_pin  # to v2 Case.completed; isolation/settlement/clean shutdown remain outer requirements
