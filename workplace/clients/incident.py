"""Offline rendering of a single operator-selected, non-secret observation.

No filesystem paths, URLs, app grants or model requests. An imported report
cannot establish the identity or current state of a site by itself.
"""
import json
import re
import time


CHECKS={
    'ready':'Verify the user action and independent readback separately.',
    'running-only':'No admitted native outcome. Check a reviewed application-specific witness.',
    'completed':'The initializer receipts match. Do not repeat initialization.',
    'unconfirmed':'Inspect original intent and completion receipts. Never replay the initializer.',
    'missing':'Compare the loaded unit set to the installed release inventory.',
    'drift':'Verify the image against the independent release pin.',
    'limits-drift':'Compare effective cgroup limits to the compiled resource policy.',
    'changed':'Repeat a bounded read after the container identity stabilizes.',
    'probe-failed':'Check the listener and dependency paths separately.',
    'unknown':'Check observer coverage. No application failure can be inferred.',
    'activating':'Check startup progress against a comparable startup deadline.',
    'deactivating':'Check whether a planned shutdown is in progress.',
    'failed':'Compare the unit transition and exit evidence; do not assume OOM.',
    'inactive':'Check the expected lifecycle phase before inferring a fault.',
    'absent':'Confirm the expected container is missing from the system store.',
}


def unique(pairs):
    data=dict(pairs)
    if len(data)!=len(pairs):
        raise ValueError('duplicate field')
    return data


def render(raw, *, brief=False, now=None):
    if len(raw)>2048:
        raise ValueError('oversize observation')
    row=json.loads(raw,object_pairs_hook=unique)
    if (not isinstance(row,dict) or set(row)!={'schema','evidence','unit','state','utc','affectedDependencies'} or
            row['schema']!='p0-doctor-view-1' or not re.fullmatch('[0-9a-f]{64}',row['evidence']) or
            not re.fullmatch('p0v3-vm-[a-z][a-z0-9-]{0,63}',row['unit']) or row['state'] not in CHECKS or
            type(row['utc']) is not int or not 10**9<=row['utc']<10**10 or
            type(row['affectedDependencies']) is not int or not 0<=row['affectedDependencies']<=512):
        raise ValueError('invalid observation')
    age=(int(time.time()) if now is None else now)-row['utc']
    if age<0:
        raise ValueError('future observation')
    stale=age>120
    check='Check sample freshness and the independent heartbeat.' if stale else CHECKS[row['state']]
    result=dict(source='unverified-offline-copy',stateAtSample=row['state'],stale=stale,
                dependencyAttention=row['affectedDependencies']>0,nextCheck=check,cause='undetermined',repair=None)
    if not brief:
        return dict(result,evidence=row['evidence'],unit=row['unit'],ageSeconds=age)
    # No user-controlled strings, precise timestamps, addresses, identifiers,
    # or hashes cross the optional prompt boundary. The operator keeps the ID map.
    return {'review':'Use E1 only. No tools, commands or changes. Choose a possible alternative and a '
                     'discriminating check from the supplied lists, or abstain. Return JSON only: '
                     '{"cite":"E1","cause":"undetermined","alternative":"...","check":"..."}.',
            'E1':result, 'allowed':options(result)}


def options(observation):
    state=observation['stateAtSample']
    choices={'insufficient-evidence':'abstain'}
    if observation['stale'] or state=='unknown':
        choices['observer-gap']='check-heartbeat'
    else:
        if observation['dependencyAttention']:
            choices['dependency-unavailable']='check-provider'
        if state in ('missing','absent','limits-drift','drift'):
            choices['release-mismatch']='compare-release'
        elif state in ('ready','running-only'):
            choices['client-path']='check-client-witness'
        elif state=='probe-failed':
            choices['listener-unavailable']='check-listener'
            choices['consumer-route']='check-consumer-path'
        elif state in ('unconfirmed','completed'):
            choices['receipt-mismatch']='compare-receipts'
        else:
            choices['lifecycle-transition']='check-unit-history'
    return choices


def review(raw):
    # Model responses are untrusted input. Never print original text, tool calls,
    # URLs, reasoning, model-authored shell fragments or unbound evidence IDs.
    bundle=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(bundle,dict) or set(bundle)!={'view','suggestion'}:
        raise ValueError('invalid review')
    view=json.dumps(bundle['view']).encode()
    prompt=render(view,brief=True)
    result=bundle['suggestion']
    if (not isinstance(result,dict) or set(result)!={'cite','cause','alternative','check'} or
            result['cite']!='E1' or result['cause']!='undetermined' or
            result['alternative'] not in prompt['allowed'] or
            result['check']!=prompt['allowed'][result['alternative']]):
        raise ValueError('out-of-scope assistance')
    return dict(source='unverified-suggestion',suggestion=result,actionAuthorized=False)


def main(args,stream):
    try:
        if args==['review']:
            raw=stream.read(4097)
            if len(raw)>4096:
                raise ValueError('oversize review')
            result=review(raw)
        elif args in (['explain'],['brief']):
            result=render(stream.read(2049),brief=args==['brief'])
        else:
            raise ValueError('usage')
    except (ValueError,TypeError,RecursionError,OSError):
        print(json.dumps({'error':'invalid-offline-observation'}))
        return 1
    print(json.dumps(result,sort_keys=True))
    return 0
