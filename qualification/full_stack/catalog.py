"""Compatibility API for the ordered SSO suites and cumulative fixture profiles."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'journey_core'))
from journey_registry import HERE, ROOT, JOURNEYS, inventory, names, read, required_cases
sys.path.insert(0, str(ROOT/'image/profiles'))
from full_selection import selection


# These are commissioning capabilities, not a second list of clients. Each
# generation includes every previous cast. Older wrappers pass positional flags.
CAPABILITIES = ('disjoint','files','social','importer','operators','board','desk',
                'chore','home','terminal','media')
CUMULATIVE = dict.fromkeys(CAPABILITIES,True)


def _rosters():
    generations = read(HERE/'rosters.json')
    if generations.keys()!=CUMULATIVE.keys():
        raise ValueError('unknown commissioning capability')
    behaviors = {app+'.'+spec['behavior']:(app,client)
                 for app,definition in inventory()[1].items()
                 for client,spec in definition['clients'].items()}
    result = {}
    for level,flag in enumerate(CAPABILITIES,1):
        for behavior,cast in generations[flag].items():
            if behavior not in behaviors or behaviors[behavior] in result:
                raise ValueError('unknown or repeated roster binding')
            result[behaviors[behavior]] = level,cast
    names([cast for _,cast in result.values()])  # unique, bounded labels only
    return result


ROSTERS = _rosters()


def actor_profile(*values, **flags):
    """Normalize legacy positional or named capabilities to a reviewed prefix."""
    if len(values)>len(CAPABILITIES) or flags.keys() & set(CAPABILITIES[:len(values)]):
        raise ValueError('invalid fixture arguments')
    flags.update(zip(CAPABILITIES,values))
    if flags.keys()-CUMULATIVE.keys() or any(type(v) is not bool for v in flags.values()):
        raise ValueError('unknown fixture capability')
    enabled = dict.fromkeys(CAPABILITIES[:sum(flags.values())],True)
    if any(not flags.get(key) for key in enabled):
        raise ValueError('noncumulative fixture profile')
    return enabled


def case_roster(case, *values, **flags):
    actors = actor_profile(*values, **flags)
    if case not in required_cases():
        raise ValueError('unknown client fixture')
    level,cast = ROSTERS.get(case,(0,'original'))
    return cast if len(actors)>=level else 'original'
