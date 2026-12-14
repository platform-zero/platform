"""Compatibility API for the ordered SSO suites and cumulative fixture profiles."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'journey_core'))
from journey_registry import HERE, ROOT, JOURNEYS, inventory, names, read, required_cases


def selection():
    """Use the maintained full inventory, not a second copy of its fragment pins."""
    release = read(ROOT/'release/p0-canonical-full.json')
    return dict(schemaVersion=2, authMode='sso', fullStack=True, fragments=release['fragments'])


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


def case_roster(case, disjoint, files=False, social=False, importer=False, operators=False,
                board=False, desk=False, chore=False, home=False, terminal=False, media=False):
    flags = (disjoint,files,social,importer,operators,board,desk,chore,home,terminal,media)
    if any(type(value) is not bool for value in flags) or tuple(sorted(flags,reverse=True))!=flags:
        raise ValueError('noncumulative fixture profile')
    if case not in required_cases():
        raise ValueError('unknown client fixture')
    level,cast = ROSTERS.get(case,(0,'original'))
    return cast if sum(flags)>=level else 'original'
