#!/usr/bin/python3 -IB
"""Private Workplace development inventory. Never mutates the Services scorecard."""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
WORKPLACE=ROOT/'workplace'

PROCESS={
    'access':['first-login','issuer-subject','mfa','nonmember','session-revocation','new-login-denied'],
    'lifecycle':['create','open','stop','start','delete'],
    'isolation':['other-user','same-owner-other-lane','immutable-root','network','account-limits'],
    'persistence':['disconnect','reboot','replacement','stopped-stays-stopped','device-state'],
    'agent-operation':['stock-pi','account-provider','no-durable-provider-key','background-work','multiple-models'],
}
NATIVE={
    'planka':'move-comment','matrix':'encrypted-reply','forgejo':'issue-review','wikijs':'publish-revision',
    'seafile':'share-draft','stalwart':'mail-delivery','sogo':'schedule-contact','donetick':'complete-task',
    'searxng':'real-search','grafana':'author-dashboard','jupyterhub':'execute-notebook',
    'firefly-iii':'record-expense','homeassistant':'virtual-control','jellyfin':'play-resume','mastodon':'private-mention',
}
SCOPED={'planka':'planka-sso','matrix':'element-sso','forgejo':'forgejo-sso','stalwart':'localmail-sso','seafile':'seafile-sso',
        'homeassistant':'homeassistant-sso','jupyterhub':'jupyterhub-sso','sogo':'sogo','mastodon':'mastodon-sso','jellyfin':'jellyfin-sso','wikijs':'wikijs','grafana':'grafana-direct','searxng':'searxng',
        'firefly-iii':'firefly-direct','donetick':'donetick-direct'}


def _runner_paths():
    for path in (ROOT/'qualification/journey_core',WORKPLACE/'clients'):
        if str(path) not in sys.path:sys.path.insert(0,str(path))


def source_digest():
    _runner_paths()
    from plan import digest, runner_digest
    files={}
    for directory in (WORKPLACE, WORKPLACE/'guest',WORKPLACE/'tests',WORKPLACE/'clients'):
        for p in directory.iterdir():
            if p.name.startswith('.') or p.suffix=='.md' or p.is_dir(): continue
            if not p.is_file() or p.is_symlink(): raise ValueError('unsafe runner input')
            files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (ROOT/'image/virtio_mem.py',ROOT/'image/search_link.py',ROOT/'image/make-uefi-qcow2.sh',
              ROOT/'image/cold-site.py',ROOT/'qualification/integrity/generation.py',ROOT/'qualification/integrity/chat.py'):
        files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    return digest({'workplace':files,'services':runner_digest()})


def inventory():
    if set(SCOPED)!=set(NATIVE) or len(NATIVE)!=15:raise ValueError('unexpected client inventory')
    rows=[]
    for name,action in NATIVE.items():
        controls=['native.py '+name+(' IMAGE --real-search' if name=='searxng' else '')]
        if name=='searxng':
            controls.extend(['native.py searxng SEARCH_LANES_IMAGE --real-search --workload-accounts',
                             'paired.py SEARCH_LANES_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME --real-search'])
        elif name=='planka':
            controls.append('paired.py PLANKA_SSO_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME')
        rows.append(dict(id=name+'.'+action,group='native',diagnostics=controls,
                         requires=['own-account',action,'independent-witness','authorization']))
    if len({r['id'] for r in rows})!=len(NATIVE): raise ValueError('duplicate journey')
    return rows


def contract(runner):
    """Pure public plan, also checked when sealing or inspecting a stopped pair."""
    return dict(schema=2,planOnly=True,production=False,releaseCredit=False,profile='workplace-development',
                deployment='single-services-workplace-pair',sharedChecks=PROCESS,
                selected=inventory(),scopedControls=SCOPED,runnerSha256=runner)


def manifest():
    _runner_paths()
    from plan import digest
    from services import READS
    if set(NATIVE)!=set(READS)|{'stalwart','sogo','searxng'}:raise ValueError('unexpected client inventory')
    if any(not (WORKPLACE/'tests'/(name+'.cjs')).is_file() for name in NATIVE):
        raise ValueError('missing client driver')
    result=contract(source_digest())
    return {**result,'planSha256':digest(result)}


if __name__=='__main__':
    print(json.dumps(manifest(),indent=2))
