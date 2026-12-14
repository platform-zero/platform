#!/usr/bin/python3 -IB
"""Private Workplace development inventory. Never mutates the Services scorecard."""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
WORKPLACE=ROOT/'workplace'
sys.path[:0]=[str(ROOT/'qualification/journey_core'),str(WORKPLACE/'clients')]
from plan import digest, runner_digest
from services import READS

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
COLLAB={
    'human-research':['planka','searxng','wikijs','seafile','matrix'],
    'lane-review':['forgejo','matrix'],
}
SCOPED={'planka':'planka-sso','matrix':'element-sso','forgejo':'forgejo-sso','stalwart':'localmail-sso','seafile':'seafile-sso',
        'homeassistant':'homeassistant-sso','jupyterhub':'jupyterhub-sso','sogo':'sogo','mastodon':'mastodon-sso','jellyfin':'jellyfin-sso','wikijs':'wikijs','grafana':'grafana-direct','searxng':'searxng',
        'firefly-iii':'firefly-direct','donetick':'donetick-direct'}


def source_digest():
    files={}
    for directory in (WORKPLACE, WORKPLACE/'guest',WORKPLACE/'tests',WORKPLACE/'clients'):
        for p in directory.iterdir():
            if p.name.startswith('.') or p.suffix=='.md' or p.is_dir(): continue
            if not p.is_file() or p.is_symlink(): raise ValueError('unsafe runner input')
            files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (ROOT/'image/virtio_mem.py',ROOT/'image/search_link.py',ROOT/'image/make-uefi-qcow2.sh'):
        files[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    return digest({'workplace':files,'services':runner_digest()})


def inventory():
    if set(NATIVE)!=set(READS)|{'stalwart','sogo','searxng'} or (len(PROCESS),len(NATIVE),len(COLLAB))!=(5,15,2):
        raise ValueError('unexpected client inventory')
    rows=[]
    for name,checks in PROCESS.items():
        rows.append(dict(id='workplace.'+name,group='workplace',requires=checks,
                         controls=['diagnostic.py']+(['paired.py'] if name=='isolation' else [])))
    for name,action in NATIVE.items():
        controls=[]
        if name in SCOPED:
            if not (WORKPLACE/'tests'/(name+'.cjs')).is_file(): raise ValueError('missing client driver')
            controls=['native.py '+name+(' IMAGE --real-search' if name=='searxng' else '')]
            if name=='searxng':
                controls.extend(['native.py searxng SEARCH_LANES_IMAGE --real-search --workload-accounts',
                                 'paired.py SEARCH_LANES_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME --real-search'])
            elif name=='planka':
                controls.append('paired.py PLANKA_SSO_IMAGE WORKPLACE_IMAGE KEYCLOAK_HOME')
        rows.append(dict(id=name+'.'+action,group='native',controls=controls,
                         requires=['independent-grant',action,'lane-attribution','human-readback','outsider-denial',
                                   'credential-replacement','revocation','persistent-state']))
    for name,apps in COLLAB.items():
        if not set(apps)<=NATIVE.keys(): raise ValueError('unknown collaboration application')
        procedure={'human-research':'research','lane-review':'lane-review'}[name]
        for path in (procedure+'.cjs','test-'+procedure+'.cjs'):
            if not (WORKPLACE/'tests'/path).is_file(): raise ValueError('missing collaboration procedure')
        rows.append(dict(id='collaboration.'+name,group='collaboration',controls=[],requires=apps,
                         offline=['node --test test-'+procedure+'.cjs'],procedure=procedure+'.cjs'))
    if len({r['id'] for r in rows})!=22: raise ValueError('duplicate journey')
    return rows


def manifest():
    result=dict(schema=1,planOnly=True,production=False,releaseCredit=False,profile='workplace-development',
                selected=inventory(),scopedControls=SCOPED,runnerSha256=source_digest())
    return {**result,'planSha256':digest(result)}


if __name__=='__main__':
    print(json.dumps(manifest(),indent=2))
