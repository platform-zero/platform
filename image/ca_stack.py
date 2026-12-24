#!/usr/bin/python3 -IB
"""Resolve a scoped CA target to its reviewed selection. The compiler owns closure."""
import argparse
from dataclasses import dataclass, replace
import json
from pathlib import Path
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/'qualification/journey_core'),str(ROOT/'workplace/tests')]
from assurance import projection
from journey_registry import JOURNEYS, inventory, read, scoped_case
from workplace_plan import LANE_FIXTURES, LANE_MODES, MIXED_MODES, SIBLING_POLICIES


@dataclass(frozen=True)
class Stack:
    selection: Path
    fixture: str
    mode: str
    client: str
    native: str | None

    def check(self,bundle):
        return check(bundle,[self])

    def require_fixture(self,bundle,rows):
        if not any(row['id']==self.fixture and row.get('auth')==self.mode for row in rows):
            raise ValueError('missing scoped fixture')
        if self.native:
            from sibling_native import token_routes
            token_routes(self.native,bundle/'site-templates/caddy.json')
            if self.native=='wikijs' and 'wiki-bound-roster' not in (bundle/'site-policy.list').read_text().splitlines():
                raise ValueError('missing native Wiki fixture')


def check(bundle,targets):
    auth=read(bundle/'auth-plan.json')
    for target in targets:
        if auth['mode']!=target.mode or sorted(auth['roots'])!=sorted(read(target.selection)['fragments']):
            raise ValueError('wrong scoped graph')
    rows=projection(bundle)['functional']
    for target in targets:target.require_fixture(bundle,rows)
    return auth['fragments']


def resolve(journey,mode=None):
    native=None
    fixture=journey
    if journey in LANE_MODES:
        lane=LANE_MODES[journey]
        native,fixture=LANE_FIXTURES[lane]
        required='direct' if lane in MIXED_MODES else 'sso'
        if native not in SIBLING_POLICIES or mode not in (None,required):
            raise ValueError('requires a separate Workplace authority or another authentication mode')
        mode=required
    mode=mode or 'sso'
    (app,client),driver=scoped_case(fixture,mode)
    if driver.suite=='offline-recovery':raise ValueError('requires independent recovery custody')
    # JupyterHub shares the Notebook-owned selection. Do not guess another
    # stack by dependency count or silently add privileged native tokens.
    candidates=[JOURNEYS/app]
    if not (candidates[0]/f'stack-{mode}.json').exists():
        products,_=inventory()
        candidates=[JOURNEYS/key for key,item in products.items()
                    if item.get('parent')==app and item.get('providedByParent')]
    if len(candidates)!=1:raise ValueError('missing or ambiguous scoped selection')
    directory,=candidates
    path=directory/f'stack-{mode}.json'
    variant=directory/f'stack-native-{mode}.json'
    if native and variant.exists():path=variant
    # CA exercises the direct guard without the legacy media and backup peers.
    if driver.suite=='decisions':path=ROOT/'release/p0-qual-crowdsec-direct.json'
    if path.is_symlink() or not path.is_file():raise ValueError('missing reviewed stack')
    graph=read(path)
    if graph['authMode']!=mode or not any(ref.split('/')[1]==directory.name for ref in graph['fragments']):
        raise ValueError('incompatible stack')
    return Stack(path,fixture,mode,client,native)


def related(keys,mode=None):
    """Only share a reviewed selection. Never synthesize a roster or merge grants."""
    if not keys or len(keys)!=len(set(keys)):raise ValueError('expected distinct journeys')
    targets=[resolve(key,mode) for key in keys]
    selections={t.selection for t in targets}
    if len(selections)==1:return targets
    products,_=inventory()
    roots={}
    policy=None
    for path in selections:
        selection=read(path)
        roots[path]={ref.split('/')[1] for ref in selection.pop('fragments')}
        if policy is not None and selection!=policy:raise ValueError('incompatible scoped authorities')
        policy=selection
    required=set.union(*roots.values())
    candidates=[p for p,apps in roots.items() if required<=apps]
    if not candidates:
        # A parent entry is also a journey; an infrastructure dependency is not.
        # This only nominates a selection. The compiled projection must agree.
        candidates=[p for p,apps in roots.items() if required<=apps|{products[a].get('parent') for a in apps}]
    if len(candidates)!=1:raise ValueError('no unique shared selection; run separately')
    return [replace(t,selection=candidates[0]) for t in targets]


def describe(key,target):
    return dict(journey=key,mode=target.mode,fixture=target.fixture,android=target.client=='stock-android',
                sibling=bool(target.native),launcher='test-sibling-ovmf.py' if target.native else 'test-assurance-ovmf.py',
                arguments=['--native',target.native] if target.native else ['--journey',key,'--mode',target.mode])


def commands(args,plans):
    if bool(args.android_image)!=any(p['android'] for p in plans) or bool(args.workplace)!=any(p['sibling'] for p in plans):
        raise ValueError('supply only the required Android or Workplace media')
    if (args.warm and not args.develop) or (args.develop and len(plans)!=1):
        raise ValueError('development requires one scoped target')
    image,scratch,pin=args.run
    for plan in plans:
        cmd=[sys.executable,'-IBu',HERE/plan['launcher'],Path(image).resolve(strict=True)]
        if plan['sibling']:
            workplace,peer_pin=args.workplace
            cmd.extend([Path(workplace).resolve(strict=True),scratch,'--service-pin',pin,'--workplace-pin',peer_pin])
        else:
            cmd.extend([scratch,'--sha256',pin])
            if plan['android']:cmd.extend(['--android-image',args.android_image])
        cmd.extend(plan['arguments'])
        if args.develop:cmd.extend(['--develop',args.develop])
        if args.warm:cmd.append('--warm')
        yield cmd


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journey',nargs='+')
    parser.add_argument('--mode',choices=('sso','direct'))
    action=parser.add_mutually_exclusive_group()
    action.add_argument('--compile',nargs=2,type=Path,metavar=('OCI_DIR','NEW_BUNDLE'))
    action.add_argument('--check',type=Path,metavar='BUNDLE')
    parser.add_argument('--run',nargs=3,metavar=('IMAGE','SCRATCH','SHA256'),help='use --check and the existing fresh launchers, one blank site per journey')
    parser.add_argument('--only',metavar='JOURNEY',help='launch one member of the checked related stack')
    parser.add_argument('--workplace',nargs=2,metavar=('IMAGE','SHA256'))
    parser.add_argument('--android-image',type=Path)
    parser.add_argument('--develop',metavar='NAME=SHA256')
    parser.add_argument('--warm',action='store_true')
    args=parser.parse_args()
    if args.run and not args.check:parser.error('--run requires --check BUNDLE')
    if not args.run and any((args.only,args.workplace,args.android_image,args.develop,args.warm)):parser.error('expected --run')
    if args.only is not None and args.only not in args.journey:parser.error('--only must name a requested journey')
    targets=related(args.journey,args.mode)
    selection=targets[0].selection
    plans=[describe(k,t) for k,t in zip(args.journey,targets,strict=True)]
    if args.only is not None:plans=[plan for plan in plans if plan['journey']==args.only]
    result=dict(selection=str(selection.relative_to(ROOT)),targets=plans)
    if args.compile:
        inputs,args.check=args.compile
        subprocess.run([HERE/'compile-canonical.sh',selection,inputs,args.check],check=True,stdout=sys.stderr)
    if args.check:result['closure']=check(args.check,targets)
    print(json.dumps(result,sort_keys=True),flush=True)
    if args.run:
        for plan,cmd in zip(plans,list(commands(args,plans)),strict=True):
            start=time.monotonic()
            try:subprocess.run(cmd,check=True)
            finally:print(plan['journey'],'elapsed seconds:',round(time.monotonic()-start,1),flush=True)


if __name__=='__main__':main()
