"""Offline Workplace contracts and bounded decoding of previous cycle records.

A standalone image digest is not a transport. Services must never attach a
Workplace OS, construct a P0WORK disk, or launch a nested Workplace guest.
"""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1]/'workplace/tests'), str(HERE.parents[1]/'image'),
                str(HERE.parent/'full_stack'), str(HERE.parents[1]/'workplace')]
from workplace_plan import GROUPS, PROCESS, inventory, LANE_FIXTURES, LANE_MODES, MIXED_MODES as MIXED_MODES, native_order

MODES = ('static','issuer','linked','isolation','persistence','mas','synapse',*LANE_FIXTURES,*GROUPS)
RETAIN_DEVICE = ('persistence','synapse',*GROUPS)
PHASES = ('install','restart')


def operation(mode):
    if mode=='mas':
        from mas_case import PROVIDER
        return PROVIDER
    if mode=='synapse':
        return 'provider.synapse'
    if mode in ('isolation','persistence',*GROUPS):
        return 'workplace.'+mode
    if mode not in MODES:
        raise PermissionError('unknown cycle')
    return next((key for key,value in LANE_MODES.items() if value==mode),'workplace.lifecycle')


def fixture_mode(mode):
    return 'matrix' if mode in ('mas','persistence','synapse') else mode


def selection(raw):
    if not re.fullmatch(rb'[a-z]+ [0-9a-f]{64}',raw) or raw.split()[0].decode() not in MODES:
        raise PermissionError('invalid Workplace commission')
    mode, pin = raw.decode('ascii').split()
    return mode,pin,requirements(mode)


def requirements(mode):
    if mode not in MODES:raise PermissionError('unknown Workplace contract')
    groups = ['lifecycle'] if mode=='static' else ['access','lifecycle','agent-operation']
    if mode in GROUPS:
        groups=list(PROCESS)
    elif mode in ('isolation',*RETAIN_DEVICE):
        groups.append('isolation' if mode=='isolation' else 'persistence')
    rows = [dict(id='workplace.'+name,client='lifecycle',witnesses=PROCESS[name]) for name in groups]
    fixture = fixture_mode(mode)
    if mode in GROUPS:
        cases={case['id'].split('.')[0]:case for case in inventory()}
        for app in native_order(mode):
            case=cases[app]
            rows.append(dict(id='workplace.'+case['id'],client='native',witnesses=case['requires']))
    elif fixture in LANE_FIXTURES:
        case, = [case for case in inventory() if LANE_MODES.get('workplace.'+case['id'])==fixture]
        rows.append(dict(id='workplace.'+case['id'],client='native',witnesses=case['requires']))
    if mode=='mas':
        from mas_case import CONTRACT
        rows.append(CONTRACT.copy())
    if mode=='synapse':
        rows.append(dict(id=operation(mode),client='provider',witnesses=[
            'room-membership','media-authorization','encrypted-room-history','recovered-device-keys']))
    return rows


def receipt(mode):
    steps = ['install']
    if mode in GROUPS:
        steps.extend('native '+app for app in native_order(mode))
    elif fixture_mode(mode) in LANE_FIXTURES:
        steps.append('native '+fixture_mode(mode))
    steps.append('restart')
    if mode in RETAIN_DEVICE:
        steps.append('device-retained')
    if mode=='synapse':
        steps.append('decrypted')
    return ('\n'.join([*steps,'verified'])+'\n').encode('ascii')


SOURCES = ('diagnostic','terminal','bound_ssh','issuer','native','lane_cycle','elastic_memory',
           'oidc','actor','admission','paired_board','paired_search','paired_native','review','lane_group','shared_vm')
ERRORS = ('timeout','process','assertion','runtime','permission','other')
SIGN_IN = ('browser','password','otp','callback')


def diagnostic(module,kind):
    return module in SOURCES and (kind in ERRORS or (module=='issuer' and kind in SIGN_IN))


def fault(error):
    kind = next((name for cls,name in [(TimeoutError,'timeout'),(subprocess.TimeoutExpired,'timeout'),
                 (subprocess.CalledProcessError,'process'),(AssertionError,'assertion'),
                 (PermissionError,'permission'),(RuntimeError,'runtime')] if isinstance(error,cls)),'other')
    tb=error.__traceback__
    location=None
    while tb:
        source=Path(tb.tb_frame.f_code.co_filename)
        if source.stem in SOURCES and source.suffix=='.py' and 0<tb.tb_lineno<10000:
            stage=getattr(error,'issuer_phase',None) if source.stem=='issuer' else None
            location=f'fault {source.stem} {tb.tb_lineno} {stage if stage in SIGN_IN else kind}'
        tb=tb.tb_next
    return location


def failure(mode,raw):
    prefix,_,last=raw.removesuffix(b'\n').rpartition(b'\n')
    if match:=re.fullmatch(rb'fault ([a-z_]{1,24}) ([1-9][0-9]{0,3}) ([a-z]{1,12})',last):
        module,line,kind=(item.decode('ascii') for item in match.groups())
        if diagnostic(module,kind):
            print('CA Workplace fault:',module,line,kind,flush=True)
            raw=prefix+b'\n' if prefix else b''
    if mode=='wikijs' and re.fullmatch(rb'install\nwiki (?:[0-9]|1[01])\n',raw):
        print('CA Wiki stage:',int(raw.split()[-1]),flush=True)
    if not raw:return 'launch'
    if mode in GROUPS and raw.startswith(b'install\n'):
        seen=raw.splitlines()
        for name in native_order(mode):
            if ('native '+name).encode() not in seen:
                print('CA Workplace missing:',name,flush=True)
                break
    if not receipt(mode).startswith(raw):return 'receipt'
    return 'restart' if b'restart\n' in raw else 'install'


def exercise(mode,pin,*,client_home=None,wire=None):
    # A stale caller (including a legacy group handoff) cannot start a VM.
    raise PermissionError('nested Workplace retired; independent sibling required')
