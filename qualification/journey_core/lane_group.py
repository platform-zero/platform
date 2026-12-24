"""Mixed-site contracts and offline transport controls. Live handoffs use sibling_group."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import time

from workplace_plan import GROUPS, LANE_FIXTURES, MIXED_MODES, NATIVE, native_order


def contracts(mode,inventory,rows):
    # Both groups target the same commissioned mixed graph. The private run
    # does not replace the external search witness with a corpus or a stub.
    if mode not in GROUPS or any(r['id']=='searxng.search-local' for r in inventory):
        raise PermissionError('wrong native site')
    for row in rows:
        if [r for r in inventory if r['id']==row['id']]!=[row]:
            raise PermissionError('missing native contract')
    for variant,(_,key) in LANE_FIXTURES.items():
        fixture, = [r for r in inventory if r['id']==key]
        if variant=='search':
            if fixture['client']!='native': raise PermissionError('missing native search')
            continue
        if fixture.get('auth')!=('direct' if variant in MIXED_MODES else 'sso'):
            raise PermissionError('wrong native fixture')
    expected=['workplace.'+app+'.'+NATIVE[app] for app in native_order(mode)]
    if [r['id'] for r in rows if r['client']=='native']!=expected:
        raise PermissionError('unexpected native order')


@contextmanager
def descriptors(tap,wire):
    # The isolated unit gets the TAP and an anonymous fixed-case channel,
    # never the privileged controller, filesystem, or a command listener.
    if wire is None:
        yield tap
        return
    sender,receiver=socket.socketpair(type=socket.SOCK_SEQPACKET)
    with sender,receiver:
        if socket.send_fds(sender,[b'W'],[tap.fileno(),wire.fileno()])!=1:
            raise RuntimeError('incomplete descriptor transfer')
        yield receiver


def receive(fd,stack):
    from lane_link import verify
    with socket.socket(fileno=os.dup(fd)) as control:
        if control.family!=socket.AF_UNIX or control.type!=socket.SOCK_SEQPACKET:
            raise PermissionError('missing private descriptor handoff')
        raw,fds,flags,_=socket.recv_fds(control,2,2)
        for item in fds:
            stack.callback(os.close,item)
            os.set_inheritable(item,False)
        if raw!=b'W' or len(fds)!=2 or flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC):
            raise PermissionError('incomplete native descriptors')
    tap,cases=fds
    verify(tap)
    wire=stack.enter_context(socket.socket(fileno=os.dup(cases)))
    if wire.family!=socket.AF_UNIX or wire.type!=socket.SOCK_STREAM or wire.getsockname() or wire.getpeername():
        raise PermissionError('not a private session')
    return tap,wire


def clients(mode,access,home,wire,observed):
    from paired_native import applications
    from shared_vm import Session
    session=Session(wire,home,443,2993)
    session.ack(b'start\n')
    if mode=='integrated':
        from paired_search import exercise
        from search_case import COUNTERS
        with session.handoff(0,'searxng',workplace=True) as env, socket.socket(socket.AF_UNIX) as broker:
            broker.connect(str(Path(home)/'search-broker'))
            (Path(env['PW_SITE'])/'search-counts.json').symlink_to(COUNTERS)
            exercise(access,env,broker,counters=COUNTERS)
        observed('searxng')
    elif mode=='private':
        from principals import initialize
        initialize(Path.cwd()/'bindings')
    else:
        raise PermissionError('unknown native group')
    applications(access,session,observed=observed)
    if session.line(time.monotonic()+30)!=b'FULL-WORKPLACE-END' or session.pending:
        raise RuntimeError('incomplete native case sequence')
    # The root controller, not this session, consumes FULL-COMPLETE only
    # after restart, device-state verification and both clean shutdowns.
    session.ack(b'done\n')
