"""Private Worklane SSH transport. Only the disposable pair may run the lifecycle probe."""
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time


HOST = '10.77.0.2'


def ssh(home, account, command, *, key=None, terminal=False):
    key = key or account
    if account not in ('caowner','capeer','excluded') or key not in ('caowner','capeer','excluded'):
        raise PermissionError('not an assurance identity')
    if terminal!=(command in ('worklane open assurance','worklane open parked')):
        raise ValueError('terminal reserved for interactive lane access')
    native=account==key and account in ('caowner','capeer') and (command=='worklane create-client assurance' or
                                        re.fullmatch('worklane client assurance '+LANE.decode(),command))
    if not native and command!='id' and not re.fullmatch(r'worklane (list|(create|start|open|stop) (assurance|parked)|delete (assurance|parked) --confirm|replace assurance dev)',command):
        raise ValueError('not an assurance operation')
    # Never retry a transport automatically: a missing reply is uncertain.
    # The restricted client handshake, not the environment, owns the wait.
    connect=['-o','ConnectTimeout=10']
    if os.environ.get('P0_CA_SUPERVISED')=='1':
        import progress
        if progress.supervised():connect=[]
    return ['ssh','-F','/dev/null','-tt' if terminal else '-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes',
            '-o','IdentityAgent=none','-o','ConnectionAttempts=1',*connect,'-o','StrictHostKeyChecking=yes',
            '-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no','-o','UserKnownHostsFile='+str(home/'known'),
            '-o','CertificateFile='+str(home/(key+'-cert.pub')),'-i',str(home/key),account+'@'+HOST,command]


def withdraw(terminal,tty,home):
    # The test-only, pre-authorized Workplace fixture runs the actual local
    # suspension helper. No service control credentials cross the SSH link.
    with terminal.Desktop(tty) as session:
        session.focus(allow_new=True)
        session.send('test ! -e ~/.withdraw-assurance && echo ready-$(id -un)')
        session.wait('active owner','ready-lane')
        session.send('touch ~/.withdraw-assurance')
        (home/'phase').write_text('disconnect')
        end=time.monotonic()+35
        while time.monotonic()<end:
            try: session.tmux('has-session')
            except sp.CalledProcessError: return
            time.sleep(.25)
        raise RuntimeError('owner session survived suspension')


def agent_cycle(terminal,home,check,tty,restart):
    def phase(name): (home/'phase').write_text(name)
    with terminal.Desktop(tty) as owner:
        owner.focus(allow_new=False)
        phase('cleared')
        terminal.model(owner,False)
        if restart:
            owner.send('test -e ~/.agent-clear && rm -- ~/.agent-{issue,renew,clear} && echo cleared-$(id -un)')
            owner.wait('same home without provider lease','cleared-lane')
            owner.detach()
            return
        phase('issue')
        owner.send('lease=/etc/workplace-providers/bedrock.json; touch ~/.agent-issue && '
                   'for i in {1..100}; do if test -r "$lease"; then echo issued-$(id -un); break; fi; sleep .2; done')
        owner.wait('initial synthetic projection','issued-lane')
        terminal.model(owner,True)
        # A concurrent second account must not inherit the active projection.
        check('peer','capeer','worklane create parked',match=rb'parked '+LANE+rb'\n',timeout=300)
        with terminal.Desktop(ssh(home,'capeer','worklane open parked',terminal=True)) as other:
            other.focus(allow_new=True)
            terminal.model(other,False)
            other.detach()
        check('peer','capeer','worklane stop parked',match=rb'p0-lane-parked\n')
        check('peer','capeer','worklane delete parked --confirm',match=rb'p0-lane-parked\n')
        check('peer','capeer','worklane list')
        phase('models')
        terminal.two_models(owner)
        phase('renew')
        owner.send('prior=$(stat -c %i "$lease") && touch ~/.agent-renew && for i in {1..100}; do '
                   'if test -r "$lease" && test "$(stat -c %i "$lease")" != "$prior"; '
                   'then echo renewed-$(id -un); break; fi; sleep .2; done')
        owner.wait('atomic replacement','renewed-lane')
        terminal.model(owner,True)
        phase('clear')
        owner.send('touch ~/.agent-clear && for i in {1..100}; do if test ! -e "$lease"; '
                   'then echo withdrawn-$(id -un); break; fi; sleep .2; done')
        owner.wait('withdrawal','withdrawn-lane')
        terminal.model(owner,False)
        owner.detach()


def isolation(terminal,home,check,restart):
    (home/'phase').write_text('parked')
    if not restart:
        check('parked','caowner','worklane create parked',match=rb'parked '+LANE+rb'\n',timeout=120)
    tty=ssh(home,'caowner','worklane open parked',terminal=True)
    with terminal.Desktop(tty) as second:
        second.focus(allow_new=True)
        if not restart:
            second.send('test ! -e ~/parked && echo "$P0_LANE_ID" > ~/parked')
        second.send('test ! -e ~/identity && test "$(cat ~/parked)" = "$P0_LANE_ID" && echo separate-$(id -un)')
        second.wait('independent home','separate-lane')
        second.detach()
    with terminal.Desktop(ssh(home,'caowner','worklane open assurance',terminal=True)) as first:
        first.focus(allow_new=False)
        (home/'phase').write_text('separation')
        first.send('test ! -e ~/parked && test "$(cat ~/identity)" = "$P0_LANE_ID" && echo separate-$(id -un)')
        first.wait('original home','separate-lane')
        (home/'phase').write_text('limits')
        first.send('(cd /sys/fs/cgroup && read quota period < cpu.max && test "$quota" -eq "$((period*2))" && '
                   'test "$(cat memory.max)" = 4294967296 && test "$(cat pids.max)" = 1024 && echo limits-$(id -un))')
        first.wait('cgroup bounds','limits-lane')
        first.detach()
    check('parked','caowner','worklane stop parked',match=rb'p0-lane-parked\n')
    if restart:check('parked','caowner','worklane delete parked --confirm',match=rb'p0-lane-parked\n')


LANE=rb'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}'
PARKED=rb'parked\t(exited|stopped)\n'
RUNNING=rb'assurance\trunning\n'


def disposable(home,phase='disposable'):
    issued=phase in ('cycle','cycle-return')
    if not issued and phase not in ('install','restart','disposable','withdraw','revoked','commission','agent','cleared'):
        raise ValueError('unknown sibling phase')
    lane=home/'lane.id'
    restart=phase in ('restart','cleared','cycle-return')
    if restart or phase=='revoked':
        expected=lane.read_bytes()
        if not re.fullmatch(LANE,expected): raise ValueError('invalid original lane')
    elif os.path.lexists(lane):
        raise PermissionError('not a fresh lifecycle')
    def check(stage, account, command, *, key=None, timeout=45, match=b'', denial=None):
        (home/'phase').write_text(stage)
        result = sp.run(ssh(home,account,command,key=key),stdin=sp.DEVNULL,capture_output=True,timeout=timeout)
        if denial is not None:
            if result.returncode!=denial[0] or denial[1] not in result.stderr or result.stdout:
                raise RuntimeError('unexpected authorization decision')
        elif result.returncode or not re.fullmatch(match,result.stdout):
            raise RuntimeError('unexpected Worklane result')
        return result.stdout
    def denied():
        check('revoked','caowner','worklane list',denial=(255,b'Permission denied'))
        check('unaffected','capeer','worklane list')
        (home/'phase').write_text('complete')
    if phase=='revoked':return denied()
    inventory=b'('+RUNNING+PARKED+b'|'+PARKED+RUNNING+b')' if phase in ('restart','cycle-return') else RUNNING
    check('owner','caowner','worklane list',match=inventory if restart else b'')
    check('peer','capeer','worklane list')
    check('excluded','excluded','worklane list',denial=(255,b'Permission denied'))
    check('mismatch','caowner','worklane list',key='capeer',denial=(255,b'Permission denied'))
    check('shell','caowner','id',denial=(1,b'worklane: only worklane commands are allowed'))
    if not restart:
        created=check('create','caowner','worklane create assurance',match=rb'assurance '+LANE+rb'\n',timeout=300)
        expected=created.split()[1]
        check('start','caowner','worklane start assurance')
    check('running','caowner','worklane list',match=inventory)
    check('isolation','capeer','worklane list')
    check('other','capeer','worklane start assurance',denial=(1,b'worklane: unknown lane'))
    if phase=='commission':
        with lane.open('xb') as stream: stream.write(expected)
        (home/'phase').write_text('complete')
        return
    if phase!='disposable':
        sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'workplace/tests'))
        import terminal
        os.chdir(home)
        (home/'phase').write_text('reopen' if restart else 'desktop')
        tty=ssh(home,'caowner','worklane open assurance',terminal=True)
        if phase=='withdraw':
            (home/'phase').write_text('withdraw')
            withdraw(terminal,tty,home)
            with lane.open('xb') as stream: stream.write(expected)
            return denied()
        terminal.check(tty,expected.decode('ascii'),restart)
        if issued or phase in ('agent','cleared'):agent_cycle(terminal,home,check,tty,restart)
        if phase not in ('agent','cleared'):isolation(terminal,home,check,restart)
        if not restart:
            with lane.open('xb') as stream: stream.write(expected)
            (home/'phase').write_text('complete')
            return
        if restart and phase!='cleared':
            check('stop','caowner','worklane stop assurance',match=rb'p0-lane-assurance\n')
            check('replace','caowner','worklane replace assurance dev',timeout=600,match=b'assurance '+expected+b'\n')
            (home/'phase').write_text('developer')
            terminal.check(tty,expected.decode('ascii'),True,dev=True)
    check('stop','caowner','worklane stop assurance',match=rb'p0-lane-assurance\n')
    check('delete','caowner','worklane delete assurance --confirm',match=rb'p0-lane-assurance\n')
    check('clean','caowner','worklane list')
    if issued:
        # Keep actual deletion and active withdrawal independent. Use one
        # final, distinct synthetic home for the session that will be cut.
        created=check('create','caowner','worklane create assurance',match=rb'assurance '+LANE+rb'\n')
        if created.split()[1]==expected:raise RuntimeError('reused deleted lane')
        (home/'phase').write_text('withdraw')
        withdraw(terminal,tty,home)
        return denied()
    (home/'phase').write_text('complete')


if __name__=='__main__':
    if len(sys.argv)!=2 or os.environ.get('PW_CA_FRESH')!='1' or not os.getuid():
        raise SystemExit(2)
    disposable(Path(os.environ['PW_SITE']),sys.argv[1])
