"""Drive a real SSH PTY through an isolated tmux socket. Never log terminal transcripts."""
import os
from pathlib import Path
import re
import subprocess as sp
import time


class Desktop:
    def __init__(self, command):
        self.path = str(Path.cwd()/('tty-' + os.urandom(4).hex() + '.sock'))
        self.command = command

    def tmux(self, *args):
        env = dict(os.environ, TERM='xterm-256color', LC_ALL='C.UTF-8')
        return sp.run(['tmux', '-f', '/dev/null', '-S', self.path, *args], env=env,
                      timeout=6, capture_output=True, check=True).stdout.decode()

    def __enter__(self):
        self.tmux('new-session', '-d', '-x', '160', '-y', '54', *self.command)
        return self

    def __exit__(self, *exc):
        try:
            self.tmux('kill-server')
        except sp.CalledProcessError:
            pass
        time.sleep(.5)

    def view(self):
        return self.tmux('capture-pane', '-p')

    def detach(self):
        self.tmux('send-keys', 'C-b', 'd')
        for _ in range(50):
            try:
                self.tmux('has-session')
            except sp.CalledProcessError:
                return
            time.sleep(.1)
        raise RuntimeError('desktop did not detach')

    def wait(self, stage, text, seconds=35):
        until = time.monotonic()+seconds
        while time.monotonic() < until:
            screen = self.view()
            if text in screen:
                return screen
            time.sleep(.2)
        markers = ['TUIOS', 'Welcome', 'lane@', 'terminal', 'bash-', 'Ctrl', 'main',
                   'error', 'Error', 'Usage', 'Window', 'session', 'failed', 'permission denied',
                   'No windows', 'create', 'press', 'worklane:', 'NORMAL', 'INSERT', 'MANAGE']
        raise RuntimeError(f'{stage} timeout; visible markers: {[m for m in markers if m in screen]}')

    def focus(self, *, allow_new):
        self.wait('desktop', 'main')
        until = time.monotonic()+12
        while time.monotonic() < until:
            visible = self.view()
            if 'lane@' in visible:
                break
            if allow_new and 'n  new window' in visible and 'Terminal UI Operating System' in visible:
                self.tmux('send-keys', 'n')
                break
            time.sleep(.2)
        self.wait('shell', 'lane@')
        self.tmux('send-keys', 'i')
        time.sleep(.25)
        self.tmux('send-keys', 'C-u')

    def send(self, command):
        self.tmux('send-keys', '-l', '--', command)
        self.tmux('send-keys', 'Enter')


def model(session, available):
    # The same PTY may have already shown both outcomes before renewal.
    tag=os.urandom(6).hex()
    if available:
        session.send(f'test ! -w /etc/workplace-providers/bedrock.json && p0-model --version >/dev/null && echo {tag}-$(id -un)')
        session.wait('account-bound synthetic Pi invocation',tag+'-lane')
    else:
        session.send(f'test ! -e /etc/workplace-providers/bedrock.json && ! p0-model --version >/dev/null 2>&1 && echo {tag}-$(id -un)')
        session.wait('lease absent',tag+'-lane')


def two_models(session):
    # Only get_state on two stock CLI processes. No prompt, tool request, provider login or inference.
    session.send('p0_state() { local d rc; d=$(mktemp -d) || return 1; (set -o pipefail; '
                 'echo \'{"type":"get_state","id":"local"}\' | HOME="$d" timeout 18 p0-model '
                 '--model "$1" --mode rpc --no-session -ne -ns -np -nc --no-themes 2>/dev/null | '
                 'jq -es --arg m "$1" \'length==1 and .[0].id=="local" and .[0].command=="get_state" '
                 'and .[0].success and .[0].data.messageCount==0 and .[0].data.model.provider=="amazon-bedrock" '
                 'and .[0].data.model.id==$m\' >/dev/null); rc=$?; rm -rf -- "$d"; return "$rc"; }')
    session.send('p0_state amazon.nova-micro-v1:0 & a=$!; p0_state amazon.nova-lite-v1:0 & b=$!; '
                 'wait "$a" && wait "$b" && echo selections-$(id -un)')
    session.wait('two concurrent stock Pi model selections without prompts','selections-lane',seconds=45)
    print('two concurrent Pi processes selected different Bedrock models; no inference',flush=True)


def device_digest(ssh_command):
    # An idle, previously enrolled real Matrix device. No key, database, user
    # name or device ID is returned through the terminal. Include SQLite sidecars.
    nonce = os.urandom(6).hex()
    with Desktop(ssh_command) as session:
        session.focus(allow_new=False)
        session.send('(set -eo pipefail; cd ~/.local/share/p0/matrix; test "$(stat -c %a .)" = 700; '
                     'test -O .; set -- *.db; test "$#" = 1; test -s "$1"; test -s binding.json; '
                     'test -z "$(find . -type l -print -quit)"; '
                     'sum=$(LC_ALL=C sha256sum -- * | sha256sum); '
                     f'echo {nonce}-$(id -un)-${{sum%% *}})')
        marker = nonce+'-lane-'
        screen = session.wait('private device continuity',marker)
        value, = re.findall(marker+r'([0-9a-f]{64})(?![0-9a-f])',screen)
        session.detach()
        return value


def check(ssh_command, lane_id, restart=False, *, peer=False, dev=False, access=None):
    with Desktop(ssh_command) as session:
        session.focus(allow_new=True)
        print('TUIOS shell visible', flush=True)
        if not restart:
            session.send('printf "%s\\n" "$P0_LANE_ID" > ~/identity && echo saved-$(id -un)')
            session.wait('home write', 'saved-lane')
        session.send('test "$(id -u)" = 1000 && ! touch /etc/forbidden 2>/dev/null && '
                     'test "$(cat ~/identity)" = "$P0_LANE_ID" && echo verified-$P0_LANE_ID')
        session.wait('identity, home and system boundary', 'verified-' + lane_id)
        if access:
            import hashlib
            expected=hashlib.sha256(access.research['sub'].encode()).hexdigest()
            session.send('a=/etc/workplace-actor/identity.json; test ! -w "$a" && '
                         'test "$(jq -er .lane "$a")" = "$P0_LANE_ID" && '
                         'echo actor-$(jq -jr .sub "$a" | sha256sum | cut -d" " -f1)')
            session.wait('read-only workload subject','actor-'+expected)
            session.send('test ! -e ~/parked && echo distinct-$(id -un)')
            session.wait('separate lane homes','distinct-lane')
            if not restart:
                model(session,True)
                two_models(session)
                issuer,subject=access.actors['alice']
                # Compare the replaced inode without exposing or hashing bearer bytes.
                session.send('lease=/etc/workplace-providers/bedrock.json; prior=$(stat -c %i "$lease") && echo prior-$(id -un)')
                session.wait('initial model projection','prior-lane')
                if access.request('model-test',issuer=issuer,sub=subject)!={'delivered':True}:
                    raise RuntimeError('synthetic replacement refused')
                session.send('test ! -w "$lease" && test "$(stat -c %i "$lease")" != "$prior" && '
                             'p0-model --version >/dev/null && echo renewed-$(id -un)')
                session.wait('atomic replacement in existing lane','renewed-lane')
                if access.request('model-clear',issuer=issuer,sub=subject)!={'delivered':True}:
                    raise RuntimeError('synthetic lease removal refused')
            model(session,False)
            print('model lease absent after withdrawal or restart; no inference',flush=True)
        if dev:
            session.send('command -v gcc && test "$(cat ~/identity)" = "$P0_LANE_ID" && echo replaced-$(id -un)')
            session.wait('developer image replacement', 'replaced-lane')
            print('replacement retained home and UUID on developer profile',flush=True)
        if not restart:
            session.send('LC_ALL=C fallocate -l 7G ~/quota-check 2>&1 | grep -q "Disk quota exceeded" && echo limited-$(id -un); rm -f ~/quota-check')
            session.wait('account storage quota','limited-lane')
        if peer:
            session.send("awk '$5==\"/\" && $6 ~ /^ro(,|$)/ {ok=1} END{exit !ok}' /proc/self/mountinfo && echo readonly-$(id -un)")
            session.wait('immutable root mount','readonly-lane')
            session.send('test -r /etc/workplace-peer.pem && getent hosts auth.p0.home.arpa | grep -q ^10.77.0.1 && echo peer-$(id -un)')
            session.wait('private link configuration', 'peer-lane')
            session.send('u=https://auth.p0.home.arpa/realms/p0v3; test "$(curl -fsS --max-time 12 --cacert /etc/workplace-peer.pem "$u/.well-known/openid-configuration" | jq -er .issuer)" = "$u" && echo discovery-$(id -un)')
            session.wait('verified Services discovery', 'discovery-lane')
            session.send("port=2993; if grep -Eq '^10[.]77[.]0[.]1[[:space:]]+mail$' /etc/hosts; then port=25; fi; timeout 4 bash -c \"exec 3<>/dev/tcp/10.77.0.1/$port\" 2>/dev/null; case $? in 1|124) echo restricted-$(id -un);; esac")
            session.wait('private mail not exposed', 'restricted-lane')
            print('lane read issuer discovery over verified private HTTPS',flush=True)
        session.send('pi --version && echo stock-$(id -un)')
        session.wait('Pi version', 'stock-lane')
        session.send("p0 matrix reply --help >/dev/null && python3 -IB -c 'import nio.crypto; assert nio.crypto.ENCRYPTION_ENABLED' && echo encrypted-$(id -un)")
        session.wait('native Matrix SDK and command', 'encrypted-lane')
        session.send("python3 -IB -c 'import av,vobject,aiohttp,markdown_it' && p0 forgejo head --help >/dev/null && p0 donetick do --help >/dev/null && echo clients-$(id -un)")
        session.wait('DAV, notebook, media and direct tasks package', 'clients-lane')
        session.send('export DETACH_MARK=$(cat /proc/sys/kernel/random/uuid); '
                     '(sleep 3; printf %s "$P0_LANE_ID" > "$HOME/$DETACH_MARK") & echo ready-$(id -un)')
        session.wait('detachment', 'ready-lane')
        session.detach()
    time.sleep(5)
    with Desktop(ssh_command) as session:
        session.focus(allow_new=False)
        session.send('test -n "$DETACH_MARK" && echo survived-$(id -un)')
        session.wait('persistent shell', 'survived-lane')
        session.send('test "$(cat "$HOME/$DETACH_MARK")" = "$P0_LANE_ID" && rm -- "$HOME/$DETACH_MARK" && echo background-$(id -un)')
        session.wait('background job completed', 'background-lane')
        if os.environ.get('P0_WORKPLACE_REVIEW') == '1':
            from screenshot import review
            review(session, lane_id, 'replace' if dev else 'restart' if restart else 'install')
        session.detach()
        print('nonroot, home, system boundary, stock Pi and detached shell checked', flush=True)
