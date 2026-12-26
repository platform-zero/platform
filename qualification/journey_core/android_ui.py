"""Stock Android UI via UI Automator's accessibility tree, on the fixture's private ADB server."""
from contextlib import contextmanager
import json
import signal
import os
import re
import shlex
import subprocess as sp
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import progress
from signed_android import BROWSER, LAUNCHER, PERMISSIONS


@contextmanager
def tab_command(d,script,*args):
    """One isolated ADB forward; never reopen a tab to recover an action."""
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'))
    if not 0<port<65536:raise RuntimeError('invalid Custom Tab port')
    try:
        yield [*d.adb[:d.adb.index('env')],'node',script,str(port),*args]
    finally:
        d.cmd('forward','--remove','tcp:'+str(port))


@contextmanager
def tab_process(d,env,script,*args):
    """Drive the tab concurrently with native controls, reaping it before unforwarding."""
    with tab_command(d,script,*args) as cmd:
        proc=sp.Popen(cmd,env=env,start_new_session=True)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGTERM)
                try:proc.wait(timeout=5)
                except sp.TimeoutExpired:
                    os.killpg(proc.pid,signal.SIGKILL)
                    proc.wait()


def tab_failure(app,code):
    """Decode only stages registered for this native application's tab."""
    if type(code) is not int:return None
    stages=json.loads(Path(__file__).with_name('tab-stages.json').read_bytes())
    labels=stages['common']+stages['tls']+stages[app]
    index=code-stages['base']
    return labels[index] if 0<=index<len(labels) else None


def matches(nodes,package,key):
    return [n for n in nodes if (package is None or n.get('package')==package) and
            key in (n.get('text'),n.get('content-desc'),n.get('resource-id','').split('/')[-1])]


def control_bounds(nodes, package, label):
    """Bind a single tap to the same tree that established its meaning."""
    hits = [n for n in nodes if n.get('package') == package and label in (n.get('text'), n.get('content-desc'))]
    if len(hits) != 1:
        raise RuntimeError('expected one enabled Android control')
    return node_bounds(hits[0])


def node_bounds(node):
    """Check one already-selected node before issuing a gesture."""
    if node.get('enabled') != 'true':
        raise RuntimeError('expected one enabled Android control')
    box = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
    if not box:
        raise RuntimeError('missing Android control bounds')
    x, y, r, b = map(int, box.groups())
    if not (0 <= x < r <= 720 and 0 <= y < b <= 1280):
        raise RuntimeError('control outside the disposable display')
    return x, y, r, b


def tap_node(d,node,package):
    # Do not resolve the same label again in a later tree or a different app.
    if node.get('package')!=package:raise RuntimeError('unexpected Android control owner')
    x,y,r,b=node_bounds(node)
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def hide_keyboard(d):
    # Never send Back to the activity when there's no keyboard. A control
    # can appear in the accessibility tree while still behind the IME.
    def shown():
        command = "dumpsys input_method | grep -q 'mInputShown=true' && echo shown || :"
        return d.shell('sh','-c',command).strip() == b'shown'
    if shown():
        d.shell('input','keyevent',4)
        end=progress.horizon(6)
        while shown():
            if time.monotonic()>=end:raise RuntimeError('Android keyboard still visible')
            time.sleep(.2)


class ChromeRefusal(RuntimeError):
    def __init__(self, stage, message):
        super().__init__(message)
        self.stage=stage


def chrome_prompt(nodes):
    """Classify a stalled, pre-tab surface without exporting its contents."""
    chrome=[n for n in nodes if n.get('package')==BROWSER]
    if not chrome:
        if any(n.get('package')=='android' for n in nodes):return 'chrome-system'
        return None
    labels={v for n in chrome for v in (n.get('text'),n.get('content-desc')) if v}
    if 'Accept & continue' in labels or any('terms of service' in v.casefold() for v in labels):return 'chrome-terms'
    if 'Welcome to Chrome' in labels:return 'chrome-welcome'
    if any(n.get('resource-id','').startswith(BROWSER+':id/signin_fre_') for n in chrome):return 'chrome-first-run'
    return 'chrome-unrecognized'


def offline_welcome(nodes):
    # Without Play Services, the pinned native welcome may offer only a
    # plain Continue button. Never press a page control, accept terms, opt
    # into reporting or select an account under that label.
    if chrome_prompt(nodes)!='chrome-welcome':return None
    controls=[]
    for node in nodes:
        if node.get('package')!=BROWSER:continue
        resource=node.get('resource-id','')
        if (node.get('class')=='android.webkit.WebView' or node.get('checkable')=='true' or
                resource.startswith(BROWSER+':id/signin_fre_selected_account') or
                node.get('text') in ('Sign in','Use without an account','Continue without an account')):
            return None
        if node.get('text')=='Continue':controls.append(node)
    if len(controls)!=1:return None
    button=controls[0]
    if (button.get('resource-id') not in (BROWSER+':id/signin_fre_continue_button',BROWSER+':id/fre_continue_button') or
            button.get('clickable')!='true' or button.get('enabled')!='true'):return None
    return button


def deny_permission(d,tree):
    """Decline only the stock controller's ordinary denial, never an app button."""
    deny=[n for n in tree if n.get('package')==PERMISSIONS and
          n.get('resource-id')==PERMISSIONS+':id/permission_deny_button' and
          n.get('text') in ("Don't allow",'Don’t allow')]
    if len(deny)!=1:return False
    tap_node(d,deny[0],PERMISSIONS)
    return True


def initialize_chrome(d, *, mark=lambda _:None):
    """Accept the approved pinned browser's native first run before any login."""
    mark('chrome-setup')
    def start():
        status=d.shell('am','start','-W','-a','android.intent.action.MAIN','-c',
                       'android.intent.category.LAUNCHER','-p',BROWSER)
        if not re.search(rb'(?m)^Status: ok\r?$',status):
            raise RuntimeError('Chromium activity refused')
    start()
    dismissed=set()
    end=progress.horizon(65)
    accepted=False
    prefix=BROWSER+':id/'
    try:
        while time.monotonic()<end:
            try:nodes=d.nodes()
            except RuntimeError as err:
                if str(err)!='Android accessibility tree unavailable':raise
                time.sleep(.3);continue
            if time.monotonic()>=end:break
            chrome=[n for n in nodes if n.get('package')==BROWSER]
            labels={n.get('text') for n in chrome}
            ids={n.get('resource-id','') for n in chrome}
            if accepted:
                packages={n.get('package') for n in nodes}
                if PERMISSIONS in packages:
                    mark('chrome-system')
                    if 'permission' not in dismissed and deny_permission(d,nodes):
                        dismissed.add('permission')
                elif LAUNCHER in packages and not chrome:
                    mark('chrome-launcher')
                    if 'launcher' not in dismissed:
                        dismissed.add('launcher');start()
                elif 'Welcome to Chrome' in labels:mark('chrome-welcome')
                elif 'Choose your search engine' in labels:mark('chrome-search')
                elif labels.intersection({'No thanks','Not now','Skip'}):
                    mark('chrome-decline')
                    decline=[n for n in chrome if n.get('text') in ('No thanks','Not now','Skip') and
                             n.get('resource-id','').startswith(prefix) and n.get('clickable')=='true']
                    if (len(decline)==1 and decline[0].get('enabled')=='true' and 'decline' not in dismissed and
                            not any(n.get('class')=='android.webkit.WebView' for n in nodes)):
                        dismissed.add('decline');tap_node(d,decline[0],BROWSER)
                elif ids.intersection(prefix+x for x in ('url_bar','search_box_text','new_tab_page','tab_switcher_button')):
                    return
                else:mark('chrome-unrecognized' if chrome else 'chrome-system')
            elif (button:=offline_welcome(chrome)) is not None:
                # The pinned offline build can omit the terms sheet after a
                # package clear. Only its exact account-free button is safe.
                mark('chrome-welcome')
                accepted=True
                tap_node(d,button,BROWSER)
            elif 'Welcome to Chrome' in labels and chrome_prompt(nodes)=='chrome-terms':
                mark('chrome-terms')
                if (any(n.get('class')=='android.webkit.WebView' or n.get('checkable')=='true' for n in nodes) or
                        any(i.startswith(prefix+'signin_fre_selected_account') for i in ids) or
                        labels.intersection({'Sign in','Sync','Turn on sync'})):
                    raise RuntimeError('unexpected browser enrollment')
                buttons=[n for n in chrome if n.get('text') in ('Continue','Accept & continue','Use without an account','Continue without an account')]
                if len(buttons)==1 and buttons[0].get('resource-id') in (
                        prefix+'signin_fre_continue_button',prefix+'fre_continue_button',prefix+'signin_fre_dismiss_button') and buttons[0].get('clickable')=='true' and buttons[0].get('enabled')=='true':
                    accepted=True
                    tap_node(d,buttons[0],BROWSER)
                    mark('chrome-first-run')
            time.sleep(.3)
        raise RuntimeError('Chromium first run not confirmed')
    finally:
        d.shell('am','force-stop',BROWSER)


def wait_chrome(d, authorities, *, strict=False, source=None, select_server=None):
    """Wait for the selected Chromium tab. The tab driver verifies origin and TLS."""
    end=progress.horizon(65)
    attempted=set()
    stage='chrome-no-tree'
    while time.monotonic()<end:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            stage='chrome-no-tree'
            continue
        chrome=[n for n in nodes if n.get('package')==BROWSER]
        if chrome:
            select_server=None  # Never return to native selection after browser handoff.
        elif select_server is not None:
            button=select_server([n for n in nodes if n.get('package')==source])
            if button is not None:
                if time.monotonic()>=end:break
                select_server=None
                tap_node(d,button,source)
                continue  # discard this tree immediately after a gesture
        labels={v for n in chrome for v in (n.get('text'),n.get('content-desc')) if v}
        if any('connection is not private' in s.casefold() or 'privacy error' in s.casefold() for s in labels):
            raise ChromeRefusal('chrome-trust','Chrome refused HTTPS')
        stage='chrome-native' if source and any(n.get('package')==source for n in nodes) else 'chrome-no-tab'
        # Do not treat page content as a Chrome first-run prompt. Once a
        # tab is visible, only the origin-checking driver may act on it.
        if labels.intersection(authorities) and 'Connection is secure' in labels:
            if time.monotonic()>=end:break
            return
        if (labels.intersection(authorities) or
                labels.intersection({'Connection is secure','View site information'}) or
                any(n.get('class')=='android.webkit.WebView' or n.get('resource-id')==BROWSER+':id/url_bar' for n in chrome)):
            if not strict:
                if time.monotonic()>=end:break
                return
            stage='chrome-security'
        else:
            stage=chrome_prompt(nodes) or stage
            if stage=='chrome-terms':raise ChromeRefusal(stage,'unexpected browser agreement')
            button=offline_welcome(chrome)
            if button is not None and 'account' not in attempted:
                if time.monotonic()>=end:break
                attempted.add('account')
                tap_node(d,button,BROWSER)
                continue
            choices=('Use without an account','Continue without an account')
            if not strict:choices+=('No thanks','Not now')
            prompts=[n for n in chrome if n.get('text') in choices]
            if prompts:
                stage='chrome-setup'
                if len(prompts)!=1:raise ChromeRefusal(stage,'ambiguous first-run choice')
                button=prompts[0]
                account=button.get('text').endswith('without an account')
                action='account' if account else 'decline'
                ids=('signin_fre_dismiss_button','signin_fre_continue_button','fre_continue_button') if account else ('negative_button','signin_fre_dismiss_button')
                if (button.get('resource-id') not in {BROWSER+':id/'+key for key in ids} or
                        any(n.get('checkable')=='true' or n.get('resource-id','').startswith(BROWSER+':id/signin_fre_selected_account') for n in chrome)):
                    raise ChromeRefusal(stage,'unrecognized native first-run choice')
                if action not in attempted and button.get('enabled')=='true' and button.get('clickable')=='true':
                    if time.monotonic()>=end:break
                    attempted.add(action)
                    tap_node(d,button,BROWSER)
        time.sleep(.3)
    raise ChromeRefusal(stage,'stock Chrome did not show the application tab')


TREE_PATH='/data/local/tmp/sea-ui.xml'
TREE_DUMP=f'rm -f {TREE_PATH} && uiautomator dump {TREE_PATH}'
TREE_TRANSITIONS=(b'ERROR: null root node returned by UiTestAutomationBridge.',
                  b'ERROR: could not get idle state.')


class PendingTree(RuntimeError):pass


class Device:
    def __init__(self, prefix=()):
        self.adb = [*prefix, str(Path(os.environ['ANDROID_HOME'])/'platform-tools/adb'), '-s', 'emulator-5554']

    def cmd(self, *args, data=None, timeout=30):
        classes=('shell','exec-out','install','emu','forward','get-state')
        operation=classes.index(args[0])+1 if args and args[0] in classes else 0
        progress.diagnostic(20,operation)
        p = sp.run([*self.adb, *args], input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=progress.bound(timeout))
        progress.diagnostic(21,operation,int(bool(p.returncode)))
        if args==('shell',TREE_DUMP) and p.returncode in (0,1):
            lines=(p.stdout+b'\n'+p.stderr).strip()
            if lines in TREE_TRANSITIONS:
                progress.diagnostic(24,3+TREE_TRANSITIONS.index(lines))
                raise PendingTree('accessibility transition')
        if p.returncode:
            # Never repeat the full command or raw device logs (both may contain private data).
            reason=next((s for s in ('No such file or directory','Permission denied','device offline','Read-only file system','No space left on device') if s.encode() in p.stderr+p.stdout),'device command refused')
            raise RuntimeError(args[0]+': '+reason)
        return p.stdout

    def shell(self, *args):
        return self.cmd('shell', '-T', data=(' '.join(shlex.quote(str(v)) for v in args)+'\n').encode())

    def nodes(self):
        # During activity transitions Android may return exit 0 but no hierarchy. Never reuse a stale tree.
        for _ in (iter(int,1) if progress.supervised() else range(5)):
            try:
                # A failed dump must not leave an older actor's controls
                # available to the next read, even if Android exits zero.
                path=TREE_PATH
                status = self.cmd('shell',TREE_DUMP)
                if b'dumped to' in status:
                    raw = self.cmd('exec-out',f'cat {path} && rm -f {path}')
                    tree = ET.fromstring(raw)
                    # TextView inherits the disabled menu row even when its own enabled flag is true.
                    for parent in tree.iter('node'):
                        if parent.get('enabled') == 'false':
                            for child in parent: child.set('enabled','false')
                    nodes=list(tree.iter('node'))
                    progress.diagnostic(22,len(nodes),sum(n.get('enabled')=='true' for n in nodes))
                    progress.diagnostic(23,sum(n.get('clickable')=='true' for n in nodes),sum(n.get('focused')=='true' for n in nodes))
                    return nodes
            except PendingTree:pass  # fresh snapshot only; never replay an input
            except ET.ParseError:progress.diagnostic(24,1)
            except RuntimeError:
                progress.diagnostic(24,2)
                if progress.supervised():raise
            time.sleep(.4)
        raise RuntimeError('Android accessibility tree unavailable')

    def review(self, package):
        """Only capture the stock foreground app, never the paired browser or system UI."""
        if os.environ.get('PW_REVIEW_KIND')!='android':
            return
        def focused():
            windows=self.shell('sh','-c','dumpsys window | grep -F mCurrentFocus=').decode(errors='replace')
            return any('mCurrentFocus=Window{' in line and ' '+package+'/' in line
                       for line in windows.splitlines())
        try:
            if not focused():return
            png=self.cmd('exec-out','screencap','-p',timeout=8)
            if not focused():return
            target=Path(os.environ['PW_SITE'])/'review.png'
            with os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as out:
                out.write(png)
        except (OSError,RuntimeError,sp.TimeoutExpired):
            # No retries or UI actions. The diagnostic records the missing shot.
            return

    def find(self, key, timeout=16, *, package=None, actionable=False):
        deadline = progress.horizon(timeout)
        while True:
            hits=matches(self.nodes(),package,key)
            if time.monotonic() >= deadline:
                raise RuntimeError('Android control deadline expired')
            if hits:
                if (actionable or package is not None) and len(hits)!=1:
                    raise RuntimeError('ambiguous Android control')
                if not actionable or hits[0].get('enabled')=='true':return hits[0]


    def tap(self, key, long=False, *, package=None, nodes=None):
        if nodes is not None:
            if not package:raise ValueError('missing control owner')
            x,y,w,h=control_bounds(nodes,package,key)
        else:
            x,y,w,h=node_bounds(self.find(key,package=package,actionable=True))
        xy = [(x+w)//2,(y+h)//2]
        if long: self.shell('input','swipe',*xy,*xy,700)
        else: self.shell('input','tap',*xy)

    def type(self, value):
        self.shell('input','text',value.replace(' ','%s'))
