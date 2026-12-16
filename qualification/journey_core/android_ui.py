"""Stock Android UI via UI Automator's accessibility tree, on the fixture's private ADB server."""
import os
import re
import shlex
import subprocess as sp
import time
import xml.etree.ElementTree as ET
from pathlib import Path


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


def hide_keyboard(d):
    # Never send Back to the activity when there's no keyboard. A control
    # can appear in the accessibility tree while still behind the IME.
    def shown():
        command = "dumpsys input_method | grep -q 'mInputShown=true' && echo shown || :"
        return d.shell('sh','-c',command).strip() == b'shown'
    if shown():
        d.shell('input','keyevent',4)
        end=time.monotonic()+6
        while shown():
            if time.monotonic()>=end:raise RuntimeError('Android keyboard still visible')
            time.sleep(.2)


class ChromeRefusal(RuntimeError):
    def __init__(self, stage, message):
        super().__init__(message)
        self.stage=stage


def wait_chrome(d, authorities, *, strict=False, source=None):
    """Wait out Chrome's first-run activity. The tab driver verifies origin and TLS."""
    end=time.monotonic()+65
    attempted=set()
    stage='chrome-no-tree'
    while time.monotonic()<end:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            stage='chrome-no-tree'
            continue
        chrome=[n for n in nodes if n.get('package')=='com.android.chrome']
        labels={v for n in chrome for v in (n.get('text'),n.get('content-desc')) if v}
        if any('connection is not private' in s.casefold() or 'privacy error' in s.casefold() for s in labels):
            raise ChromeRefusal('chrome-trust','Chrome refused HTTPS')
        stage='chrome-native' if source and any(n.get('package')==source for n in nodes) else 'chrome-no-tab'
        # Do not treat page content as a Chrome first-run prompt. Once a
        # tab is visible, only the origin-checking driver may act on it.
        if labels.intersection(authorities) and 'Connection is secure' in labels:
            return
        if (labels.intersection(authorities) or
                labels.intersection({'Connection is secure','View site information'}) or
                any(n.get('class')=='android.webkit.WebView' for n in chrome)):
            if not strict:return
        else:
            choices=('Use without an account','Continue without an account')
            if not strict:choices+=('No thanks','Not now')
            choice=next((s for s in choices if s in labels),None)
            if choice:
                stage='chrome-setup'
                action='account' if choice.endswith('without an account') else choice
                if action not in attempted:
                    attempted.add(action)
                    d.tap(choice)
        time.sleep(.3)
    raise ChromeRefusal(stage,'stock Chrome did not show the application tab')


class Device:
    def __init__(self, prefix=()):
        self.adb = [*prefix, str(Path(os.environ['ANDROID_HOME'])/'platform-tools/adb'), '-s', 'emulator-5554']

    def cmd(self, *args, data=None, timeout=30):
        p = sp.run([*self.adb, *args], input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout)
        if p.returncode:
            # Never repeat the full command or raw device logs (both may contain private data).
            reason=next((s for s in ('No such file or directory','Permission denied','device offline','Read-only file system','No space left on device') if s.encode() in p.stderr+p.stdout),'device command refused')
            raise RuntimeError(args[0]+': '+reason)
        return p.stdout

    def shell(self, *args):
        return self.cmd('shell', '-T', data=(' '.join(shlex.quote(str(v)) for v in args)+'\n').encode())

    def nodes(self):
        # During activity transitions Android may return exit 0 but no hierarchy. Never reuse a stale tree.
        for _ in range(5):
            try:
                status = self.cmd('shell','uiautomator','dump','/data/local/tmp/sea-ui.xml')
                if b'dumped to' in status:
                    raw = self.cmd('exec-out','cat','/data/local/tmp/sea-ui.xml')
                    tree = ET.fromstring(raw)
                    # TextView inherits the disabled menu row even when its own enabled flag is true.
                    for parent in tree.iter('node'):
                        if parent.get('enabled') == 'false':
                            for child in parent: child.set('enabled','false')
                    return list(tree.iter('node'))
            except (RuntimeError, ET.ParseError): pass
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

    def find(self, key, timeout=16):
        deadline = time.monotonic()+timeout
        while True:
            for n in self.nodes():
                if key in (n.get('text'),n.get('content-desc'),n.get('resource-id','').split('/')[-1]):
                    return n
            if time.monotonic() >= deadline:
                raise RuntimeError('Missing UI control: '+key)

    def tap(self, key, long=False):
        node = self.find(key); x,y,w,h = map(int,re.findall(r'\d+',node.get('bounds')))
        xy = [(x+w)//2,(y+h)//2]
        if long: self.shell('input','swipe',*xy,*xy,700)
        else: self.shell('input','tap',*xy)

    def type(self, value):
        self.shell('input','text',value.replace(' ','%s'))
