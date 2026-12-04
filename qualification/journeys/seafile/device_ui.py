"""Stock Android UI via UI Automator's accessibility tree, on the fixture's private ADB server."""
import os
import re
import shlex
import subprocess as sp
import time
import xml.etree.ElementTree as ET
from pathlib import Path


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
