"""Assemble this lane on the specified coordinator revision, never on a site/worktree of another lane."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

BASE = '9933c23ed702bfff19770dc1cfa15dae3a105f93'
REPO = Path(__file__).resolve().parents[2]
QUAL = Path('qualification')
PATCHES = REPO/QUAL/'coordination/browser-audit/mastodon-proposals'
LANE = {'qualification/runners/mastodon-browser.py', *('qualification/runners/guest_mastodon_'+n
        for n in ('worker.py','driver.cjs','contract.cjs','phase.cjs'))}


def base_bytes(name):
    return subprocess.check_output(['git','show',BASE+':'+name],cwd=REPO)


def stage(root):
    def put(name):
        path = root/name
        if path.exists(): return  # preserve ALL applied hunks
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes((REPO/name).read_bytes() if name in LANE else base_bytes(name))
        if name in ('qualification/scripts/qualified-runner.py','qualification/runners/mastodon-browser.py'):
            path.chmod(0o700)
    for patch in sorted(PATCHES.glob('*.patch')):
        for name in re.findall(r'^--- a/(\S+)$',patch.read_text(),re.M): put(name)
        subprocess.run(['git','apply',str(patch)],cwd=root,check=True)
    for name in ['image/ovmf_test.py','image/cold-site.py','runtime/compat/resources/mastodon-commission-owner.rb']:
        put(name)
    suite=root/QUAL; manifest=suite/'cases/manifest.json'
    row, = [r for r in json.loads(manifest.read_bytes())['cases'] if (r['serviceId'],r['surface'])==('mastodon','WEB')]
    names=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
    for name in names: put('qualification/'+name)
    closure=''.join(f'{name}\t{hashlib.sha256((suite/name).read_bytes()).hexdigest()}\n' for name in names)
    return manifest, row, hashlib.sha256(closure.encode()).hexdigest()
