#!/usr/bin/env python3
"""Phone-to-Web handoff. Local APK by default; --stock requires two fresh cutover sites."""
import argparse
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess as sp
import uuid

import stock
import progress
from inspect_transport import (HERE, PINS, PKG, bounds, check_android_origin, device,
                               fixture, inspect, tap, verify)
from stock import hide_keyboard


def receive(web, seconds):
    if not select.select([web.stdout], [], [], progress.bound(seconds))[0]:
        raise RuntimeError('timed out waiting for DoneTick browser')
    line = web.stdout.readline(4096)
    if not line.endswith('\n'):
        raise RuntimeError('missing browser handoff')
    return json.loads(line)


def select_server(d):
    # The credential-free preflight ends on the verified Settings field after a restart.
    inspect(d,'local')
    # Do not press Cancel and Reset: that would change the destination back to cloud.
    hide_keyboard(d); d.tap('Save & Connect'); d.find('email', timeout=40)


def fill(d, field, value):
    d.tap(field)
    n = d.find(field)
    if not (n.get('package') == PKG and n.get('class') == 'android.widget.EditText'
            and n.get('focused') == 'true' and (field != 'password' or n.get('password') == 'true')):
        raise RuntimeError('unexpected input focus at '+field)
    d.type(value)  # Device.shell passes input via stdin, not the host command line.
    hide_keyboard(d)


def complete(d, site, title, stock_host=None):
    print('Phone: selecting private server', flush=True)
    if stock_host: stock.select(d,stock_host)
    else: select_server(d)
    cred = re.fullmatch(r'login=(taskdoer)\ninitial-password=([a-f0-9]{64})\n', (site/'reader-native').read_text())
    if not cred:
        raise RuntimeError('expected only the disposable assigned account')
    print('Phone: sign in as assignee', flush=True)
    fill(d,'email',cred[1]); fill(d,'password',cred[2]); d.tap('Sign In')
    if stock_host:
        stock.complete_card(d,title)
        return
    d.find(title, timeout=55)
    nodes = d.nodes()
    if any(n.get('text') == 'No, Keep it Disabled' for n in nodes):
        d.tap('No, Keep it Disabled')  # Notifications are not needed for this journey.
    action = assignment_checkmark(d.nodes(), title)
    print('Phone: visible daily card names this task and taskdoer',flush=True)
    tap(d,action)  # Exactly once. Never replay a tap even if the Web readback times out.
    print('Phone: tapped the assigned card’s completion checkmark',flush=True)


def assignment_checkmark(nodes, title):
    """1.2.16 ChoreCard: the enabled, unlabelled checkmark at the right of a new task.

    Limit the search to a visible card with this exact title, assignee and daily chip;
    never tap the first anonymous button on the screen or a hidden swipe action.
    """
    def label(n): return n.get('text') or n.get('content-desc') or ''
    candidates = []
    for card in nodes:
        if card.get('package') != PKG: continue
        x,y,r,b = bounds(card)
        if not (0 <= x < r <= 720 and 42 < y < b <= 1280 and b-y < 400): continue
        subtree = list(card.iter('node'))
        if not {title,'taskdoer','Daily'} <= {label(n) for n in subtree}: continue
        actions = [n for n in subtree if n.get('class')=='android.widget.Button' and not label(n)
                   and n.get('enabled')=='true' and n.get('clickable')=='true']
        # The pinned default card has two adjacent unnamed controls: the 50dp
        # state button followed by the smaller action menu. Check BOTH before
        # tapping. This suite pins a 280dpi, English, 720x1280 device.
        if len(actions) != 2: continue
        action, menu = sorted(actions, key=lambda n:bounds(n)[0])
        l,t,right,bot = bounds(action); ml,mt,mr,mb = bounds(menu)
        if (x+(r-x)*.7 < l and (l+right)/2 < ml < mr <= r and y <= t < bot <= b
                and 84 <= right-l <= 96 and 84 <= bot-t <= 96 and 52 <= mr-ml <= 72
                and 52 <= mb-mt <= 72 and abs(bot-mb) < 8):
            candidates.append(action)
    unique = {bounds(n):n for n in candidates}
    if len(unique) != 1:
        raise RuntimeError('no unique enabled completion checkmark on the assigned daily card')
    return next(iter(unique.values()))


def paired(env, scratch, apk, direct=False, stock_host=None):
    if stock_host and not direct: raise ValueError('stock app requires direct stack')
    args=['node',HERE/'web.cjs','--android', *(['--direct'] if direct else []), *(['--stock',stock_host] if stock_host else [])]
    web = sp.Popen(args, env=env, stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    try:
        title = receive(web,240)['assigned']
        if not re.fullmatch(r'Water basil [a-f0-9]{10}',title):
            raise RuntimeError('invalid browser assignment')
        print('Web: new daily assignment, empty history:',title,flush=True)
        with device(env,scratch,apk,'donetick-stock' if stock_host else 'donetick',boot_timeout=300,stock_host=stock_host) as d:
            complete(d,Path(env['PW_SITE']),title,stock_host)
            web.stdin.write('phone-tapped-done\n'); web.stdin.flush(); web.stdin.close()
            result = receive(web,180)
            if result['task'] != title or result['journey'] != 'donetick-phone-to-web' or web.wait(timeout=progress.bound(30)) != 0:
                raise RuntimeError('missing owner readback or visitor denial')
            if stock_host: return result
            print(json.dumps({**result, 'client':'1.2.16-local','stockQualified':False}),flush=True)
    except RuntimeError:
        if stock_host:
            try: check_android_origin(env,stock_host)
            except (OSError,ValueError,RuntimeError): print('Direct guest HTTPS control refused after journey failure.',flush=True)
            else: print('Direct guest HTTPS control still verified after journey failure.',flush=True)
        raise
    finally:
        if web.stdin and not web.stdin.closed: web.stdin.close()
        try: web.wait(timeout=8)
        except sp.TimeoutExpired: web.terminate(); web.wait(timeout=10)
        web.stdout.close()


def check_stock_receipt(result):
    if (result.get('journey') != 'donetick-phone-to-web' or result.get('role') != 'taskdoer'
            or not re.fullmatch(r'Water basil [a-f0-9]{10}',result.get('task',''))
            or any(type(result.get(field)) is not int or result[field] != 404
                   for field in ('denied','editFormDenied'))):
        raise RuntimeError('missing phone completion or independent object denial')
    before,after=(datetime.fromisoformat(result[field]) for field in ('previousDue','nextDue'))
    if before.tzinfo is None or after.tzinfo is None or after-before!=timedelta(days=1):
        raise RuntimeError('missing one-day due-date advance')


def stock_pair(image, scratch, apk, expected_sha256, *, datamancy_direct=False, direct_crl=None):
    if datamancy_direct != (direct_crl is not None):
        raise ValueError('managed direct stock requires its own signed CRL')
    if not scratch.is_dir() or scratch.stat().st_uid != os.getuid() or scratch.stat().st_mode & 0o077:
        raise ValueError('operator-owned private scratch required')
    if not re.fullmatch('[a-f0-9]{64}', expected_sha256):
        raise ValueError('expected an independently recorded direct image SHA-256')
    def check_image():
        if datamancy_direct and (image.is_symlink() or not image.is_file() or image.stat().st_mode & 0o222):
            raise ValueError('managed direct stock requires a read-only regular image')
        with image.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != expected_sha256:
                raise ValueError('DoneTick direct image pin mismatch')
    check_image()
    verify(apk,'stock')
    receipts=[]
    fixture_options={'managed_direct_leaf':True,'direct_pin':expected_sha256,'direct_crl':direct_crl} if datamancy_direct else {}
    for number in (1,2):
        check_image()
        with fixture(image,scratch,'donetick-stock',**fixture_options) as env:
            site = Path(env['PW_SITE'])
            host=stock.cutover_host((site/'chore-origin').read_text())
            if datamancy_direct and host != 'donetick-native.datamancy.net':
                raise RuntimeError('wrong managed DoneTick serving authority')
            record=(site/'chore-site-id').read_text()
            identity=uuid.UUID(record.strip())
            if identity.version != 4 or record != str(identity)+'\n' or any(r['siteId']==str(identity) for r in receipts):
                raise RuntimeError('expected a distinct guest-issued UUID before dispatch')
            check_android_origin(env,host)
            result=paired(env,scratch,apk,True,host)
            check_stock_receipt(result)
            if receipts and (result['task']==receipts[0]['task'] or host!=receipts[0]['host']):
                raise RuntimeError('expected a different assignment at the same generated hostname')
        receipts.append({**result,'site':number,'siteId':str(identity),'host':host,'lifecycle':'clean'})
    # This scoped driver uses a private network forward, not public DNS or Internet ingress.
    check_image()
    print(json.dumps({'tier':'private-forward-stock-direct','client':'1.2.0-publisher','package':PKG,
                      'apkSha256':PINS['stock'][0],'signerSha256':PINS['stock'][1],
                      'imageSha256':expected_sha256,'stockSites':receipts}),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image','scratch','apk'): parser.add_argument(name,type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--stock',action='store_true',help='publisher 1.2.0; two fresh generated direct sites, Android system trust only')
    mode.add_argument('--direct',action='store_true',help='test the generated native-only stack (still the local APK)')
    parser.add_argument('--sha256', help='required independently verified image SHA-256 for --stock')
    parser.add_argument('--datamancy-direct', action='store_true', help='use the managed direct leaf on the private forward; not public ingress')
    parser.add_argument('--direct-crl',type=Path,help='current CA-signed DER CRL for the separate managed direct leaf')
    args = parser.parse_args()
    if args.stock != (args.sha256 is not None): parser.error('--stock and --sha256 must be supplied together')
    if args.datamancy_direct and not args.stock: parser.error('--datamancy-direct requires --stock')
    if args.datamancy_direct != (args.direct_crl is not None): parser.error('--datamancy-direct and --direct-crl must be supplied together')
    apk=args.apk.resolve(strict=True); scratch=args.scratch.resolve(strict=True); image=args.image.absolute()
    if args.stock:
        stock_pair(image,scratch,apk,args.sha256,datamancy_direct=args.datamancy_direct,direct_crl=args.direct_crl)
    else:
        verify(apk,'local')
        with fixture(image,scratch,'donetick-direct' if args.direct else 'donetick') as env:
            check_android_origin(env); paired(env,scratch,apk,args.direct)
