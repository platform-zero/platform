#!/usr/bin/env python3
"""Run a single-site diagnostic or the separate serial SSO qualification pair."""
import argparse
import importlib.util
import json
from functools import partial
import os
from pathlib import Path
import re
import stat

from actions import action, check_stock_inputs, suites
from pair import CaseFailure, FixtureConflict, FAILURE_PHASES, run_pair, sha256
from catalog import required_cases
from failure_steps import known_handoff_step, known_step
from shared_vm import PRIVATE_SSO_IMAGES, fresh, verify_private_lan


def rtc_python_ready():
    return all(importlib.util.find_spec(package) is not None for package in ('grpc','grpc_tools'))


def validate_elastic(parser, args):
    if args.elastic_base_gib is None:
        return
    if not args.media_actors or not args.rtc or args.legacy_boot:
        parser.error('elastic memory requires the cumulative media/terminal profile and RTC isolate')
    if not (args.boot_only or args.targeted_diagnostic) and args.elastic_base_gib != 8:
        parser.error('elastic qualification requires an 8 GiB base')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--fixture-archive', type=Path, help='external FULLSSO13 qualification.tar pinned by the operator root')
    parser.add_argument('scratch', type=Path, help='existing private operator-owned scratch directory')
    parser.add_argument('apk_dir', type=Path, nargs='?', help='required for journey qualification')
    parser.add_argument('--targeted-diagnostic', action='store_true', help='one disposable site, diagnostic output only')
    parser.add_argument('--screenshots', action='store_true', help='one app-selected viewport per diagnostic case, never login screens or release receipts')
    selection_args = parser.add_mutually_exclusive_group()
    selection_args.add_argument('--case', action='append', dest='behaviors', metavar='BEHAVIOR',
                                help='explicit registry ID for --targeted-diagnostic (repeatable; no implicit siblings)')
    selection_args.add_argument('--all-cases', action='store_true',
                                help='run the complete ordered inventory once with --targeted-diagnostic; no release receipt')
    parser.add_argument('--boot-only', action='store_true', help='supervise one fresh boot and ACPI shutdown, without journeys or a qualification receipt')
    parser.add_argument('--legacy-boot', action='store_true', help='use the draft-only commissioning record (boot diagnostics on the predecessor image only)')
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--public-domain', nargs=3, metavar=('BIND_IPV4','PUBLIC_IPV4','ROUTER_PEER'),
                        help='controlled datamancy.net same-link relay; private services remain isolated')
    parser.add_argument('--ordinary-hairpin', action='store_true', help='direct DNS and public IP from an isolated DHCP client; diagnostics only')
    parser.add_argument('--public-crl', type=Path, help='current CA-signed DER CRL for the managed production leaf')
    parser.add_argument('--private-crl', type=Path, help='isolated diagnostic on the reviewed leaf image, no DNS or gateway')
    parser.add_argument('--elastic-base-gib', type=int, choices=range(6,31), metavar='6..30',
                        help='grow-only 8 GiB base for qualification (6–30 GiB for diagnostics); disk admission only')
    actors = parser.add_mutually_exclusive_group()
    actors.add_argument('--media-actors', action='store_true', help='require FULLSSO13 with disjoint Jellyfin casts')
    actors.add_argument('--terminal-qbt-actors', action='store_true', help='require FULLSSO12 and terminal NIC-free qBittorrent Web transport')
    actors.add_argument('--home-actors', action='store_true', help='require FULLSSO11: separate Home Assistant casts and a dedicated Notebook allocation')
    actors.add_argument('--chore-actors', action='store_true', help='require FULLSSO10: separate DoneTick circle lead and all FULLSSO9 actors')
    actors.add_argument('--desk-actors', action='store_true', help='require FULLSSO9: separate Customer writer and all FULLSSO8 actors')
    actors.add_argument('--board-actors', action='store_true', help='require FULLSSO8: board project lead and all FULLSSO7 case actors')
    actors.add_argument('--operator-actors', action='store_true', help='require FULLSSO7 with five independent operator casts and the FULLSSO6 casts')
    actors.add_argument('--importer-actors', action='store_true', help='require FULLSSO6 with independent finance import actors and all FULLSSO5 casts')
    actors.add_argument('--social-actors', action='store_true', help='require FULLSSO5: separate Mastodon browser and phone actors as well as all FULLSSO4 casts')
    actors.add_argument('--files-actors', action='store_true', help='require FULLSSO4: disjoint Files, Office and SeaDroid casts in addition to the FULLSSO3 casts')
    actors.add_argument('--case-actors', action='store_true', help='require the FULLSSO3 image with separate chat/call actors')
    parser.add_argument('--rtc', action='store_true', help='use the private-lan namespace and tap')
    args = parser.parse_args()
    os.umask(0o077)
    selection = None
    origin_profile = os.environ.get('PW_JOURNEY_SITE','disposable')
    if origin_profile!='disposable' and (not args.behaviors or args.public_domain or args.private_crl):
        parser.error('alternate origin profiles require explicit isolated diagnostic cases without a managed leaf')
    if args.behaviors or args.all_cases:
        if not args.targeted_diagnostic or args.boot_only or not (args.media_actors and args.rtc):
            parser.error('case selection requires a cumulative targeted diagnostic, never a pair or boot check')
        from plan import diagnostic, plan
        profile='integrated-domain' if args.public_domain else 'integrated-sso'
        try:
            if args.all_cases:
                selection = plan(profile,site=origin_profile)
                if tuple((r['service'],r['client']) for r in selection['selected']) != required_cases(True):
                    parser.error('incomplete integrated client plan')
            else:
                selection = diagnostic(profile,args.behaviors,site=origin_profile)
        except (KeyError,ValueError) as error:
            parser.error(str(error))
    if os.environ.get('PW_ORDINARY_HAIRPIN'):
        parser.error('the client route marker cannot be inherited')
    if args.ordinary_hairpin:
        from hairpin import ADDRESSES
        if not selection or tuple(args.public_domain or ())!=ADDRESSES or not args.public_crl or args.private_crl:
            parser.error('ordinary hairpin requires a disposable selection and the reviewed public test route')
    if args.screenshots and (not selection or any('idleSeconds' in r for r in selection['selected'])):
        parser.error('screenshots require an explicit disposable diagnostic selection without idle enrollment')
    if not re.fullmatch('[a-f0-9]{64}',args.sha256): parser.error('expected an image SHA-256')
    scratch = args.scratch.resolve(strict=True)
    meta = scratch.stat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        parser.error('scratch must be a private directory owned by this operator')
    if os.geteuid() == 0: parser.error('do not run clients as root')
    if args.legacy_boot and not args.boot_only: parser.error('--legacy-boot requires --boot-only')
    validate_elastic(parser,args)
    if args.public_domain and (not args.media_actors or not args.rtc or args.boot_only):
        parser.error('public domain journeys require the cumulative media/transfer profile and RTC isolate')
    if bool(args.public_domain) != bool(args.public_crl): parser.error('--public-domain and --public-crl must be supplied together')
    # Preflight only. The fixture rechecks the exact leased descriptor it
    # hands to QEMU before opening the private leaf channel.
    if args.private_crl and (not selection or args.public_domain or args.image.is_symlink() or
            not args.image.is_file() or args.image.stat().st_mode & 0o222 or args.sha256 not in PRIVATE_SSO_IMAGES):
        parser.error('private leaf requires an explicit diagnostic selection and a reviewed read-only image')
    terminal = args.terminal_qbt_actors or args.media_actors
    home = args.home_actors or terminal
    chore = args.chore_actors or home
    desk = args.desk_actors or chore
    board = args.board_actors or desk
    operators = args.operator_actors or board
    importer = args.importer_actors or operators
    social = args.social_actors or importer
    files = args.files_actors or social
    disjoint = args.case_actors or files
    if disjoint and args.legacy_boot: parser.error('incompatible profiles')
    if args.fixture_archive is not None and not args.media_actors:
        parser.error('external qualification archive requires --media-actors')
    if args.rtc: verify_private_lan()
    if args.boot_only:
        image=args.image.resolve(strict=True)
        print('Boot supervision only; verifying pinned image before launch.', flush=True)
        if sha256(image)!=args.sha256: parser.error('image does not match the required SHA-256')
        with fresh(image,1,scratch,{},fixture_archive=args.fixture_archive,rtc=args.rtc,legacy_boot=args.legacy_boot,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=args.media_actors,elastic_base_gib=args.elastic_base_gib):
            print('Guest ready; no journeys scheduled.', flush=True)
        return True
    planned=suites(terminal)
    phones=set()
    if selection:
        selected={(r['service'],r['client']) for r in selection['selected']}
        planned={case:suite for case,suite in planned.items() if case in selected}
        phones={app for app,client in selected if client=='stock-android'}
    if args.apk_dir is None and (not selection or phones): parser.error('apk_dir is required for phone cases')
    if args.rtc and (not selection or 'livekit' in phones) and not rtc_python_ready():
        parser.error('RTC Android requires grpc and grpc_tools in the RTC_DRIVER_PYTHON interpreter')
    apk_dir=args.apk_dir.resolve(strict=True) if args.apk_dir else None
    if not selection: check_stock_inputs(apk_dir)
    elif phones: check_stock_inputs(apk_dir, phones)
    publication=None
    if args.public_domain:
        if args.ordinary_hairpin:
            from hairpin import gateway
        else:
            from domain_gateway import gateway
        addresses=tuple(args.public_domain)
        def publication(port,leaf): return gateway(*addresses,port,leaf,scratch)
    boot = partial(fresh,scratch=scratch,suites=planned,fixture_archive=args.fixture_archive,rtc=args.rtc,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=args.media_actors,domain=publication is not None or args.private_crl is not None,gateway=publication,crl=args.private_crl or args.public_crl,elastic_base_gib=args.elastic_base_gib,
                   private_pin=args.sha256 if args.private_crl else None)
    dispatch = partial(action,scratch=scratch,apk_dir=apk_dir)
    if args.targeted_diagnostic:
        if not args.rtc or not args.media_actors or args.boot_only:
            parser.error('repair probe requires the private media profile on a new site')
        image=args.image.resolve(strict=True)
        if sha256(image)!=args.sha256: parser.error('image does not match the required SHA-256')
        ordered=required_cases(True)
        # Preserve order and first-use behavior. For the domain diagnosis also
        # retain the immediately following Jellyfin pair (failed Web resume readback).
        # These are separate diagnostics, never qualifying pair results.
        if not selection:
            last='jellyfin' if args.public_domain else 'homeassistant'
            selected=set(ordered[:ordered.index((last,'stock-android'))+1])
            if args.public_domain:
                selected.update({('livekit','web'),('livekit','stock-android')})
        probes = {(r['service'],r['client']) for r in selection['selected'] if 'idleSeconds' in r} if selection else set()
        outcomes=[]
        if args.screenshots:
            (scratch/'screenshots').mkdir(mode=0o700,exist_ok=False)
        if args.public_domain or args.private_crl:
            from domain_mux import PUBLIC, LOCAL, witnessed_hosts
        with boot(image,1) as site:
            if args.ordinary_hairpin and getattr(site,'ordinary_hairpin',False) is not True:
                raise RuntimeError('ordinary hairpin route not active')
            uid=site.site_id
            if args.screenshots: site.review_dir=scratch/'screenshots'
            if origin_profile!='disposable': site.origin_profile=origin_profile
            for i,case in enumerate(required_cases(True)):
                if case not in selected:
                    site.advance(i,False)
                    continue
                row=dict(journey=case[0],client=case[1],status='observed')
                if args.screenshots: site.review_image=None
                check_tls = (args.public_domain or args.private_crl) and case!=('qbittorrent','web')
                if check_tls: before=site.domain_snapshot()
                try:
                    if case in probes:
                        dispatch(site,case,idle_login=True)
                    else:
                        dispatch(site,case)
                except FixtureConflict:
                    row['status']='blocked'
                except CaseFailure as failure:
                    row['status']='failed'; phase=failure.args[0] if failure.args else None
                    if phase in FAILURE_PHASES: row['phase']=phase
                    if len(failure.args)==2 and (known_step(case,failure.args[1]) or
                            (phase in ('fixture-handoff','handoff-close') and known_handoff_step(case,failure.args[1],phase))):
                        row['step']=failure.args[1]
                if check_tls:
                    after=site.domain_snapshot()
                    row['tlsHosts']=sorted(name for name in PUBLIC|LOCAL if after.get(name,0)>before.get(name,0))
                    if case in probes:
                        # The separate issuer-only idle probe never opens a consumer.
                        probe=next(r for r in selection['selected'] if 'idleSeconds' in r)
                        reached=set(probe['requiredHosts']) <= set(row['tlsHosts'])
                    else:
                        reached=witnessed_hosts(case,before,after) is not None
                    if row['status']=='observed' and not reached:
                        row.update(status='failed',phase='route-witness')
                if args.ordinary_hairpin:
                    row['hairpinHosts']=sorted(PUBLIC.intersection(row.get('tlsHosts',())))
                    row['privateHosts']=sorted(LOCAL.intersection(row.get('tlsHosts',())))
                if args.screenshots: row['screenshot']=site.review_image
                outcomes.append(row)
                with (scratch/'diagnostic-progress.jsonl').open('a') as progress:
                    progress.write(json.dumps(row,sort_keys=True)+'\n')
                    progress.flush(); os.fsync(progress.fileno())
                if getattr(site,'usable',True) is False:
                    raise RuntimeError('diagnostic case wire lost')
        # Qualification uses a separate two-site receipt and never reads this file.
        tier='datamancy-sso-same-link-diagnostic' if args.public_domain else 'targeted-diagnostic-only'
        report=dict(tier=tier,authMode='sso',imageSha256=args.sha256,siteId=uid,lifecycle='clean',cases=outcomes)
        if args.all_cases:
            report['selection']='all-cases'
        if args.public_domain or args.private_crl:
            report.update(offLan=False,transport='same-link' if args.public_domain else 'private-forward')
        if args.ordinary_hairpin:
            report.update(tier='datamancy-sso-ordinary-hairpin-diagnostic',transport='ordinary-hairpin')
        if selection:
            from plan import runner_digest
            if runner_digest()!=selection['runnerSha256']:
                raise RuntimeError('runner changed during diagnostic')
            report.update(profile=selection['profile'],siteProfile=selection['site'],
                          runnerSha256=selection['runnerSha256'],planSha256=selection['planSha256'],
                          behaviors=[r['id'] for r in selection['selected']])
        with (scratch/'diagnostic.json').open('x') as out:
            json.dump(report,out); out.write('\n')
        return all(row['status']=='observed' and (not args.screenshots or row['screenshot']) for row in outcomes)
    return run_pair(args.image,scratch/'evidence',boot,dispatch,expected_sha256=args.sha256,
                    terminal=terminal,public_domain=publication is not None)


if __name__ == '__main__':
    raise SystemExit(0 if main() else 1)
