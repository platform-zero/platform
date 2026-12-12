#!/usr/bin/env python3
"""Run the complete SSO case inventory twice, on serial disposable sites."""
import argparse
from functools import partial
import os
from pathlib import Path
import re
import stat

from actions import action, check_stock_inputs, suites
from pair import run_pair, sha256
from shared_vm import fresh, verify_private_lan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path, help='existing private operator-owned scratch directory')
    parser.add_argument('apk_dir', type=Path, nargs='?', help='required for journey qualification')
    parser.add_argument('--boot-only', action='store_true', help='supervise one fresh boot and ACPI shutdown, without journeys or a qualification receipt')
    parser.add_argument('--legacy-boot', action='store_true', help='use the draft-only commissioning record (boot diagnostics on the predecessor image only)')
    parser.add_argument('--sha256', required=True)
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
    if not re.fullmatch('[a-f0-9]{64}',args.sha256): parser.error('expected an image SHA-256')
    scratch = args.scratch.resolve(strict=True)
    meta = scratch.stat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        parser.error('scratch must be a private directory owned by this operator')
    if os.geteuid() == 0: parser.error('do not run clients as root')
    if args.legacy_boot and not args.boot_only: parser.error('--legacy-boot requires --boot-only')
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
    if args.rtc: verify_private_lan()
    if args.boot_only:
        image=args.image.resolve(strict=True)
        print('Boot supervision only; verifying pinned image before launch.', flush=True)
        if sha256(image)!=args.sha256: parser.error('image does not match the required SHA-256')
        with fresh(image,1,scratch,{},rtc=args.rtc,legacy_boot=args.legacy_boot,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=args.media_actors):
            print('Guest ready; no journeys scheduled.', flush=True)
        return True
    if args.apk_dir is None: parser.error('apk_dir is required unless --boot-only is specified')
    apk_dir=args.apk_dir.resolve(strict=True)
    check_stock_inputs(apk_dir)
    boot = partial(fresh,scratch=scratch,suites=suites(terminal),rtc=args.rtc,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=args.media_actors)
    dispatch = partial(action,scratch=scratch,apk_dir=apk_dir)
    return run_pair(args.image,scratch/'evidence',boot,dispatch,expected_sha256=args.sha256,terminal=terminal)


if __name__ == '__main__':
    raise SystemExit(0 if main() else 1)
