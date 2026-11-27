#!/usr/bin/env python3
"""Pinned RSS timer + native worker workflow with synthetic POST/lost-ack reconciliation."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('rss-pack-analysis-native.py')), run_name='rss_pack_adapter')['main']('rss-jobs')
