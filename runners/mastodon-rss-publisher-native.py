#!/usr/bin/env python3
"""Pinned 47-account RSS publisher workflow: native identity, gated release and isolated POST/lost-ack."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('rss-pack-analysis-native.py')), run_name='rss_pack_adapter')['main']('mastodon-rss-publisher')
