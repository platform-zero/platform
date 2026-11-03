#!/usr/bin/python3
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
from pathlib import Path
import hashlib

source = Path(__file__).with_name('provider_native.py').read_bytes()
if hashlib.sha256(source).hexdigest() != 'be3578dfb63b958163398c57a0f666b08c8bc78b8b2c88485fca24102f7efaf4':
    raise SystemExit('Provider adapter implementation changed')
namespace = {'__name__': 'provider_native'}
exec(compile(source, 'provider_native.py', 'exec'), namespace)
namespace['main']('memcached')
