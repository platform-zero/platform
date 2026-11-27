#!/usr/bin/python3
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
from pathlib import Path
import hashlib

source = Path(__file__).with_name('provider_native.py').read_bytes()
if hashlib.sha256(source).hexdigest() != 'd26e11ecd901ca7d677cd21dac425b0b7fdf2c164a5c6676adb97ba0c8172d6f':
    raise SystemExit('Provider adapter implementation changed')
namespace = {'__name__': 'provider_native'}
exec(compile(source, 'provider_native.py', 'exec'), namespace)
namespace['main']('memcached')
