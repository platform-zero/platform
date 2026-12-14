"""Opt-in disposable diagnostic screenshots. Never copy a handoff or client transcript."""
import hashlib
import os
from pathlib import Path
import re
import stat
import struct

MAX_IMAGE = 16 * 1024 * 1024


def collect(site, case, index, directory):
    """Admit only a private, bounded PNG from the selected case's tmpfs."""
    source = Path(directory)/'review.png'
    try:
        with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as handle:
            st = os.fstat(handle.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1
                    or stat.S_IMODE(st.st_mode)!=0o600 or not 64 < st.st_size <= MAX_IMAGE):
                return
            png = handle.read(MAX_IMAGE+1)
        if (len(png)!=st.st_size or not png.startswith(b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR')
                or not png.endswith(b'\0\0\0\0IEND\xaeB`\x82')):
            return
        width,height = struct.unpack_from('>II',png,16)
        if not all(160<=x<=4096 for x in (width,height)):
            return
        app,client = case
        if not all(re.fullmatch('[a-z0-9-]+',s) for s in case):
            return
        target = site.review_dir / f'{index+1:02}-{app}-{client}.png'
        with os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as out:
            out.write(png)
        site.review_image = dict(file='screenshots/'+target.name,sha256=hashlib.sha256(png).hexdigest(),
                                 width=width,height=height,source='android' if client=='stock-android' else 'playwright')
    except OSError:
        return
