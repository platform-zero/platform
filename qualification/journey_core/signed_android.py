"""Offline APK admission shared by the scoped and integrated phone drivers."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

IMAGE = 'system-images/android-34/google_apis/x86_64/'


def verify_apk(apk, digest, signer, sdk=None):
    # Match a particular publisher artifact AND its one signer. No fallback to
    # a different build signed by the same organization or a development key.
    if not all(re.fullmatch('[0-9a-f]{64}', pin) for pin in (digest,signer)):
        raise ValueError('invalid Android pin')
    with apk.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest()!=digest:
            raise ValueError('unexpected APK digest')
    sdk = sdk if sdk is not None else Path(os.environ['ANDROID_HOME'])
    tool = sdk/'build-tools/36.0.0/apksigner'
    certs = subprocess.check_output([tool,'verify','--print-certs',apk], text=True, timeout=45)
    signatures = re.findall(r'^Signer #\d+ certificate SHA-256 digest: (.*)$',certs,re.M)
    if signatures != [signer]:
        raise ValueError('unexpected APK signer')
    if not (sdk/IMAGE/'system.img').is_file():
        raise ValueError('missing compatible Android image')
