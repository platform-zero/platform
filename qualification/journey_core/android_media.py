"""Optional operator-supplied read-only Android payload, pinned by the Services OS."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import re
import subprocess

DEVICE = Path('/dev/disk/by-id/virtio-p0-ca-android')
PIN = Path('/usr/share/p0/ca-android.sha256')
ROOT = Path('/opt/p0-android')
MAX = 32 * 1024**3


# Only the selected application driver may be changed in a development boot.
# No coordinator, provisioning, verification or APK-admission overrides.
DRIVERS={
    'element.phone-reply':'android.py', 'homeassistant.phone-trigger':'android.py',
    'jellyfin.phone-play':'android.py', 'mastodon.phone-mention':'android.py',
    'seafile.phone-transfer':'android_vm.py', 'livekit.phone-call':'phone.py',
}


def driver_path(journey):
    return Path(__file__).resolve().parents[1]/'journeys'/journey.split('.')[0]/DRIVERS[journey]


def driver_payload(journey,pin):
    path=driver_path(journey)
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=24576:
        raise ValueError('invalid public development driver')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('wrong development driver digest')
    return pin.encode()+b'\n'+raw


def stage_driver(journey,payload,root):
    pin,_,raw=payload.partition(b'\n')
    if journey not in DRIVERS or not 0<len(raw)<=24576 or hashlib.sha256(raw).hexdigest().encode()!=pin:
        raise PermissionError('invalid development handoff')
    # Never import this source in Services. Only the restricted clone client
    # gets the read-only file, next to (not over) the shipped driver.
    path=root/'dev-driver.py'
    with path.open('xb') as stream:stream.write(raw)
    path.chmod(0o444)
    return path,driver_path(journey).with_name('p0_dev_driver.py')


def verify(device, pin):
    if not re.fullmatch(rb'[0-9a-f]{64}\n',pin) or not device.is_block_device():
        raise PermissionError('invalid Android media')
    if subprocess.check_output(['blockdev','--getro',device],timeout=10)!=b'1\n':
        raise PermissionError('writable Android media')
    size=int(subprocess.check_output(['blockdev','--getsize64',device],timeout=10))
    if not 0<size<=MAX or size%4096:
        raise PermissionError('wrong Android media size')
    with device.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=pin[:-1].decode():
            raise PermissionError('Android media differs from immutable pin')


@contextmanager
def mounted():
    if ROOT.is_mount() or ROOT.is_symlink() or (ROOT.exists() and any(ROOT.iterdir())):
        raise PermissionError('unexpected Android runtime')
    if not DEVICE.exists():
        yield
        return
    verify(DEVICE,PIN.read_bytes())
    subprocess.run(['mount','-t','squashfs','-o','ro,nodev,nosuid',DEVICE,ROOT],check=True,timeout=30)
    try:
        if not ROOT.is_mount() or not all((ROOT/p).is_dir() and not (ROOT/p).is_symlink() for p in ('sdk','apks')):
            raise PermissionError('missing Android inputs')
        yield
    finally:
        subprocess.run(['umount',ROOT],check=True,timeout=30)
