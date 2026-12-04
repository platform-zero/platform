"""Host constants and exclusive journal writer for native diagnostics."""
import os
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
BASE=Path('/mnt/media/p0-v3/runtime-deployments')
CLI=ROOT/'platform/build/install/p0-v3-platform/bin/p0-v3-platform'
P=['sudo','-n','podman','--remote=false','--root=/mnt/media/p0-v3/release-runtime/graph','--runroot=/run/p0-v3-release-runtime/store','--network-config-dir=/mnt/media/p0-v3/release-runtime/network-config']
ENV={**os.environ,'JAVA_HOME':'/usr/lib/jvm/java-21-openjdk-amd64'}


def write(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:f.write(data);f.flush();os.fsync(f.fileno())
