#!/usr/bin/env bash
# Build from a trusted Debian tar and explicit application inputs, never a developer home.
set -euo pipefail
umask 077
[[ $# == 6 && $1 =~ ^(base|dev)$ && ! -e $6 && $EUID != 0 ]] || {
    echo 'usage: build-lane.sh base|dev ROOTFS.tar TUIOS NODE PI_PACKAGE NEW.oci (rootless)' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
profile=$1
out=$(realpath -m -- "$6")
ctx=$(mktemp -d --tmpdir="$(dirname "$out")" .lane.XXXXXXXX)
trap 'rm -rf -- "$ctx"' EXIT
install -m 644 "$2" "$ctx/rootfs.tar"
install -m 755 "$3" "$ctx/tuios"
install -m 755 "$4" "$ctx/node"
install -m 644 "$here/Containerfile" "$ctx/Containerfile"
mkdir "$ctx/pi"
for part in dist package.json node_modules docs README.md; do cp -a "$5/$part" "$ctx/pi/"; done
mkdir "$ctx/clients"
install -m 644 "$here/clients/incident.py" "$ctx/clients/"
install -m 755 "$here/clients/p0" "$here/clients/p0-model" "$ctx/clients/"
install -m 644 "$here/clients/workplace.ts" "$here/clients/lane.py" "$here/clients/repository.py" "$here/clients/media.py" "$here/clients/organizer.py" "$here/clients/notebook.py" "$here/clients/files.py" "$here/clients/documents.py" "$here/clients/services.py" "$here/clients/messaging.py" "$here/clients/submission.py" "$ctx/clients/"
name="localhost/p0-workplace-$profile:v1"
podman build --network=none --pull=never --no-cache --tag "$name" "$ctx"
podman save --format oci-archive -o "$ctx/lane.oci" "$name"
ln -T "$ctx/lane.oci" "$out"
sha256sum "$out"
