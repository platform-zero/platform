#!/bin/bash
# Runs only from cloud-init in the disposable worker. No credentials or external transport.
set -Eeuo pipefail
umask 077
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
finish() {
    local status=$?
    trap - EXIT
    printf 'P0-R1-WORKER exit=%s\n' "$status" || :
    sync
    systemctl poweroff --no-block
    exit "$status"
}
trap finish EXIT
mkdir -p /input /scratch /output
findmnt --mountpoint /input --options ro >/dev/null
mount -o nodev,nosuid LABEL=P0BUILDOUT /output
# The stock Debian serial getty starts during cloud-final and can hang up ttyS0.
# Keep diagnostics on regular output media and let cloud-init log early mount failures.
exec </dev/null >/output/worker.log 2>&1
mount -o nodev,nosuid LABEL=P0BUILDTMP /scratch
# Use only the staged offline package index.
printf 'deb [trusted=yes] file:/input/debs ./\n' > /run/p0-worker.sources.list
mkdir -p /scratch/apt/lists/partial /scratch/apt/archives/partial
apt=(apt-get -o Dir::Etc::SourceList=/run/p0-worker.sources.list -o Dir::Etc::SourceParts=-
     -o Dir::State::lists=/scratch/apt/lists -o Dir::Cache::archives=/scratch/apt/archives
     -o APT::Sandbox::User=root -o Acquire::Retries=0 -o Dpkg::Use-Pty=0)
"${apt[@]}" update
# Debian's Buildah initializes netavark even for local pulls and --network=none.
"${apt[@]}" -y --no-install-recommends install buildah skopeo crun netavark
bash /input/recipe/build-on-worker.sh "$(</input/worker)" /input/oci /scratch/candidate
# QEMU can power off cleanly even after a guest error. Publish only the completed tar.
tar -C /scratch/candidate -cf /output/.candidate.tar.tmp -- .
sync -f /output/.candidate.tar.tmp
mv -T /output/.candidate.tar.tmp /output/candidate.tar
sync -f /output
