#!/bin/bash
# Runs only from cloud-init in the disposable worker. No credentials or external transport.
set -Eeuo pipefail
umask 077
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
exec >> /dev/ttyS0 2>&1
finish() {
    local status=$?
    trap - EXIT
    printf 'P0-R1-WORKER exit=%s\n' "$status"
    sync
    systemctl poweroff --no-block
}
trap finish EXIT
mkdir -p /input /scratch /output
findmnt --mountpoint /input --options ro >/dev/null
mount -o nodev,nosuid LABEL=P0BUILDTMP /scratch
mount -o nodev,nosuid LABEL=P0BUILDOUT /output
# Use only the staged offline package index.
printf 'deb [trusted=yes] file:/input/debs ./\n' > /run/p0-worker.sources.list
mkdir -p /scratch/apt/lists/partial /scratch/apt/archives/partial
apt=(apt-get -o Dir::Etc::SourceList=/run/p0-worker.sources.list -o Dir::Etc::SourceParts=-
     -o Dir::State::lists=/scratch/apt/lists -o Dir::Cache::archives=/scratch/apt/archives
     -o APT::Sandbox::User=root -o Acquire::Retries=0)
"${apt[@]}" update
"${apt[@]}" -y --no-install-recommends install buildah skopeo crun
bash /input/recipe/build-on-worker.sh "$(</input/worker)" /input/oci /scratch/candidate
tar -C /scratch/candidate -cf /output/candidate.tar -- .
sync -f /output
printf '%s\n' 'P0-R1-WORKER candidate copied to standalone output'
