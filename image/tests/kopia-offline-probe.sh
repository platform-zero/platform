#!/bin/bash
# Test-only. Neither the source fixture nor the repository credential is on a restore disk.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
image=3033ab0726ec64ff091d7f584f52987390e59eb7d30ca16bd36fcdc34c58ad96
pin=sha256:83d8bc7bce313dd8b2c17771b5f3f804e18e79ad7d7cc6bc994ff5872374794d
archive=/var/lib/p0/kopia.oci
repo=/var/lib/p0/repository
[[ -f $archive && ! -L $archive && -d $repo && ! -L $repo ]]
[[ $(sha256sum "$archive" | cut -d ' ' -f 1) == @P0_KOPIA_ARCHIVE_SHA@ ]]
timeout 50 podman pull --quiet "oci-archive:$archive" >/dev/null
read -r actual raw_id platform arch < <(podman image inspect --format '{{.Digest}} {{.Id}} {{.Os}} {{.Architecture}}' "$image")
[[ $actual == "$pin" && ${raw_id#sha256:} == "$image" && $platform == linux && $arch == amd64 ]]
work=$(mktemp -d /run/p0-kopia.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work"/{config,input,output}
chown -hR -P 10000:10000 "$repo"
chown 10000:10000 "$work"/{config,input,output}
mode=ro
if [[ $phase == origin ]]; then
    [[ -z $(ls -A "$repo") ]]
    mode=rw
fi
kopia() {
    local key=$1
    shift
    printf '%s\n' "$key" | timeout 25 podman run -i --rm --pull=never --network=none --user=10000:10000 \
        --read-only --cap-drop=all --security-opt=no-new-privileges --image-volume=ignore --pids-limit=128 \
        --memory=384m --memory-swap=384m --log-driver=none --entrypoint=/bin/sh \
        --volume="$repo:/repository:$mode" --volume="$work/config:/config:rw" \
        --volume="$work/input:/input:ro" --volume="$work/output:/output:rw" "$image" -ec '
            IFS= read -r KOPIA_PASSWORD
            export KOPIA_PASSWORD HOME=/tmp KOPIA_CACHE_DIRECTORY=/tmp/cache KOPIA_CHECK_FOR_UPDATES=false
            export KOPIA_PERSIST_CREDENTIALS_ON_CONNECT=false
            exec /bin/kopia --config-file=/config/repository.config --disable-file-logging "$@"
        ' sh "$@"
}
modprobe virtio_console
port=/dev/virtio-ports/p0.test.custody
for _ in {1..10}; do [[ -c $port ]] && break; sleep 1; done
[[ -c $port ]]
printf 'P0-KOPIA-CUSTODY ready\n'
exec 8<>"$port"
connected=false
for _ in {1..10}; do
    if printf 'P0-KOPIA-WIRE\n' >&8 2>/dev/null; then connected=true; break; fi
    sleep 1
done
[[ $connected == true ]]
if [[ $phase == origin ]]; then
    password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
    od -An -v -N96 -tx1 /dev/urandom > "$work/input/witness"
    chown 10000:10000 "$work/input/witness"
    kopia "$password" repository create filesystem --path=/repository >/dev/null 2>&1
    kopia "$password" snapshot create /input/witness >/dev/null 2>&1
    digest=$(sha256sum "$work/input/witness" | cut -d ' ' -f1)
    index=$(kopia "$password" snapshot list --all --json 2>/dev/null)
    [[ ${#index} -le 12288 ]]
    printf '%s\n%s\n' "$password" "$digest" >&8
    printf '%s' "$index" | base64 -w0 >&8
    printf '\n' >&8
else
    [[ $phase == restore && ! -e $work/input/witness ]]
    IFS= read -r -t 20 -u 8 password
    IFS= read -r -t 20 -u 8 object
    [[ $password =~ ^[a-f0-9]{64}$ && $object =~ ^[a-z0-9]{20,100}$ ]]
    if message=$(kopia "wrong-$password" repository connect filesystem --path=/repository --readonly 2>&1); then exit 1; fi
    [[ ${message,,} == *'invalid repository password'* ]]
    [[ ! -e $work/config/repository.config ]]
    kopia "$password" repository connect filesystem --path=/repository --readonly >/dev/null 2>&1
    kopia "$password" snapshot verify --verify-files-percent=100 >/dev/null 2>&1
    kopia "$password" snapshot restore --no-overwrite-files --skip-owners "$object" /output/recovered >/dev/null 2>&1
    [[ -f $work/output/recovered && ! -L $work/output/recovered ]]
    sha256sum "$work/output/recovered" | cut -d ' ' -f1 >&8
fi
# Keep the virtio endpoint open until the host has consumed the bounded result.
IFS= read -r -t 20 -u 8 ack
[[ $ack == DONE ]]
printf 'DONE\n' >&8
