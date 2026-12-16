#!/usr/bin/env bash
# Input builder, not a claim of byte-reproducible bootstrap or release qualification.
set -euo pipefail
[[ $EUID == 0 && $# == 3 && ! -e $3 && ! -L $3 ]] || { echo 'usage (root): build-rootfs.sh vm|base|dev YYYYMMDDThhmmssZ|HTTPS_DEV_MIRROR NEW.tar' >&2; exit 2; }
if [[ $2 =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
    # Snapshots can be expired. Keep Debian signature and hash verification.
    source_line="deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/$2/ trixie main"
elif [[ $2 =~ ^https://[^[:space:]]+$ ]]; then
    echo 'development mirror, not a pinned snapshot' >&2
    source_line="deb $2 trixie main"
else
    exit 2
fi
export LC_ALL=C TZ=UTC
common=ca-certificates,python3,python3-venv,python3-requests,python3-matrix-nio,python3-vobject,python3-av,python3-markdown-it,git,openssh-client,curl,jq,fzf,less,nano,procps,iproute2,locales,libstdc++6,tini
case $1 in
    vm) packages=systemd-sysv,dbus,libpam-systemd,dbus-user-session,openssh-server,uidmap,passt,slirp4netns,fzf,openssl,ca-certificates,util-linux,linux-image-amd64,live-boot,live-boot-initramfs-tools,initramfs-tools,podman,crun,netavark,aardvark-dns,nftables,python3,python3-jwt,python3-cryptography,python3-yaml,iproute2,quota ;;
    base) packages=$common ;;
    dev) packages=$common,build-essential,python3-dev,neovim,ripgrep,golang-go,rustc,cargo,cmake,pkg-config,gdb,shellcheck ;;
    *) exit 2 ;;
esac
export TMPDIR
TMPDIR=$(realpath "$(dirname "$3")")
work=$(mktemp -d --tmpdir="$TMPDIR" .workplace-base.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mmdebstrap --mode=root --architectures=amd64 --variant=minbase --aptopt='Acquire::Retries "3"' --aptopt='APT::Install-Recommends "false"' \
    --include="$packages" trixie "$work/base.tar" "$source_line"
sync -- "$work/base.tar"
ln -T -- "$work/base.tar" "$3"
sync -- "$TMPDIR"
sha256sum -- "$3"
