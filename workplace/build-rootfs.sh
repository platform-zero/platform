#!/usr/bin/env bash
# Developer input builder, not the pinned release path. Pass a signed Debian snapshot for repeat builds.
set -euo pipefail
[[ $EUID == 0 && $# == 3 && ! -e $3 && $2 == https://* ]] || { echo 'usage (root): build-rootfs.sh vm|base|dev HTTPS_MIRROR NEW.tar' >&2; exit 2; }
common=ca-certificates,python3,python3-venv,python3-requests,python3-matrix-nio,python3-vobject,python3-av,python3-markdown-it,git,openssh-client,curl,jq,fzf,less,nano,procps,iproute2,locales,libstdc++6,tini
case $1 in
    vm) packages=systemd-sysv,dbus,libpam-systemd,dbus-user-session,openssh-server,uidmap,passt,slirp4netns,fzf,openssl,ca-certificates,util-linux,linux-image-amd64,live-boot,live-boot-initramfs-tools,initramfs-tools,podman,crun,netavark,aardvark-dns,nftables,python3,python3-jwt,python3-cryptography,python3-yaml,iproute2,quota ;;
    base) packages=$common ;;
    dev) packages=$common,build-essential,python3-dev,neovim,ripgrep,golang-go,rustc,cargo,cmake,pkg-config,gdb,shellcheck ;;
    *) exit 2 ;;
esac
export TMPDIR
TMPDIR=$(realpath "$(dirname "$3")")
mmdebstrap --mode=root --architectures=amd64 --variant=minbase --aptopt='Acquire::Retries "3"' --aptopt='APT::Install-Recommends "false"' \
    --include="$packages" trixie "$3" "deb $2 trixie main"
sha256sum "$3"
