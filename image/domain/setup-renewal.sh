#!/usr/bin/env bash
# User service only. The timer does nothing until a lineage has been explicitly enrolled.
set -euo pipefail
[[ $# == 0 && $EUID != 0 ]] || exit 2
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
base=$HOME/.local/share/p0-domain
system=$HOME/.config/systemd/user
install -d -m700 "$base" "$base/hooks"
mkdir -p -- "$system"
if [[ ! -e $base/certbot ]]; then
    uv venv --no-python-downloads --python /usr/bin/python3 "$base/certbot"
fi
uv pip install --python "$base/certbot/bin/python" --only-binary=:all: 'acme==5.11.0' 'certbot==5.11.0'
install -m600 "$here"/{cloud,certificates,policy}.py "$base/hooks/"
install -m600 "$here"/p0-domain-renew{,-direct}.{service,timer} "$system/"
systemctl --user daemon-reload
systemctl --user enable --now p0-domain-renew.timer p0-domain-renew-direct.timer
