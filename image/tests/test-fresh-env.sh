#!/usr/bin/env bash
# Exercise the actual guest file publisher and entropy path without starting a service.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-fresh-env.sh CANONICAL_BUNDLE_WITH_GRAFANA' >&2; exit 2; }
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
umask 077
bundle=$(realpath "$1")
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
inputs=$work/inputs; mkdir "$inputs"; name=grafana-runtime.env; file=$inputs/$name
initialized=no
die() { echo "$*" >&2; exit 1; }
# shellcheck source=image/guest/fresh-env.sh
source "$(dirname "$0")/../guest/fresh-env.sh"
prepare_fresh_env "$name"
grep -Eq '^GF_SECURITY_ADMIN_PASSWORD=[[:xdigit:]]{64}$' "$file"
grep -Eq '^GF_SECURITY_SECRET_KEY=[[:xdigit:]]{64}$' "$file"
[[ $(awk -F= '/^(GF_SECURITY_ADMIN_PASSWORD|GF_SECURITY_SECRET_KEY)=/{print $2}' "$file" | sort -u | wc -l) == 2 ]]
[[ $(stat -c '%u:%g:%a' "$file") == 0:0:400 ]]
grep -Fq 'GF_SECURITY_ADMIN_PASSWORD={{P0_NEW_HEX32}}' "$bundle/site-templates/$name"
cp -p "$file" "$work/first"
initialized=yes; prepare_fresh_env "$name"; cmp "$file" "$work/first"
rm "$file"
if (prepare_fresh_env "$name") 2>"$work/err"; then exit 1; fi
grep -q 'missing existing site credential file' "$work/err"; test ! -e "$file"
initialized=no; prepare_fresh_env "$name"
if cmp -s "$file" "$work/first"; then echo 'two fresh sites have identical credentials' >&2; exit 1; fi
rm "$file"; ln -s "$work/first" "$file"
if (prepare_fresh_env "$name") 2>"$work/err"; then exit 1; fi
grep -q 'invalid existing environment' "$work/err"
echo 'PASS: private atomic first creation; distinct and persistent credentials; no regeneration after loss or symlink adoption.'
