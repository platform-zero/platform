#!/usr/bin/env bash
# Test the shipped publisher with all selected readers/aliases. No existing site or credential needed.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-site-pki.sh COMPILED_FULL_BUNDLE' >&2; exit 2; }
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
umask 077
b=$(realpath "$1"); helper=$(dirname "$0")/../guest/site-pki.sh
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
a=$work/a; other=$work/other; mkdir -p "$a/inputs" "$other/inputs"
issue() { bash "$helper" "$1" "$b" "$2"; }
refused() { if issue "$1" "$2" >"$work/refused" 2>&1; then echo "unexpected success: $3" >&2; exit 1; fi; grep -qF "$3" "$work/refused"; }
issue "$a" no; issue "$other" no
f=$a/inputs
[[ $(stat -c '%u:%g:%a' "$f/postgres-key.pem") == 999:999:400 ]]
[[ $(stat -c '%u:%g:%a' "$f/postgres-ca.pem") == 0:0:444 ]]
[[ $(stat -c '%u:%g:%a' "$a/pki/postgres/ca-key.pem") == 0:0:400 ]]
[[ ! -e $f/ca-key.pem ]]
cmp "$f/postgres-ca.pem" "$f/firefly-db-ca.pem"
# Real local TLS handshakes, without trusting the host's CA store. Not a PostgreSQL protocol test.
python3 - "$a" "$other" <<'PY'
import pathlib, socket, ssl, sys, threading
base, other = [pathlib.Path(x)/'inputs' for x in sys.argv[1:]]
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain(base/'postgres.pem', base/'postgres-key.pem')
for host, ca, expected in [('postgres',base/'firefly-db-ca.pem',True),('wrong',base/'postgres-ca.pem',False),('postgres',other/'postgres-ca.pem',False)]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.load_verify_locations(str(ca))
    with socket.socket() as listener:
        listener.settimeout(5); listener.bind(('127.0.0.1',0)); listener.listen(1)
        def respond():
            with listener.accept()[0] as c:
                try:
                    with server.wrap_socket(c, server_side=True) as conn: conn.sendall(b'ok')
                except ssl.SSLError: pass
        t=threading.Thread(target=respond); t.start()
        with socket.create_connection(listener.getsockname(), timeout=5) as c:
            try:
                with ctx.wrap_socket(c,server_hostname=host) as conn: assert conn.recv(2)==b'ok'
                assert expected
            except ssl.SSLCertVerificationError: assert not expected
        t.join(5); assert not t.is_alive()
PY
cp -a "$a" "$work/restored"
issue "$a" no; issue "$a" yes; issue "$work/restored" yes; diff -qr "$a" "$work/restored"
rm "$f/postgres-key.pem"; refused "$a" no 'missing or unsafe file'; test ! -e "$f/postgres-key.pem"
refused "$a" yes 'missing or unsafe file'; test ! -e "$f/postgres-key.pem"
ln -s "$work/restored/inputs/postgres-key.pem" "$f/postgres-key.pem"; refused "$a" yes 'unsafe file'
rm "$f/postgres-key.pem"; cp -p "$other/inputs/postgres-key.pem" "$f/postgres-key.pem"; refused "$a" yes 'differs from original issuance'
rm -r "$a/pki/postgres"; refused "$a" yes 'missing existing authority'; refused "$a" no 'refusing to replace or adopt'
mkdir "$a/pki/postgres"; refused "$a" no 'missing or unsafe file'
echo 'PASS: fresh independent site PKI; TLS hostname/trust positive and negative; unchanged on reuse/restore; loss, substitution, symlink and partial custody refused.'
