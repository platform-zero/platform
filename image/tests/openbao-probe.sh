#!/bin/bash
# Test-only local TLS conduit. No public port, credential argv, serial logs or guest secret files.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-openbao) == none ]]
[[ -z $(podman port p0-slice-openbao) ]]
pid=$(podman inspect --format '{{.State.Pid}}' p0-slice-openbao)
[[ $pid =~ ^[1-9][0-9]+$ ]]
state=/var/lib/p0/state/openbao
[[ $(stat -c '%u:%a' "$state/tls/server.key") == 10000:600 ]]
modprobe virtio_console
port=/dev/virtio-ports/p0.test.custody
for _ in {1..10}; do [[ -c $port ]] && break; sleep 1; done
[[ -c $port ]]
tls() {
    timeout 35 nsenter "--net=/proc/$pid/ns/net" /usr/bin/openssl s_client \
        -connect 127.0.0.1:8200 -CAfile "$state/tls/ca.pem" -verify_return_error \
        -verify_ip "$1" -quiet -ignore_unexpected_eof 2>/dev/null
}
if tls 127.0.0.2 </dev/null >/dev/null; then exit 1; fi
plain=$(timeout 5 nsenter "--net=/proc/$pid/ns/net" /bin/bash -ec '
    exec 5<>/dev/tcp/127.0.0.1/8200
    printf "GET /v1/sys/seal-status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&5
    head -c 2048 <&5')
[[ $plain == 'HTTP/1.0 400 '* || $plain == 'HTTP/1.1 400 '* ]]
printf 'P0-BAO-CUSTODY ready\n'
exec 8<>"$port"
connected=false
for _ in {1..10}; do
    if printf 'P0-BAO-WIRE\n' >&8 2>/dev/null; then connected=true; break; fi
    sleep 1
done
[[ $connected == true ]]
for _ in {1..24}; do
    IFS= read -r -t 12 -u 8 packet
    [[ ${#packet} -le 16384 ]]
    if [[ $packet == DONE ]]; then
        printf 'DONE\n' >&8
        exit 0
    fi
    response=$(printf '%s' "$packet" | base64 -d | tls 127.0.0.1 | head -c 32769 | base64 -w0)
    [[ -n $response && ${#response} -le 43692 ]]
    printf '%s\n' "$response" >&8
done
exit 1
