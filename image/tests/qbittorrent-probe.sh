#!/bin/bash
# Disposable guest-only peer and loopback HTTP conduit. No mount of source bytes into the receiver.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
name=p0-slice-qbittorrent
state=/var/lib/p0/state/qbittorrent
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}} {{.Config.User}}' "$name") == 'none 10000:10000' ]]
[[ -z $(podman port "$name") ]]
pid=$(podman inspect --format '{{.State.Pid}}' "$name")
[[ $pid =~ ^[1-9][0-9]+$ ]]
# shellcheck disable=SC2016
[[ $(nsenter --net="/proc/$pid/ns/net" /usr/bin/awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' /proc/net/dev) == lo ]]
[[ $(nsenter --net="/proc/$pid/ns/net" /usr/bin/wc -l /proc/net/route) == '1 /proc/net/route' ]]
[[ $(stat -c '%u:%a' "$state/operator-password") == 0:600 ]]
phase=$1
case $phase in qbit-origin|qbit-retained) ;; *) exit 2 ;; esac
scratch=$(mktemp -d /run/p0-qbit.XXXXXXXX)
wait_peer=false
# shellcheck disable=SC2317
cleanup() {
    if [[ $wait_peer == true ]]; then podman rm -f --ignore p0-test-qbit-peer >/dev/null 2>&1; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
if [[ $phase == qbit-origin ]]; then
    [[ ! -e $state/downloads/p0-peer.bin ]]
    mkdir -p "$scratch/config/qBittorrent" "$scratch/downloads"
    # Use the exact same native build and generated verifier, on different loopback ports.
    cp "$state/profile/qBittorrent/qBittorrent.conf" "$scratch/config/qBittorrent/"
    head -c 131072 /dev/zero > "$scratch/downloads/p0-peer.bin"
    chown -R 10000:10000 "$scratch"
    image=$(podman inspect --format '{{.Image}}' "$name")
    [[ $image == d4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346 || $image == sha256:d4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346 ]]
    wait_peer=true
    podman run -d --rm --pull=never --name=p0-test-qbit-peer "--network=ns:/proc/$pid/ns/net" \
        --user=10000:10000 --read-only --cap-drop=all --security-opt=no-new-privileges \
        --memory=320m --memory-swap=320m --pids-limit=128 --image-volume=ignore --unsetenv-all \
        --env=HOME=/config --env=XDG_CONFIG_HOME=/config --env=XDG_DATA_HOME=/config \
        -v "$scratch/config:/config:rw" -v "$scratch/downloads:/downloads:rw" \
        --entrypoint=/app/qbittorrent-nox "$image" --webui-port=8089 --torrenting-port=16882 >/dev/null
fi
modprobe virtio_console
port=/dev/virtio-ports/p0.test.custody
for _ in {1..10}; do [[ -c $port ]] && break; sleep 1; done
[[ -c $port ]]
printf 'P0-QBIT ready\n'
exec 8<>"$port"
connected=false
for _ in {1..10}; do
    if printf 'P0-QBIT-WIRE\n' >&8 2>/dev/null; then connected=true; break; fi
    sleep 1
done
[[ $connected == true ]]
read -r credential < "$state/operator-password"
[[ $credential =~ ^[a-f0-9]{64}$ ]]
printf '%s\n' "$credential" >&8
unset credential
for _ in {1..160}; do
    IFS=' ' read -r -t 15 -u 8 peer packet
    [[ ${#packet} -le 8192 ]]
    if [[ $peer == ABORT ]]; then
        cleanup
        wait_peer=false
        printf 'ABORT\n' >&8
        exit 1
    fi
    if [[ $peer == DONE ]]; then
        [[ $packet =~ ^[0-9a-f]{64}$ ]]
        witness=$(sha256sum "$state/downloads/p0-peer.bin")
        [[ ${witness%% *} == "$packet" ]]
        if [[ $wait_peer == true ]]; then
            podman rm -f --ignore p0-test-qbit-peer >/dev/null
            wait_peer=false
        fi
        printf 'DONE\n' >&8
        exit 0
    fi
    if [[ $peer == 8089 ]]; then [[ $wait_peer == true ]]; else [[ $peer == 8088 ]]; fi
    # Parse HTTP framing rather than waiting for Qt to close a keepalive socket.
    # The address, executable and namespace are fixed; only the two closed Web API ports are accepted.
    response=$(printf '%s' "$packet" | base64 -d | timeout 5 podman exec -i "$name" /usr/bin/python3 -I -c '
import http.client, socket, sys
request = sys.stdin.buffer.read(6145)
assert 0 < len(request) <= 6144
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3) as connection:
    connection.sendall(request)
    response = http.client.HTTPResponse(connection)
    response.begin()
    body = response.read(30001)
    assert len(body) <= 30000
    headers = [f"HTTP/1.1 {response.status} Native", f"Content-Length: {len(body)}"]
    headers += ["Set-Cookie: " + v for k, v in response.getheaders() if k.lower() == "set-cookie"]
    sys.stdout.buffer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
' "$peer" 2>/dev/null | base64 -w0) || response=
    [[ ${#response} -le 43692 ]]
    printf '%s\n' "$response" >&8
done
exit 1
