#!/bin/bash
# Private post-build worker. No runtime sockets, pulls, advisory refresh or upload.
# Run unprivileged in an empty network namespace with separately reviewed pins.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
ulimit -c 0
[[ ( $# == 7 || $# == 8 ) && $EUID != 0 && $(ip -o link show | wc -l) == 1 && -e /sys/class/net/lo ]]
scanner=$1 cache=$2 database=$3 metadata=$4 archive=$5 image=$6 output=$7
[[ $database =~ ^[0-9a-f]{64}$ && $metadata =~ ^[0-9a-f]{64}$ && $image =~ ^[0-9a-f]{64}$ ]]
for path in "$scanner" "$cache" "$archive"; do
    [[ $(realpath -e "$path") == "$path" ]]
done
[[ $output == /* && $(realpath -m "$output") == "$output" ]]
mkdir -m700 -- "$output"
cd "$output"
mkdir home tmp
pin() {
    [[ -f $1 && ! -L $1 && $(sha256sum <"$1" | cut -d' ' -f1) == "$2" ]]
}
check() {
    # v0.77.0, verified release tarball and checksums (Sigstore identity).
    pin "$scanner" ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37
    pin "$cache/db/trivy.db" "$database"
    pin "$cache/db/metadata.json" "$metadata"
    pin "$cache/java-db/trivy-java.db" 9726171f00b450992807578767f05ece3d2591260248652bf3a1891eca65f9bd
    pin "$cache/java-db/metadata.json" 686e89040428544ce512a89e40ab932a38151cfcacd8e1d7b5d27d3181720ce8
    pin "$archive" "$image"
}
check
run() {
    env -i PATH=/usr/bin:/bin HOME="$PWD/home" TMPDIR="$PWD/tmp" GOMAXPROCS=2 \
        timeout -k 5 360 setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
        "$scanner" --quiet --cache-dir "$cache" "$1" --cache-backend memory --offline-scan --disable-telemetry \
        --skip-version-check --skip-db-update --skip-java-db-update --scanners vuln \
        --timeout 5m "${@:2}"
}
kind=image
scan=(--skip-check-update --parallel 1)
case ${8-oci} in
    oci)
        python3 -IB "$here/oci_layout.py" "$archive" layout
        scan+=(--input "$PWD/layout");;
    services|workplace)
        # Only reviewed, standalone immutable VM roots, never a site disk.
        [[ $(stat -c %a:%h:%u "$archive") == 400:1:"$UID" && $(stat -f -c %T .) == tmpfs ]]
        qemu-img info -f qcow2 --output=json "$archive" | python3 -IBc '
import json,sys
r=json.load(sys.stdin)
assert not r.get("backing-filename") and not r.get("snapshots") and 0<r["virtual-size"]<=32*1024**3'
        if [[ $8 == services ]]; then
            qemu-img dd -f qcow2 -O raw if="$archive" of=root.raw bs=1048576 skip=65
            [[ $(blkid -p -s LABEL -o value root.raw) == P0ROOT ]]
            debugfs -R 'dump /live/filesystem.squashfs root.sq' root.raw
            exclude=(usr/share/p0/images)
        else
            qemu-img convert -f qcow2 -O raw "$archive" root.raw
            mcopy -i root.raw@@1048576 ::/live/filesystem.squashfs root.sq
            exclude=(usr/share/workplace/base.oci usr/share/workplace/dev.oci)
        fi
        [[ -s root.sq ]]; rm -- root.raw
        # Embedded archives are separate assessment targets, not root packages.
        # Never materialize device nodes on a scanning host.
        unsquashfs -no-progress -processors 2 -no-xattrs -d view -excludes root.sq dev "${exclude[@]}"
        [[ -s view/var/lib/dpkg/status ]]
        kind=rootfs
        scan+=("$PWD/view");;
    *) exit 2;;
esac
run "$kind" "${scan[@]}" --format cyclonedx --output inventory.cdx.json
run "$kind" "${scan[@]}" --list-all-pkgs --format json --output direct.json
run sbom --list-all-pkgs --format json --output reassessed.json inventory.cdx.json
check
sha256sum inventory.cdx.json direct.json reassessed.json >reports.sha256
printf '%s\n' "$image" "$database" "$metadata" >inputs.sha256
sha256sum "$cache/java-db/"{metadata.json,trivy-java.db} | cut -d' ' -f1 >java.sha256
