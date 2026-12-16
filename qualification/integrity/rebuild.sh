#!/bin/bash
# One narrow offline build from reviewed input bytes, not a package downloader.
set -euo pipefail
umask 077
[[ $# == 2 && $PWD == /mnt/stack/moved && $HOME == /home/destination ]]
[[ $(ip -o link show | cut -d: -f2) == ' lo' && ! -e /mnt/media && ! -e /home/gerald ]]
[[ $2 =~ ^[0-9a-f]{64}$ && ! -e $HOME/.gradle && ! -e $HOME/.cache ]]
base=$PWD
lock=$base/inputs.json
in=$base/sealed
src=$in/src
here=$src/qualification/integrity
# As with any source build, the checkout and verification code must be trusted.
epoch=$(python3 -IB "$here/build_inputs.py" check "$in" "$lock" "$2")
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 JAVA_TOOL_OPTIONS="-Duser.home=$HOME"
export GRADLE_USER_HOME=$HOME/.gradle P0_MAVEN_INPUT=$in/m2
export GOENV=off GOCACHE=$HOME/gocache GOTOOLCHAIN=local GOPROXY=off
export P0_SQUASHFS_CPUS=5
case $1 in
    compile)
        [[ $EUID != 0 && ! -e bundle && ! -e bundle.sha && ! -e compile && ! -e services.qcow2 && ! -e workplace.qcow2 ]]
        cp -a -- "$src" compile
        cd compile
        "$in/tools/gradle-8.14.3/bin/gradle" -I "$here/offline.gradle" --offline --no-build-cache --no-daemon \
            --max-workers=3 --console=plain :compileCanonicalGuest -Pkotlin.compiler.execution.strategy=in-process \
            -Dorg.gradle.jvmargs=-Xmx5g "-PcanonicalSelection=$PWD/workplace/tests/stack-workplace.json" \
            "-PcanonicalOciDir=$in/oci" "-PcanonicalOutputDir=$base/bundle" "-PcanonicalSkopeo=$in/tools/skopeo"
        python3 -B qualification/full_stack/pack.py --workplace "$base/bundle"
        cd "$base/bundle"
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >../bundle.sha
        [[ $(python3 -IB "$here/build_inputs.py" check "$in" "$lock" "$2") == "$epoch" ]]
        sha256sum ../bundle.sha
        ;;
    assemble)
        [[ $EUID == 0 && -n ${FAKEROOTKEY:-} && -s bundle.sha && ! -e services.qcow2 && ! -e workplace.qcow2 ]]
        (cd bundle; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | cmp - ../bundle.sha)
        bash "$src/workplace/build-vm.sh" "$in/inputs/base.tar" "$in/inputs" "$epoch" "$base/workplace.qcow2"
        bash "$src/image/build-debian13.sh" "$in/inputs/svc-base.tar" "$base/bundle" "$epoch" "$base/services.qcow2"
        for image in workplace.qcow2 services.qcow2; do qemu-img check -q -f qcow2 "$image"; done
        [[ $(python3 -IB "$here/build_inputs.py" check "$in" "$lock" "$2") == "$epoch" ]]
        sha256sum workplace.qcow2 services.qcow2 > images.sha
        sync -- workplace.qcow2 services.qcow2 images.sha .
        ;;
    *) exit 2;;
esac
