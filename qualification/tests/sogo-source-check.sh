#!/bin/bash
# Public source, cached compiler jars only; no image, network, site, test dispatch or production result.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
scratch=$(mktemp -d); trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/source"; cd "$scratch/source"
git -C "$repo" archive HEAD | tar -xf -
python3 -B -m unittest discover -v -s qualification/tests -p 'test_*sogo*.py'
# Those proposals were integrated separately. Exercise the checked-in selector
# (including foreign image/policy and live refusal), not a patched legacy tree.
python3 -IB qualification/tests/test_forgejo_v2_review.py Review.test_sogo_review_remains_in_its_own_profile
node --test qualification/tests/test_guest_sogo.cjs
python3 -IB qualification/tests/sogo_integrated.py
# Compile just two Kotlin files, never the release/distribution. No Gradle resolve or daemon.
cache=${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1
jar() { local f=("$cache/$1/$2/$3"/*/"$2-$3.jar"); [[ ${#f[@]} == 1 && -f ${f[0]} ]]; printf %s "${f[0]}"; }
k=org.jetbrains.kotlin; x=org.jetbrains.kotlinx; v=2.2.20
cp=$(jar "$k" kotlin-stdlib "$v"):$(jar "$x" kotlinx-serialization-json-jvm 1.9.0):$(jar "$x" kotlinx-serialization-core-jvm 1.9.0)
compiler="$cp:$(jar "$k" kotlin-compiler-embeddable "$v"):$(jar "$k" kotlin-reflect 1.6.10):$(jar "$k" kotlin-script-runtime "$v"):$(jar "$k" kotlin-daemon-embeddable "$v"):$(jar "$x" kotlinx-coroutines-core-jvm 1.8.0):$(jar org.jetbrains annotations 13.0)"
java -Xmx384m -cp "$compiler" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -cp "$cp" -d "$scratch/classes" compiler/compat/kotlin/net/datamancy/platform/GuestSogoRoster.kt qualification/tests/SogoDraftProjection.kt
java -cp "$scratch/classes:$cp" net.datamancy.platform.SogoDraftProjectionKt
