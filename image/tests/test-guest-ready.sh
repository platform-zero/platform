#!/bin/bash
# Native probe exit and engine metadata are the contract; never leak the command's stderr to the journal.
set -euo pipefail
umask 077
ready=$(realpath "$(dirname "$0")/../guest/guest-ready.sh")
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
cat > "$w/podman" <<'ENGINE'
#!/bin/bash
set -eu
case $1 in
    exec) echo 'sensitive dummy output' >&2
        if [[ $2 == p0v3-vm-valkey ]]; then
            shift 2
            if [[ ! -f $COUNT ]]; then
                touch "$COUNT"
                case $SCENARIO in
                    deadline-before) exit 124;;
                    deadline-after) printf 'entered\n'; exit 124;;
                    engine-error) exit 125;;
                esac
            fi
            exec "$@"
        fi
        [[ $SCENARIO == ready || $SCENARIO == transient && -e $COUNT ]];;
    inspect) case $SCENARIO in exited) echo 'exited 17';; *) exit 125;; esac;;
    container) [[ $2 == exists ]] || exit 125; if [[ $SCENARIO == transient ]]; then touch "$COUNT"; exit 125; fi; exit 1;;
    *) exit 125;;
esac
ENGINE
printf '#!/bin/sh\nexit 0\n' > "$w/sleep"
chmod 0700 "$w/podman" "$w/sleep"
export COUNT="$w/seen" PATH="$w:$PATH"
unit=p0v3-vm-sample
probe() { SCENARIO=$1 timeout 5 bash "$ready" "$unit" exec /native/probe >"$w/observed" 2>&1; }
probe ready; [[ ! -s $w/observed ]]
probe transient; [[ ! -s $w/observed ]]
if probe exited; then exit 1; fi
grep -Fxq "p0 readiness: $unit exited before its native probe (exit 17)" "$w/observed"; [[ $(wc -l < "$w/observed") == 1 ]]
if probe removed; then exit 1; fi
grep -Fxq "p0 readiness: $unit removed before its native probe" "$w/observed"; [[ $(wc -l < "$w/observed") == 1 ]]
unit=p0v3-vm-valkey
# Exercise the real marker wrapper (native probe succeeds, fails, or the engine times out).
for test in ready: deadline-before:deadline-before-entry deadline-after:deadline-after-entry engine-error:engine-or-exec-error rejected:native-probe-rejected; do
    rm -f "$COUNT" "$COUNT.native"
    export SCENARIO=${test%:*}
    # shellcheck disable=SC2016 # exercise expansion by the child probe
    timeout 5 bash "$ready" "$unit" exec /bin/sh -c '
        echo sensitive-native-output; echo sensitive-native-error >&2
        if [ "$SCENARIO" = rejected ] && [ ! -e "$COUNT.native" ]; then touch "$COUNT.native"; exit 1; fi
    ' >"$w/observed" 2>&1
    if [[ $SCENARIO == ready ]]; then [[ ! -s $w/observed ]]; else
        [[ $(wc -l < "$w/observed") == 1 ]]
        grep -Exq "p0 valkey first-probe ${test#*:} [0-9]+s" "$w/observed"
    fi
done
echo 'PASS: native success, transient lookup, terminal states and bounded Valkey probe stages without sensitive output.'
