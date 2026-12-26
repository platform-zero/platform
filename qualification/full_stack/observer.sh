#!/bin/bash
# Transient, disposable VM observer only. This is not installed in the release.
# Dedicated UART on a private local socketpair. The host can advance or skip a
# fixed, compiled-in sequence; no command, path, grant or login is accepted.
set +ax
set -euo pipefail
umask 077
if [[ ${P0_CA_TRANSPORT:-} == local ]]; then
    [[ -S /proc/self/fd/3 && -f /run/p0-ca-fresh/claimed ]]
else
    exec 3<>/dev/ttyS1
    stty -F /dev/ttyS1 raw -echo
fi
site=/var/lib/p0
trap 'printf "FULL-FAIL observer\n" >&3' ERR
printf '\nFULL-START\n' >&3
# Fixed-width state vector only; never forward unit descriptions.
boot_units='@FULL_BOOT_UNITS@'
# Asynchronous and independent of readiness.
probe_dir=$(mktemp -d /run/p0-boot-probe.XXXXXXXX)
trap 'rm -rf -- "$probe_dir"' EXIT
next_probe=0
sample_grafana() {
    local result
    if ! result=$(timeout -k 1 7 python3 -I -S - 2>/dev/null <<'END_PUBLIC_GRAFANA_SAMPLE'
@FULL_GRAFANA_PROBE@
END_PUBLIC_GRAFANA_SAMPLE
    ); then result='unknown unknown unknown unavailable'; fi
    printf '%s\n' "$result" > "$probe_dir/next" && mv "$probe_dir/next" "$probe_dir/done"
}
boot_sample() {
    local vector
    if vector=$(LC_ALL=C SYSTEMD_COLORS=0 timeout 5 systemctl list-units --all --plain --no-legend --no-pager --type=service 'p0*.service' 2>/dev/null |
        awk -v units="$boot_units" 'BEGIN {n=split(units,u," ")} NF>=4 {
            c="o"; if ($3=="active") c=($4=="exited" ? "x" : "a"); else if ($3=="activating") c=($4=="start-post" ? "h" : ($4=="start-pre" ? "p" : "s"));
            else if ($3=="inactive") c="i"; else if ($3=="deactivating") c="d"; else if ($3=="failed") c="f"; state[$1]=c
        } END {for (i=1;i<=n;i++) printf "%s", (u[i] in state ? state[u[i]] : "-")}'); then
        printf 'FULL-BOOT %s\n' "$vector" >&3
        if [[ ${vector:@FULL_GRAFANA_INDEX@:1} == h ]] && ((SECONDS >= next_probe)); then
            next_probe=$((SECONDS+30))
            sample_grafana 3>&- </dev/null >/dev/null 2>&1 &
        fi
    else printf 'FULL-BOOT unavailable\n' >&3; fi
}
end=$((SECONDS+2200)); next_sample=$SECONDS
until systemctl is-active --quiet p0-appliance.service; do
    if [[ -f $probe_dir/done ]]; then
        printf 'FULL-GRAFANA %s\n' "$(<"$probe_dir/done")" >&3; rm -f -- "$probe_dir/done"
    fi
    if ((SECONDS>=next_sample)); then boot_sample; next_sample=$((SECONDS+10)); fi
    failed=$(systemctl list-units --state=failed --plain --no-legend --no-pager | awk '$1 ~ /^p0[-a-z0-9.]+\.service$/{print $1}' | head -1)
    if [[ -n $failed ]]; then
        if [[ $failed == p0v3-vm-grafana.service ]]; then
            # Keep journals in the guest. Only fixed categories can cross UART1.
            journal=$(journalctl -b -u "$failed" -n 160 --no-pager -o cat 2>/dev/null || :)
            for pair in 'permission denied:permission' 'no space left:disk' 'out of memory:memory' 'oom-kill:memory' 'database is locked:database-lock' 'failed to provision:provisioning' 'address already in use:bind' 'readiness timed out:health-timeout' 'removed before its native probe:removed' 'exited before its native probe:early-exit' 'timed out:timeout'; do
                if grep -Fiq -- "${pair%:*}" <<< "$journal"; then printf 'FULL-DIAG %s\n' "${pair#*:}" >&3; fi
            done
        fi
        printf 'FULL-FAIL %s\n' "$failed" >&3; exit 1
    fi
    if [[ ${P0_LINKED_OBSERVER:-} != 1 ]] && ((SECONDS>=end)); then printf 'FULL-FAIL startup-timeout\n' >&3; exit 1; fi
    sleep 2
done
rm -rf -- "$probe_dir"
trap - EXIT
@FULL_PROFILE_CHECK@
id=$(<"$site/site-id"); [[ $id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
printf 'FULL-SITE %s\n' "$id" >&3
# The adapter appends case calls.
next_case() {
    local id=$1 suite=$2 ack outcome
    printf 'FULL-CASE %s\n' "$id" >&3
    if [[ ${P0_CA_TRANSPORT:-} == local && ${P0_LINKED_OBSERVER:-} == 1 ]]; then IFS= read -r ack <&3
    else IFS= read -r -t 1800 ack <&3; fi
    case $ack in skip) return;; run) [[ $suite != '-' ]] || return 1;; *) return 1;; esac
    # A separate process retains errexit (calling a shell function from an
    # `if` would suppress its assertions). Do not forward its stdout/stderr.
    if /bin/bash "${observer:?missing case observer}" "$suite" shared-sso </dev/null >/dev/null 2>&1; then outcome=ok
    else
        case $suite:$? in
            *:80) outcome=blocked-owner;; *:81) outcome=blocked-first-use;;
            homeassistant-sso:90) outcome=ha-auth-plan;;
            homeassistant-sso:91) outcome=ha-commissioning;;
            homeassistant-sso:92) outcome=ha-image;;
            homeassistant-sso:93) outcome=ha-native-providers;;
            homeassistant-sso:94) outcome=ha-subject-store;;
            homeassistant-sso:95) outcome=ha-prerequisites;;
            homeassistant-sso:96) outcome=ha-private-endpoint;;
            homeassistant-sso:97) outcome=ha-actor-offer;;
            homeassistant-sso:98) outcome=ha-export-custody;;
            homeassistant-sso:99) outcome=ha-wire;;
            homeassistant-sso:106) outcome=ha-image-inventory;;
            homeassistant-sso:107) outcome=ha-image-inspect;;
            homeassistant-sso:108) outcome=ha-image-format;;
            homeassistant-sso:109) outcome=ha-image-mismatch;;
            homeassistant-sso:110) outcome=ha-service-inactive;;
            homeassistant-sso:111) outcome=ha-container-missing;;
            homeassistant-sso:112) outcome=ha-inspect-access;;
            homeassistant-sso:113) outcome=ha-inspect-resource;;
            homeassistant-sso:114) outcome=ha-service-oom;;
            homeassistant-sso:115) outcome=ha-service-signal;;
            homeassistant-sso:116) outcome=ha-service-exit;;
            homeassistant-sso:117) outcome=ha-service-timeout;;
            homeassistant-sso:118) outcome=ha-service-dependency;;
            homeassistant-sso:119) outcome=ha-service-clean-exit;;
            homeassistant-sso:120) outcome=ha-container-runtime;;
            homeassistant-sso:121) outcome=ha-container-entrypoint;;
            homeassistant-sso:122) outcome=ha-service-disk;;
            homeassistant-sso:123) outcome=ha-service-db;;
            homeassistant-sso:124) outcome=ha-service-permission;;
            homeassistant-sso:125) outcome=ha-service-tls;;
            homeassistant-sso:126) outcome=ha-service-memory;;
            homeassistant-sso:127) outcome=ha-service-config;;
            qbt-terminal:100) outcome=qbt-policy;;
            qbt-terminal:101) outcome=qbt-guest-nic;;
            qbt-terminal:102) outcome=qbt-custody;;
            qbt-terminal:103) outcome=qbt-guest-edge;;
            qbt-terminal:104) outcome=qbt-guest-mail;;
            qbt-terminal:105) outcome=qbt-wire;;
            *) outcome=failed;;
        esac
    fi
    if [[ $suite == sogo-sso && $outcome == ok ]]; then
        # The browser must finish successfully before one read-only IMAPS
        # observation. No address, message or credential comes from the host.
        if [[ ${P0_CA_TRANSPORT:-} == local && ${P0_LINKED_OBSERVER:-} == 1 ]]; then IFS= read -r ack <&3
        else IFS= read -r -t 640 ack <&3; fi
        case $ack in
            done)
                gzip -dc <"$CREDENTIALS_DIRECTORY/p0-sogo-drafts" >"${d:?missing case directory}/draft_inventory.py" || exit 1
                local -a bound=(timeout 40)
                if [[ ${P0_CA_TRANSPORT:-} == local && ${P0_LINKED_OBSERVER:-} == 1 ]]; then bound=(); fi
                "${bound[@]}" python3 -IB "$d/draft_inventory.py" </dev/null >&3 2>/dev/null || outcome=failed ;;
            skip) : ;;
            *) return 1 ;;
        esac
    fi
    printf 'FULL-END %s %s\n' "$id" "$outcome" >&3
}
