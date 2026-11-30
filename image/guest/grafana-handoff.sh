# shellcheck shell=bash
# Sourced only from the disposable observer, after policy/site/TLS checks.
# Never put this private handoff on serial/stdout. No receiver-selected addresses.
grafana_history() (
    set -euo pipefail
    local state=$site/grafana-history.original at prom prom_ip sample_value scrape_time stored rc end
    prom=$(endpoint prometheus prometheus-web); prom_ip=${prom##* }
    if [[ $phase == first-use ]]; then
        [[ ! -e $state && ! -L $state ]]
        end=$((SECONDS + 150))
        while :; do
            at=$(( ($(date +%s) - 15) / 60 * 60 )); [[ $at =~ ^$epoch$ ]]
            if read_sample "$at"; then break; else rc=$?; fi
            [[ $rc == 3 && $SECONDS -lt $end ]] || return 1; sleep 3
        done
        # Exclusive durable source file; lost acknowledgement is terminal.
        (set -C; printf '%s\n%s\n%s\n' "$at" "$sample_value" "$scrape_time" > "$state")
        chmod 0400 "$state"; sync -f "$state"; sync -f "$site"
    else
        [[ -f $state && ! -L $state && $(stat -c '%u:%g:%a:%h' "$state") == 0:0:400:1 && $(stat -c %s "$state") -lt 96 ]]
        IFS= read -r at < "$state"; [[ $at =~ ^$epoch$ ]] && (( at % 60 == 0 )) || return 1
        read_sample "$at"
        printf '%s\n%s\n%s\n' "$at" "$sample_value" "$scrape_time" | cmp -s "$state" - || return 1
    fi
    [[ $(endpoint prometheus prometheus-web) == "$prom" ]] || return 1
    cat "$state"
)
grafana_handoff() {
    local r f hex variant ca2 chain h mail_ip role kind
    [[ $phase == first-use || $phase == reboot || $phase == restore ]]
    [[ $(/usr/libexec/p0/site-commission value "$site" grafana-roster) == enrolled ]]
    for h in auth-gateway grafana prometheus mail; do
        until timeout 5 systemctl is-active --quiet "p0v3-vm-$h.service"; do (( SECONDS < deadline )) || return 1; sleep 2; done
    done
    op=J; [[ $phase != first-use ]] || op=G
    ca2=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    {
        printf '%s\n' "$site_id" "$policy_hash" "$leaf"
        for h in keycloak-auth.p0.home.arpa grafana.p0.home.arpa; do
            chain=$(timeout 10 openssl s_client -connect "$ip:443" -servername "$h" -verify_hostname "$h" -verify_return_error -CAfile "$ca2" -no-CApath -no-CAstore </dev/null)
            printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum | cut -c1-64
        done
        for r in maintainer viewer; do
            f=$site/site-render/slots/grafana-$r-sub; [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
            hex=$(od -An -v -N16 -tx1 "$f" | tr -d '[:space:]'); variant=$(( (16#${hex:16:1} & 3) | 8 ))
            printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
        done
        (source /usr/libexec/p0/grafana-history-source; grafana_history)
        /usr/libexec/p0/grafana-people "$phase" "$policy_hash"
        cat "$ca" "$ca2"
        openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum | cut -c1-64
        cat "$site/inputs/mail-ca.pem"
        if [[ $phase == first-use ]]; then
            for role in maintainer viewer; do for kind in issuer mailbox; do
                f=$site/site-render/slots/grafana-$role-$kind
                [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
                od -An -v -tx1 "$f" | tr -d '[:space:]'; printf '\n'
            done; done
        fi
    } > "$private/handoff"
    if [[ $phase == first-use ]]; then
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"; public_pins=("$mail_ip")
    fi
}
