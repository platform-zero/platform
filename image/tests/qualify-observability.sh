#!/bin/bash
# Test-only private guest projection of the Prometheus historical-samples assertion.
# No app writes, privileged credential reads, external DNS or HTTP redirects.
set +ax
export LC_ALL=C

host=prometheus.p0.home.arpa
wrong_host=metrics.p0.home.arpa  # Not a route in the selected guest (nor an SNI destination).
ca=/var/lib/p0/volumes/caddy-data/caddy/pki/authorities/local/root.crt
prom_image=876ae6bcb0d6c9190d799e82c996fbe5faecdaaa0ec84f5e7dd272c0542ea63c
selector='process_start_time_seconds{instance="prometheus:9090",job="prometheus"}'
encoded='process_start_time_seconds%7Binstance%3D%22prometheus%3A9090%22%2Cjob%3D%22prometheus%22%7D'
query='/api/v1/query?query='
empty='{"status":"success","data":{"resultType":"vector","result":[]}}'
epoch='[1-9][0-9]{9}'
stamp="$epoch([.][0-9]{1,9})?"
boot_pattern='[a-f0-9]{32}'
oracle_pattern="^($epoch)-($boot_pattern)-[a-f0-9]{64}$"

# Inspect only the named, running guest container and its selected network, never env/mounts.
endpoint() {
    local info re octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)'
    re="^true (sha256:)?([a-f0-9]{64}) [1-9][0-9]* 10([.]$octet){3}$"
    # Foreground inner timeouts stay in the outer observer timeout's kill group.
    info=$(timeout --foreground -k 1 5 podman --remote=false inspect --type container --format \
        "{{.State.Running}} {{.Image}} {{.State.Pid}} {{with index .NetworkSettings.Networks \"p0v3-vm-net-$2\"}}{{.IPAddress}}{{end}}" \
        "p0v3-vm-$1") || return 1
    [[ $info =~ $re && ( $1 != prometheus || ${BASH_REMATCH[2]} == "$prom_image" ) ]] || return 1
    printf '%s\n' "$info"
}

native_http() {
    # HTTP/1.0 forces close-delimited framing if there is no Content-Length.
    # shellcheck disable=SC2016
    timeout --foreground -k 1 5 /bin/bash -c '
        exec 3<>"/dev/tcp/$1/9090" || exit 1
        printf "GET %s HTTP/1.0\r\nHost: prometheus:9090\r\nConnection: close\r\n\r\n" "$2" >&3 || exit 1
        exec head -c 8193 <&3
    ' probe "$prom_ip" "$1"
}

edge_http() {
    printf 'GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n' "$1" "$2" |
        timeout --foreground -k 1 7 openssl s_client -quiet -ignore_unexpected_eof -connect "$edge_ip:443" \
            -servername "$host" -verify_hostname "$host" -verify_return_error \
            -CAfile "$ca" -no-CApath -no-CAstore
}

# Accept one bounded, complete HTTP/1.x response; never interpret/surface arbitrary body strings.
# The stream is already time-limited by the transport. A NUL or over-limit read is rejected.
read_reply() {
    local wire='' line value length='' status_re='^HTTP/1\.[01] ([1-5][0-9]{2}) .+$'
    local crlf=$'\r\n' break2=$'\r\n\r\n' headers
    status='' body='' location=''
    if IFS= read -r -d '' -n 8193 wire; then return 1; fi
    [[ $wire == *"$break2"* ]] || return 1
    headers=${wire%%"$break2"*}$crlf
    body=${wire#*"$break2"}
    line=${headers%%"$crlf"*}; headers=${headers#*"$crlf"}
    [[ $line =~ $status_re ]] || return 1
    status=${BASH_REMATCH[1]}
    while [[ -n $headers ]]; do
        line=${headers%%"$crlf"*}; headers=${headers#*"$crlf"}
        [[ $line =~ ^([a-zA-Z0-9-]+):[[:blank:]]*(.*)$ && $line != *[$'\r\n']* ]] || return 1
        value=${BASH_REMATCH[2]}
        case ${BASH_REMATCH[1],,} in
            location) [[ -z $location && -n $value ]] || return 1; location=$value;;
            content-length) [[ -z $length && $value =~ ^(0|[1-9][0-9]{0,3})$ ]] || return 1; length=$value;;
            transfer-encoding|content-encoding) return 1;;
        esac
    done
    [[ -z $length || ${#body} == "$length" ]] || return 1
}

# Pinned Prometheus compact JSON for exactly one vector row, and a separate scalar timestamp.
# Exact closed grammar (not a substring search); a wire-format change fails closed.
read_sample() {
    local at=$1 v t vector_re scalar_re
    vector_re='^\{"status":"success","data":\{"resultType":"vector","result":\[\{"metric":\{"__name__":"process_start_time_seconds","instance":"prometheus:9090","job":"prometheus"\},"value":\['
    scalar_re='^\{"status":"success","data":\{"resultType":"scalar","result":\['
    v=$(native_http "$query$encoded&time=$at" | parse_native) || return 1
    [[ $v != "$empty" ]] || return 3
    [[ $v =~ $vector_re$at,\"($stamp)\"\]\}\]\}\}$ ]] || return 1
    sample_value=${BASH_REMATCH[1]}
    t=$(native_http "${query}scalar%28timestamp%28$encoded%29%29&time=$at" | parse_native) || return 1
    [[ $t =~ $scalar_re$at,\"($stamp)\"\]\}\}$ ]] || return 1
    scrape_time=${BASH_REMATCH[1]}
    awk -v at="$at" -v scrape="$scrape_time" -v value="$sample_value" \
        'BEGIN {exit !(value <= scrape && scrape <= at && at - scrape <= 60)}' || return 1
}

parse_native() {
    read_reply && [[ $status == 200 && -z $location ]] || return 1
    printf '%s' "$body"
}

parse_denial() {
    local kind=$1 issuer='https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'
    local param client_seen=no rest escaped
    local field='^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9._~%+=-]*$'
    local -a params
    read_reply || return 1
    # A denial status with an application response is not a denial witness.
    case $kind:$status in
        foreign:404) [[ -z $location && ( -z $body || $body == $'404 page not found\n' ) ]];;
        foreign:421) [[ -z $location && -z $body ]];;
        anonymous:401) [[ -z $location && ( -z $body || $body == $'Unauthorized\n' ) ]];;
        anonymous:403) [[ -z $location && ( -z $body || $body == $'Forbidden\n' ) ]];;
        anonymous:302)
            [[ $location == "$issuer"* && $location != *'&' ]] || return 1
            rest=${location#"$issuer"}
            IFS='&' read -ra params <<< "$rest"
            for param in "${params[@]}"; do
                [[ $param =~ $field ]] || return 1
                if [[ ${param%%=*} == client_id ]]; then
                    [[ $client_seen == no && $param == client_id=p0v3-edge ]] || return 1
                    client_seen=yes
                fi
            done
            [[ $client_seen == yes ]] || return 1
            # Go's GET redirect body may echo the return URI in state. Allow
            # only the standard escaped link to the very same checked Location.
            escaped=${location//&/\&amp;}
            [[ -z $body || $body == "<a href=\"$escaped\">Found</a>."$'\n\n' ]];;
        *) return 1;;
    esac
}

sample_oracle() {
    local hash
    hash=$(printf '%s\n' p0-prometheus-self-scrape-v1 "$prom_image" "$selector" "$@" | sha256sum) || return 1
    printf '%s-%s-%s\n' "$1" "$2" "${hash%% *}"
}

guest_boot() {
    local raw
    IFS= read -r raw < /proc/sys/kernel/random/boot_id || return 1
    printf '%s\n' "${raw//-/}"
}

qualify() {
    local phase=${1-} held=${2-} at source_boot attempt rc oracle bootid prom edge result
    local sample_value scrape_time deadline
    case $phase in
        fresh) [[ $# == 1 ]] || return 1;;
        reboot|restored)
            [[ $# == 2 && $held =~ $oracle_pattern ]] || return 1
            at=${BASH_REMATCH[1]}; source_boot=${BASH_REMATCH[2]};;
        *) return 1;;
    esac
    bootid=$(guest_boot) || return 1
    [[ $bootid =~ ^$boot_pattern$ && $bootid != "${source_boot-}" ]] || return 1
    prom=$(endpoint prometheus prometheus-web) && edge=$(endpoint caddy identity-web) || return 1
    local prom_ip=${prom##* } edge_ip=${edge##* }
    if [[ $phase == fresh ]]; then
        source_boot=$bootid
        deadline=$((SECONDS + 45))
        for ((attempt=0; attempt<45; attempt++)); do
            at=$(date +%s) && [[ $at =~ ^$epoch$ ]] || return 1
            if read_sample "$at"; then break; else rc=$?; fi
            # Retry only an acknowledged empty vector while the first natural scrape indexes.
            [[ $rc == 3 && $attempt -lt 44 && $SECONDS -lt $deadline ]] && sleep 1 || return 1
        done
    else
        # A recovery boot must not swap in a newly scraped sample or an invented source oracle.
        read_sample "$at" || return 1
    fi
    oracle=$(sample_oracle "$at" "$source_boot" "$sample_value" "$scrape_time") && [[ $oracle =~ $oracle_pattern ]] || return 1
    [[ $phase == fresh || $oracle == "$held" ]] || return 1

    result=$(native_http "$query$encoded&time=1" | parse_native) && [[ $result == "$empty" ]] || return 1
    edge_http "$query$encoded&time=$at" "$host" | parse_denial anonymous || return 1
    edge_http "$query$encoded&time=$at" "$wrong_host" | parse_denial foreign || return 1
    [[ $(endpoint prometheus prometheus-web) == "$prom" && $(endpoint caddy identity-web) == "$edge" ]] || return 1
    # Only this projection may cross the guest boundary; no sample, responses, or auth state.
    printf 'P0-OBSERVABILITY prometheus-historical-samples partial %s %s %s\n' "$phase" "$oracle" "$bootid"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    exec 2>/dev/null
    set -euo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    unset CONTAINER_HOST CONTAINER_CONNECTION SSL_CERT_DIR SSL_CERT_FILE
    [[ $EUID == 0 && -r $ca ]] || exit 1
    for selected in prometheus caddy auth-gateway; do
        grep -Fxq "p0v3-vm-$selected.service" /usr/share/p0/services.list || exit 1
    done
    qualify "$@" || exit 1
fi
