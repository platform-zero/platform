#!/bin/bash
# Test-only reader: no service control, seed writes, or native job output.
set +ax
set -euo pipefail
export LC_ALL=C
site=/var/lib/p0 bundle=/usr/share/p0
prepare=p0-site-prepare.service appliance=p0-appliance.service
prefix=P0-COMMISSION
unit_pattern='^p0v3-vm-[a-z][a-z0-9-]{0,39}\.service$'
name_pattern='^[a-z][a-z0-9.-]{0,79}$'
declare -a units=()
declare -A selected=() initializer=() source=() purpose=() consumers=() owner=() mode=()
declare -A load=() active=() sub=() result=() code=() status=() pending=() job=()

has() { [[ -e $1 || -L $1 ]]; }
plain_file() { [[ ! -L $1 && -f $1 && -s $1 && $(stat -c '%h' -- "$1") == 1 ]]; }
file_is() { plain_file "$1" && [[ $(stat -c '%u:%g:%a' -- "$1") == "$2" ]]; }
dir_is() { [[ ! -L $1 && -d $1 && $(stat -c '%u:%g:%a' -- "$1") == "$2" ]]; }
final() { printf '%s final %s %s %s\n' "$prefix" "$phase" "$1" "$2"; }
check() { printf '%s check %s %s\n' "$prefix" "$1" "$2"; }

load_plan() {
    local unit id name p readers src kind refs reader permissions
    while IFS= read -r unit; do
        [[ $unit =~ $unit_pattern && ! ${selected[$unit]+yes} ]] || return 1
        units+=("$unit"); selected[$unit]=yes
    done < "$bundle/services.list" || return 1
    while IFS=$'\t' read -r unit id; do
        [[ $unit =~ ^p0v3-vm-[a-z][a-z0-9-]{0,39}$ && $id =~ ^[a-f0-9]{64}$ &&
           ${selected[$unit.service]+yes} && ! ${initializer[$unit.service]+yes} ]] || return 1
        initializer[$unit.service]=$id
    done < "$bundle/initializers.tsv" || return 1
    while IFS=$'\t' read -r name _ p readers src; do
        [[ $name =~ $name_pattern && ! ${source[$name]+yes} && $p =~ ^(RUNTIME|BOOTSTRAP)$ &&
           $src =~ ^(site|release|fresh-env|site-pki|site-render)$ && -n $readers ]] || return 1
        source[$name]=$src; purpose[$name]=$p; consumers[$name]=$readers
        case $src in
            release) owner[$name]=0:0; mode[$name]=444;;
            fresh-env) owner[$name]=0:0; mode[$name]=400;;
        esac
    done < "$bundle/inputs.tsv" || return 1
    while IFS=$'\t' read -r kind name refs reader p; do
        [[ $kind == output ]] || continue
        [[ $name =~ $name_pattern && ${source[$name]-} == site-pki && ${purpose[$name]} == "$p" &&
           $reader =~ ^[0-9]+:[0-9]+$ && ! ${owner[$name]+yes} ]] || return 1
        owner[$name]=$reader; mode[$name]=444
        if [[ $refs == key:* || $reader != 0:0 ]]; then mode[$name]=400; fi
    done < "$bundle/site-pki.tsv" || return 1
    while IFS=$'\t' read -r name reader permissions p; do
        [[ $name =~ $name_pattern && ${source[$name]-} == site-render && ${purpose[$name]} == "$p" &&
           $reader =~ ^[0-9]+:[0-9]+$ && $permissions =~ ^0(400|440)$ && ! ${owner[$name]+yes} ]] || return 1
        owner[$name]=$reader; mode[$name]=${permissions#0}
    done < "$bundle/site-render.tsv" || return 1
    for name in "${!source[@]}"; do
        [[ ${source[$name]} == site || ${owner[$name]+yes} ]] || return 1
    done
}

snapshot() {
    local text line key value unit='' loaded=- state=- detail=- res=- exit_code=- exit_status=-
    load=(); active=(); sub=(); result=(); code=(); status=(); pending=()
    text=$(timeout 15s systemctl show --all --no-pager -p Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus \
        "$prepare" "$appliance" "${units[@]}") || return 1
    while IFS= read -r line; do
        key=${line%%=*}; value=${line#*=}
        # Only enumerations and integers; never project unrecognized fields.
        [[ $key == Id || $value =~ ^[a-z0-9-]{1,32}$ ]] || value=-
        case $key in
            Id) unit=$value;; LoadState) loaded=$value;; ActiveState) state=$value;; SubState) detail=$value;;
            Result) res=$value;; ExecMainCode) exit_code=$value;; ExecMainStatus) exit_status=$value;;
            '')
                if [[ $unit == "$prepare" || $unit == "$appliance" || $unit =~ $unit_pattern ]]; then
                    load[$unit]=$loaded; active[$unit]=$state; sub[$unit]=$detail; result[$unit]=$res
                    code[$unit]=$exit_code; status[$unit]=$exit_status
                fi
                unit='' loaded=- state=- detail=- res=- exit_code=- exit_status=-;;
        esac
    done <<< "$text"$'\n'
    text=$(timeout 15s systemctl list-jobs --no-pager --no-legend --plain) || return 1
    while read -r _ unit key value _; do
        if [[ $unit == "$prepare" || $unit == "$appliance" || $unit =~ $unit_pattern ]]; then
            [[ $key =~ ^[a-z-]{1,20}$ && $value =~ ^[a-z-]{1,20}$ ]] || continue
            pending[$unit]=$key:$value
        fi
    done <<< "$text"
}

job_results() {
    local unit res
    job=()
    # PID 1's structured job outcomes, not application MESSAGE or journal text.
    while read -r unit res; do
        job[$unit]=$res
    done < <(timeout 15s journalctl -q -b --no-pager -o json --output-fields=UNIT,JOB_RESULT \
        _PID=1 JOB_TYPE=start | awk '
        match($0, /"UNIT"[[:space:]]*:[[:space:]]*"(p0v3-vm-[a-z0-9-]+|p0-site-prepare|p0-appliance)\.service"/) {
            unit=substr($0,RSTART,RLENGTH); sub(/^[^:]+:[[:space:]]*"/, "", unit); sub(/"$/, "", unit)
            if (match($0, /"JOB_RESULT"[[:space:]]*:[[:space:]]*"[a-z-]+"/)) {
                result=substr($0,RSTART,RLENGTH); sub(/^[^:]+:[[:space:]]*"/, "", result); sub(/"$/, "", result)
                print unit, result
            }
        }')
}

receipt_valid() {
    local unit=$1 suffix path id=${initializer[$1]-}
    [[ -n $id ]] && dir_is "$site/initializers" 0:0:700 &&
        file_is "$site/initializers/plan.tsv" 0:0:400 &&
        cmp -s -- "$site/initializers/plan.tsv" "$bundle/initializers.tsv" || return 1
    for suffix in started completed; do
        path=$site/initializers/${unit%.service}.$suffix
        file_is "$path" 0:0:600 && cmp -s -- "$path" <(printf '%s\n' "$id") || return 1
    done
}

unit_class() {
    local unit=$1 state=${active[$1]--} detail=${sub[$1]--} res=${result[$1]--}
    local outcome=${job[$1]--}
    if [[ ${load[$unit]--} != loaded ]]; then echo unavailable
    elif [[ $state == failed ]]; then echo failed
    elif [[ ${pending[$unit]+yes} || $state =~ ^(activating|deactivating|reloading|refreshing)$ ]]; then echo pending
    elif [[ $outcome == dependency && $state != active ]]; then echo blocked
    elif [[ $outcome =~ ^(failed|timeout|assert|unsupported|invalid)$ && $state != active ]]; then echo failed
    elif [[ ${initializer[$unit]+yes} ]]; then
        if [[ $state == active && $detail == exited && $res == success &&
              ${code[$unit]--}:${status[$unit]--} == 1:0 ]] && receipt_valid "$unit"; then echo completed
        elif [[ $state == inactive && $res == exec-condition && $phase =~ ^(reboot|report|restored)$ ]] &&
                receipt_valid "$unit"; then echo prior-completion
        elif has "$site/initializers/${unit%.service}.started" || has "$site/initializers/${unit%.service}.completed"; then echo incomplete
        else echo not-run; fi
    elif [[ $state == active && $res == success ]]; then
        if [[ $unit == "$prepare" || $unit == "$appliance" ]]; then
            if [[ $detail == exited && ${code[$unit]--}:${status[$unit]--} == 1:0 ]]; then echo ready; else echo inactive; fi
        elif [[ $detail == running ]]; then echo ready
        else echo inactive; fi
    else echo inactive; fi
}

report_units() {
    local unit class want=completed
    units_ok=yes
    initializers_ok=yes
    if [[ $phase == reboot || $phase == restored ]]; then want=prior-completion; fi
    # Retain the existing double control rows and their exact host duplicate rules.
    for unit in "$prepare" "$appliance" "${units[@]}" "$prepare" "$appliance"; do
        class=$(unit_class "$unit")
        printf '%s unit %s %s %s %s %s %s %s %s %s %s\n' "$prefix" "$unit" "$class" \
            "${load[$unit]--}" "${active[$unit]--}" "${sub[$unit]--}" "${result[$unit]--}" \
            "${code[$unit]--}" "${status[$unit]--}" "${pending[$unit]--}" "${job[$unit]--}"
        case $class in ready|completed|prior-completion) ;; *) units_ok=no;; esac
        if [[ ${initializer[$unit]+yes} && $class != "$want" ]]; then initializers_ok=no; fi
        if [[ $class == failed || $class == incomplete ]]; then
            # Classify inside the guest. Raw diagnostics may contain DSNs, native tokens
            # or even rendered commands; never forward log lines to the host.
            journalctl -b -n 300 -q --no-pager -o cat "_SYSTEMD_UNIT=$unit" + "CONTAINER_NAME=${unit%.service}" | awk -v unit="$unit" '
                {msg=tolower($0)}
                # Record source locations, not source lines, traceback values, stderr or DSNs.
                match(msg, /file "\/run\/secrets\/(erp-native-site-install|schema|mastodon-redis-bridge|erp-redis-bridge)\.py", line [0-9]+/) {
                    loc=substr(msg,RSTART,RLENGTH); sub(/^.*\/secrets\//,"",loc); sub(/\.py", line /,":",loc); locations[loc]=1
                }
                msg ~ /certificate_verify_failed|certificate verify failed/ {f["tls"]=1}
                msg ~ /permission denied|operation not permitted|accessdenied/ {f["permission"]=1}
                msg ~ /authentication failed|password authentication|invalid credentials|access denied for user/ {f["authentication"]=1}
                msg ~ /read.only file system|read.only filesystem/ {f["readonly"]=1}
                msg ~ /not found|no such file|does not exist/ {f["absent"]=1}
                msg ~ /already exists|pre.existing/ {f["collision"]=1}
                msg ~ /x509|certificate verify|unknown ca|ssl error|tls handshake/ {f["tls"]=1}
                msg ~ /no route to host|connection refused|connection reset|could not connect/ {f["connection"]=1}
                msg ~ /name resolution|no such host|unknownhost|enotfound|could not translate host/ {f["dns"]=1}
                msg ~ /timeout|timed out/ {f["timeout"]=1}
                msg ~ /out.of.memory|oom.killed|cannot allocate memory/ {f["memory"]=1}
                msg ~ /invalid (value|option|config)|unknown (flag|option|field)|parsing|validation error|syntax error/ {f["configuration"]=1}
                msg ~ /not initialized|uninitialized|not bootstrapped/ {f["uninitialized"]=1}
                msg ~ /perf_event_open/ {f["perf-event"]=1}
                msg ~ /io_uring|io_setup|asynchronous i\/o|aio-max-nr/ {f["async-io"]=1}
                msg ~ /sched_setaffinity|unable to pin|invalid cpu set/ {f["cpu-affinity"]=1}
                msg ~ /rpk\.yaml|error loading.*rpk config/ {f["rpk-config"]=1}
                msg ~ /oomkilled|cannot fit|std::bad_alloc/ {f["memory"]=1}
                msg ~ /noauth|wrongpass|noperm|redis::commanderror|denied.*redis key/ {f["cache-access"]=1}
                msg ~ /sqlstate|activerecord::|pymysql\.err|programmingerror|operationalerror/ {f["database"]=1}
                msg ~ /does not own|must be owner|insufficientprivilege|insufficient privilege/ {f["privilege"]=1}
                msg ~ /invalid option|unrecognized option|unrecognised option|no such option/ {f["configuration"]=1}
                msg ~ /exec format error|executable file not found|exec: permission denied|exec.*operation not permitted/ {f["executable"]=1}
                msg ~ /uncertain|refusing replay|incomplete original/ {f["uncertain"]=1}
                END {for (reason in f) print "P0-COMMISSION reason", unit, reason; for (loc in locations) print "P0-COMMISSION trace", unit, loc}
            '
        fi
    done
}

retired() {
    local id
    local -a ids
    IFS=, read -ra ids <<< "${consumers[$1]}"
    (( ${#ids[@]} )) || return 1
    for id in "${ids[@]}"; do
        [[ $id =~ ^[a-z][a-z0-9-]{0,39}$ ]] && receipt_valid "p0v3-vm-$id.service" || return 1
    done
}

# Real, read-only protocol probes, using the commissioned selected service's own role/CA.
verify_owner() {
    local hex variant subid image
    hex=$(od -An -tx1 -v -N16 "$site/site-render/slots/site-owner-sub" | tr -d '[:space:]') || return 1
    [[ $hex =~ ^[a-f0-9]{32}$ ]] || return 1
    variant=$(( (16#${hex:16:1} & 3) | 8 )); printf -v subid '%s-%s-4%s-%x%s-%s' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
    image=$(podman inspect --format '{{.Image}}' p0v3-vm-postgres) || return 1
    # The protected env-file stays in the VM. Only disposable, public query parameters on argv.
    # shellcheck disable=SC2016
    timeout 30 podman run --rm -i --pull=never --user 999:999 --read-only --cap-drop=all --security-opt=no-new-privileges \
        --network=p0v3-vm-net-keycloak-data --env-file "$site/inputs/identity-runtime.env" \
        -v "$site/inputs/postgres-ca.pem:/run/secrets/pgca.pem:ro" --entrypoint=/bin/sh "$image" -ec '
            export PGSSLMODE=verify-full PGSSLROOTCERT=/run/secrets/pgca.pem PGPASSWORD="$KC_DB_PASSWORD"
            exec psql -XqAt -h postgres -U "$KC_DB_USERNAME" -d keycloak -v owner_sub="$1" -v owner_login=labowner -v owner_email=labowner@p0.invalid
        ' probe "$subid" < "$CREDENTIALS_DIRECTORY/p0-keycloak-readback" >/dev/null 2>&1
}
# The optional session header/body stays in bash and the TLS client's stdin, never its argv.
edge_get() {
    local host=$1 ca=$2 path=$3 header=${4-} body=${5-} ip method=GET
    if (( $# == 5 )); then method=POST; fi
    ip=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-web"}}{{.IPAddress}}{{end}}' p0v3-vm-caddy) || return 1
    [[ $ip =~ ^[0-9.]+$ ]] || return 1
    { printf '%s %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n' "$method" "$path" "$host"
      if [[ -n $header ]]; then printf '%s\r\n' "$header"; fi
      if [[ $method == POST ]]; then printf 'Origin: https://%s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %s\r\n' "$host" "${#body}"; fi
      printf '\r\n%s' "$body"; } |
        timeout 12 openssl s_client -quiet -ignore_unexpected_eof -connect "$ip:443" -servername "$host" -verify_hostname "$host" \
        -verify_return_error -CAfile "$ca" 2>/dev/null
}
verify_issuer() {
    local reply
    reply=$(edge_get auth.p0.home.arpa "$site/inputs/identity-ca.pem" /realms/p0v3/.well-known/openid-configuration) || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 200 && $reply == *'"issuer":"https://auth.p0.home.arpa/realms/p0v3"'* ]]
}
wiki_serving() {
    local ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt reply binding endpoint body
    # The v3 overlay replaces the v2 setup module and its health route.
    # Select from the release, never from a failed HTTP response.
    binding=$(awk -F '\t' '$1=="wikijs-no-setup.js" || $1=="wikijs-v3-index.ts" {print}' "$1") || return 1
    case $binding in
        $'wikijs-no-setup.js\twikijs\tRUNTIME\twikijs\trelease') endpoint=/healthz; body='{"ok":true}';;
        $'wikijs-v3-index.ts\twikijs\tRUNTIME\twikijs,wikijs-init\trelease') endpoint=/_ready; body='{"status":"ready"}';;
        *) return 1;;
    esac
    reply=$(edge_get wiki.p0.home.arpa "$ca" "$endpoint") || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 200[[:space:]] && ${reply#*$'\r\n\r\n'} == "$body" ]] || return 1
    reply=$(edge_get wiki.p0.home.arpa "$ca" /finalize) || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 403[[:space:]] ]]
}
bookstack_edges() {
    local ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt reply token
    [[ -s $ca ]] || return 1
    if [[ $1 == denied ]]; then
        reply=$(edge_get api.bookstack.p0.home.arpa "$ca" '/api/books?count=1') || return 1
        [[ $reply =~ ^HTTP/1\.[01]\ 403 ]] || return 1
        reply=$(edge_get qbittorrent-native.p0.home.arpa "$ca" /api/v2/app/version) || return 1
        [[ $reply =~ ^HTTP/1\.[01]\ 401 ]]
    else
        token=$(od -An -v -tx1 "$site/site-render/slots/bookstack-internal" | tr -d '[:space:]') || return 1
        [[ $token =~ ^[0-9a-f]{64}$ ]] || return 1
        reply=$(edge_get api.bookstack.p0.home.arpa "$ca" '/api/books?count=1' "X-Internal-Token: $token") || return 1
        [[ $reply =~ ^HTTP/1\.[01]\ 200 && $reply == *'"data":['* && $reply == *'"total":'* ]]
    fi
}
# Public policy is the private issuer, not a hostname guessed from a redirect. No login or code redemption.
verify_portal_login_redirect() {
    local ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    local response line location='' query
    response=$(edge_get portal.p0.home.arpa "$ca" /) || return 1
    [[ $response =~ ^HTTP/1\.[01]\ 302[[:space:]] ]] || return 1
    while IFS= read -r line; do
        line=${line%$'\r'}; [[ -n $line ]] || break
        if [[ ${line,,} == 'location: '* ]]; then
            [[ -z $location ]] || return 1; location=${line#*: }
        fi
    done <<< "$response"
    [[ $location == 'https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'* && $location != *'#'* ]] || return 1
    query="&${location#*\?}&"
    [[ $query == *'&client_id=p0v3-edge&'* && $query == *'&response_type=code&'* &&
       $query == *'&code_challenge_method=S256&'* && $query =~ \&code_challenge=[A-Za-z0-9_-]{43}\& ]]
}
verify_qbt() {
    local ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt host=qbittorrent-native.p0.home.arpa
    local login=labowner secret auth reply sid header re='[Ss][Ee][Tt]-[Cc]ookie: QBT_SID_8080=([a-zA-Z0-9+/]{32});' ok=no
    secret=$(od -An -v -tx1 "$site/site-render/slots/qbt-native" | tr -d '[:space:]') || return 1
    [[ $secret =~ ^[0-9a-f]{64}$ ]] || return 1
    auth="Authorization: Basic $(printf '%s:%s' "$login" "$secret" | base64 -w0)"
    # Edge authentication alone must not create a qBittorrent session.
    reply=$(edge_get "$host" "$ca" /api/v2/app/version "$auth") || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 403 ]] || return 1
    reply=$(edge_get "$host" "$ca" /api/v2/auth/login "$auth" "username=$login&password=$secret") || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 204 && $reply =~ $re ]] || return 1; sid=${BASH_REMATCH[1]}
    printf -v header '%s\r\nCookie: QBT_SID_8080=%s' "$auth" "$sid"
    if reply=$(edge_get "$host" "$ca" /api/v2/app/version "$header") && [[ $reply =~ ^HTTP/1\.[01]\ 200 &&
            ${reply#*$'\r\n\r\n'} =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then ok=yes; fi
    # Invalidate the disposable authenticated session; never expose the cookie.
    reply=$(edge_get "$host" "$ca" /api/v2/auth/logout "$header" '') || return 1
    [[ $ok == yes && $reply =~ ^HTTP/1\.[01]\ 200 ]] || return 1
    reply=$(edge_get "$host" "$ca" /api/v2/app/version "$header") || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 403 ]]
}
verify_erp() {
    # Test the real Nginx -> Frappe route, not the static healthz. The private upstream cert is for `erp`.
    local ip reply pong='^\{[[:space:]]*"message"[[:space:]]*:[[:space:]]*"pong"[[:space:]]*\}$'
    ip=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-erp-web"}}{{.IPAddress}}{{end}}' p0v3-vm-erp) || return 1
    [[ $ip =~ ^[0-9.]+$ ]] || return 1
    reply=$(printf 'GET /api/method/ping HTTP/1.0\r\nHost: erp.p0.home.arpa\r\nConnection: close\r\n\r\n' |
        timeout 12 openssl s_client -quiet -ignore_unexpected_eof -connect "$ip:8443" -servername erp -verify_hostname erp \
          -verify_return_error -CAfile "$site/inputs/erp-ca.pem" 2>/dev/null) || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 200 && ${reply#*$'\r\n\r\n'} =~ $pong ]] || return 1
    # Read-only native SQL from the serving backend, using its normal protected site config.
    # No retired login is retried; no SQL, grants, credentials or exception text leave the probe.
    timeout 20 podman exec -i p0v3-vm-backend /home/frappe/frappe-bench/env/bin/python - >/dev/null 2>&1 <<'PY'
import os, frappe
os.chdir('/home/frappe/frappe-bench/sites')
frappe.init(site='erp.private.invalid', sites_path=os.getcwd()); frappe.connect()
try:
    assert frappe.db.sql('SELECT CURRENT_USER(), DATABASE()')[0] == ('p0_erp@%', 'p0_erp')
    assert frappe.db.sql("SHOW SESSION STATUS LIKE 'Ssl_cipher'")[0][1]
    rows = sorted(r[0] for r in frappe.db.sql('SHOW GRANTS'))
    assert len(rows) == 2 and rows[0].startswith('GRANT SELECT, INSERT, UPDATE, DELETE ON `p0_erp`.* TO ') and rows[1].startswith('GRANT USAGE ON *.* TO ')
    assert not any('WITH GRANT OPTION' in r for r in rows)
finally:
    frappe.destroy()
PY
}
check_caddy_binary() {
    # A version-only child, no network/volume/secret, with the selected API UID and original image ID.
    # A tagged effective file capability can cause EPERM before Caddy reads any configuration.
    local id state
    id=$(awk -F '\t' '$1=="caddy.oci" {print $2}' "$bundle/images.tsv")
    [[ $id =~ ^[a-f0-9]{64}$ ]] && podman image exists "$id" || return 0
    local -a cmd=(podman run --rm --pull=never --read-only --network=none --user=1000:1000 --cap-drop=all --security-opt=no-new-privileges --entrypoint=/usr/bin/caddy)
    if timeout 15 "${cmd[@]}" "$id" version >/dev/null 2>&1; then state=without-filecap
    elif timeout 15 "${cmd[@]}" --cap-add=NET_BIND_SERVICE "$id" version >/dev/null 2>&1; then state=requires-filecap
    else state=unresolved; fi
    printf '%s executable caddy %s\n' "$prefix" "$state"
}
# Boot-relative monotonic milliseconds, never native logs. Zero means not reached.
report_valkey_start() {
    local u=p0v3-vm-valkey.service prep main ready line
    prep=$(systemctl show -p ActiveEnterTimestampMonotonic --value p0-site-prepare.service) || return 0
    main=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$u") || return 0
    ready=$(systemctl show -p ActiveEnterTimestampMonotonic --value "$u") || return 0
    if [[ $prep =~ ^[0-9]{1,16}$ && $main =~ ^[0-9]{1,16}$ && $ready =~ ^[0-9]{1,16}$ ]]; then
        printf '%s valkey clocks-ms %d %d %d\n' "$prefix" "$((prep/1000))" "$((main/1000))" "$((ready/1000))"
    fi
    # Query the exact public marker only; do not allow arbitrary journal text on the UART.
    line=$(timeout 5 journalctl -q -b -u "$u" --no-pager -o cat -n 1 --grep='^p0 valkey first-probe (deadline-before-entry|deadline-after-entry|native-probe-rejected|engine-or-exec-error) [0-9]{1,6}s$') || return 0
    if [[ $line =~ ^p0\ valkey\ first-probe\ (deadline-before-entry|deadline-after-entry|native-probe-rejected|engine-or-exec-error)\ ([0-9]{1,6})s$ ]]; then
        printf '%s valkey first-probe %s %s\n' "$prefix" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    fi
}

# The scoped health user may PING, not read a key; an anonymous PING must not work.
# No state creation (also safe on RESTORE), password arguments, or native replies on the UART.
verify_valkey_acl() {
    # shellcheck disable=SC2016 # expand the credential only inside the selected container
    timeout -k 1 20 podman --remote=false exec p0v3-vm-valkey /bin/sh -ec '
        unset REDISCLI_AUTH VALKEYCLI_AUTH
        cli() { valkey-cli -e -h 127.0.0.1 --raw "$@"; }
        rc=0; reply=$(cli PING 2>&1) || rc=$?
        [ "$rc" = 1 ] && [ "$reply" = "NOAUTH Authentication required." ] || exit 1
        export REDISCLI_AUTH="${VALKEY_HEALTH_PASSWORD:?}"
        reply=$(cli --user health PING 2>&1) && [ "$reply" = PONG ] || exit 1
        rc=0; reply=$(cli --user health GET p0-readiness-never-written 2>&1) || rc=$?
        [ "$rc" = 1 ] || exit 1
        case "$reply" in *"
"*) exit 1;; "NOPERM "*) ;; *) exit 1;; esac
    ' >/dev/null 2>&1
}

native_record() {
    if [[ $2 != verified ]]; then native_complete=no; fi
    printf '%s native %s %s\n' "$prefix" "$1" "$2"
}

report_native() {
    local state
    auth_ok=yes
    native_complete=yes
    if [[ ${selected[p0v3-vm-valkey.service]+yes} ]]; then
        if [[ $valkey_pending == yes ]]; then report_valkey_start; fi
        state=not-ready
        if [[ ${active[p0v3-vm-valkey.service]-} == active ]]; then
            if verify_valkey_acl; then state=verified; else state=failed; auth_ok=no; fi
        fi
        native_record valkey-acl "$state"
    fi
    if [[ ${active[p0v3-vm-firefly-native-api.service]-} == failed ]]; then check_caddy_binary; fi
    if [[ ${active[p0v3-vm-keycloak.service]-} == active && $require_policy == yes ]]; then
        if verify_owner; then state=verified; else state=failed; auth_ok=no; fi
    else state=not-ready; fi
    native_record owner-db "$state"
    if [[ ${active[p0v3-vm-caddy.service]-} == active && ${active[p0v3-vm-keycloak.service]-} == active ]]; then
        if verify_issuer; then state=verified; else state=failed; auth_ok=no; fi
    else state=not-ready; fi
    native_record issuer-https "$state"
    if [[ ${selected[p0v3-vm-wikijs.service]+yes} ]]; then
        local ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt reply
        state=not-ready
        if [[ ${active[p0v3-vm-wikijs.service]-} == active && ${active[p0v3-vm-caddy.service]-} == active ]]; then
            if wiki_serving "$bundle/inputs.tsv"; then state=verified
            else state=failed; auth_ok=no; fi
        fi
        native_record wiki-serving "$state"
        if reply=$(edge_get qbittorrent-native.p0.home.arpa "$ca" /api/v2/app/version) && [[ $reply =~ ^HTTP/1\.[01]\ 401 ]]; then state=verified
        else state=failed; auth_ok=no; fi
        native_record anonymous-denial "$state"
    fi
    if [[ ${selected[p0v3-vm-bookstack.service]+yes} ]]; then
        if [[ ${active[p0v3-vm-caddy.service]-} == active && ${source[bookstack-api.php]+yes} ]]; then
            if bookstack_edges denied; then state=verified; else state=failed; auth_ok=no; fi
        else state=not-ready; fi
        native_record anonymous-denial "$state"
        if [[ ${active[p0v3-vm-caddy.service]-} == active && ${active[p0v3-vm-bookstack.service]-} == active ]]; then
            if bookstack_edges allowed; then state=verified; else state=failed; auth_ok=no; fi
        else state=not-ready; fi
        native_record bookstack-grant "$state"
    fi
    if [[ ${active[p0v3-vm-caddy.service]-} == active && ${active[p0v3-vm-qbittorrent.service]-} == active ]]; then
        if verify_qbt; then state=verified; else state=failed; auth_ok=no; fi
    else state=not-ready; fi
    native_record qbittorrent-session "$state"
    if [[ ${active[p0v3-vm-erp.service]-} == active && ${active[p0v3-vm-backend.service]-} == active ]]; then
        if verify_erp; then state=verified; else state=failed; auth_ok=no; fi
    else state=not-ready; fi
    native_record erp-serving-cutover "$state"
    if [[ ${selected[p0v3-vm-portal.service]+yes} ]]; then
        if [[ ${active[p0v3-vm-portal.service]-} == active && ${active[p0v3-vm-auth-gateway.service]-} == active ]]; then
            if verify_portal_login_redirect; then state=verified; else state=failed; auth_ok=no; fi
        else state=not-ready; fi
        native_record portal-login-redirect "$state"
    fi
}

report_custody() {
    local state output rc=0
    rss_ok=no
    if [[ ${selected[p0v3-vm-bao.service]+yes} ]]; then
        state=not-ready
        if [[ ${active[p0v3-vm-bao.service]-} == active ]]; then
            output=$(timeout 10 podman exec p0v3-vm-bao /usr/bin/bao status -format=json 2>/dev/null) || rc=$?
            state=unverified
            if (( rc <= 2 )); then
                local is_init='"initialized"[[:space:]]*:[[:space:]]*(true|false)' is_sealed='"sealed"[[:space:]]*:[[:space:]]*(true|false)' init sealed
                if [[ $output =~ $is_init ]]; then init=${BASH_REMATCH[1]}; else init=unknown; fi
                if [[ $output =~ $is_sealed ]]; then sealed=${BASH_REMATCH[1]}; else sealed=unknown; fi
                case $init:$sealed in false:true) state=uninitialized-sealed;; true:true) state=initialized-sealed;; true:false) state=initialized-unsealed;; esac
            fi
        fi
        printf '%s custody openbao %s\n' "$prefix" "$state"
    fi
    if [[ ${selected[p0v3-vm-mastodon-rss-publisher.service]+yes} ]]; then
        state=unverified
        if ! has "$site/inputs/mastodon-rss-tokens.json"; then state=no-handoff
        elif receipt_valid p0v3-vm-mastodon-rss-feature.service && receipt_valid p0v3-vm-mastodon-rss-account-bootstrap.service &&
            file_is "$site/inputs/mastodon-rss-tokens.json" 10000:10000:400 &&
            file_is "$site/volumes/mastodon-bootstrap/rss-tokens.json" 991:991:600 &&
            cmp -s -- "$site/inputs/mastodon-rss-tokens.json" "$site/volumes/mastodon-bootstrap/rss-tokens.json" &&
            [[ ${active[p0v3-vm-mastodon-rss-publisher.service]-} == active &&
                $(timeout 5 podman inspect --format '{{json .Config.Cmd}}' p0v3-vm-mastodon-rss-publisher) == '["-I","/usr/local/libexec/p0-rss/publisher.py","serve-disabled"]' ]]; then state=native-disabled; fi
        if [[ $state == native-disabled ]]; then rss_ok=yes; fi
        printf '%s custody rss %s\n' "$prefix" "$state"
    fi
}

report_files() {
    local name path src state metadata
    files_ok=yes
    if dir_is "$site/inputs" 0:0:700; then check inputs-directory ok
    else check inputs-directory unsafe; files_ok=no; fi
    for name in $(printf '%s\n' "${!source[@]}" | sort); do
        src=${source[$name]}; path=$site/inputs/$name
        if [[ $src == release ]]; then path=$bundle/release-inputs/$name; fi
        if [[ $src != release && ( -L $site/inputs || ! -d $site/inputs ) ]]; then state=unsafe
        elif ! has "$path"; then
            if [[ $src != release && ${purpose[$name]} == BOOTSTRAP ]] && retired "$name"; then state=retired
            else state=missing; fi
        elif ! plain_file "$path"; then state=unsafe
        else
            metadata=$(stat -c '%u:%g:%a' -- "$path")
            if [[ ${owner[$name]+yes} ]]; then
                if [[ $metadata == "${owner[$name]}:${mode[$name]}" ]]; then state=ok; else state=unsafe; fi
            elif [[ $name == mastodon-rss-tokens.json ]]; then
                if [[ $metadata == 10000:10000:400 ]]; then state=ok; else state=unsafe; fi
            # External bindings do not carry reader metadata in inputs.tsv.
            # Require a private mode, without guessing their numeric reader.
            elif [[ $metadata =~ ^[0-9]+:[0-9]+:(400|440|600)$ ]]; then state=ok
            else state=unsafe; fi
        fi
        printf '%s file %s %s %s\n' "$prefix" "$name" "$src" "$state"
        case $state in ok|retired) ;; *) files_ok=no;; esac
    done
}

commission_ok() {
    local helper=/usr/libexec/p0/site-commission
    local imported=${CREDENTIALS_DIRECTORY:-/nonexistent}/p0-commission-v1
    case $phase in
        unclaimed)
            [[ -x $helper ]] && ! has "$imported" && ! has "$site/commission.policy" &&
                ! has "$site/inputs/.commission.sha256" && ! has "$site/site-id" && ! has "$site/initializers" ;;
        commissioned|reboot|report|restored|standalone)
            if [[ $phase == commissioned ]]; then
                [[ -f $imported ]] && file_is "$site/commission.policy" 0:0:400 &&
                    cmp -s -- "$imported" "$site/commission.policy" || return 1
            else
                ! has "$imported" || return 1
            fi
            if [[ $phase != commissioned && $require_policy == no ]] && ! has "$site/commission.policy" &&
                    ! has "$site/inputs/.commission.sha256"; then return 0; fi
            file_is "$site/commission.policy" 0:0:400 && file_is "$site/inputs/.commission.sha256" 0:0:400 &&
                "$helper" verify "$site" >/dev/null &&
                "$helper" value "$site" owner-login | cmp -s - <(printf %s labowner) &&
                "$helper" value "$site" owner-email | cmp -s - <(printf %s labowner@p0.invalid) &&
                "$helper" value "$site" qbt-legal | cmp -s - <(printf %s true) || return 1
            if [[ ${source[fixture-terms.md]+yes} ]]; then
                plain_file "$site/inputs/fixture-terms.md" &&
                    "$helper" value "$site" planka-terms | cmp -s - "$site/inputs/fixture-terms.md" || return 1
            fi ;;
    esac
}

manual_kopia_ok() {
    file_is "$bundle/tasks/kopia.json" 0:0:644 && file_is /usr/libexec/p0/kopia-task 0:0:755 &&
        [[ ! ${selected[p0v3-vm-kopia.service]+yes} ]] &&
        [[ $(timeout 10s systemctl show --value -p LoadState p0v3-vm-kopia.service) == not-found ]] &&
        dir_is "$site/volumes" 0:0:700 && dir_is "$site/volumes/kopia-repository" 10000:10000:700 &&
        dir_is "$site/kopia-staging" 0:0:700
}

observe_history() {
    [[ -n ${CREDENTIALS_DIRECTORY-} ]] || return 1
    local script=$CREDENTIALS_DIRECTORY/p0-observability held_file=$CREDENTIALS_DIRECTORY/p0-observability-held
    local -a words
    local stage held row
    local oracle='[1-9][0-9]{9}-[a-f0-9]{32}-[a-f0-9]{64}'
    [[ -r $script ]] || return 1
    case $phase in
        commissioned) ! has "$held_file" || return 1; stage=fresh; words=(fresh);;
        reboot|restored)
            stage=$phase
            # A canonical public commitment plus exactly one LF (109 bytes).
            [[ -r $held_file ]] || return 1
            if IFS= read -r -d '' -n 110 held < "$held_file"; then return 1; fi
            [[ $held == *$'\n' ]] || return 1
            held=${held%$'\n'}
            [[ $held =~ ^$oracle$ ]] || return 1
            words=("$stage" "$held");;
        *) return 1;;
    esac
    row=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout -k 2 105 /bin/bash "$script" "${words[@]}" 2>/dev/null) || return 1
    [[ $row =~ ^P0-OBSERVABILITY\ prometheus-historical-samples\ partial\ $stage\ ($oracle)\ [a-f0-9]{32}$ &&
       ( $stage == fresh || ${BASH_REMATCH[1]} == "$held" ) ]] || return 1
    printf '%s\n' "$row"
}

finish_ready() {
    if [[ $auth_ok != yes ]]; then final rejected native-check-failed
    elif [[ -n $history ]] &&
        ! { [[ $history == prometheus-history && $expected =~ ^(118|111|115|135)$ && $require_policy == yes &&
               $native_complete == yes && $initializers_ok == yes && $rss_ok == yes ]] && observe_history; }; then
        final rejected prometheus-history-failed
    else final ready native-systemd; fi
}

main() {
    # The observer's stderr could contain command errors with site data; all
    # diagnostics are explicitly emitted as structured stdout records instead.
    exec 2>/dev/null
    if [[ ${P0_OBSERVER_UART-} == 1 ]]; then
        # Only the disposable test unit selects COM2. Keep the guest's boot and
        # shutdown console on COM1; do not fall back there if COM2 is missing.
        [[ -c /dev/ttyS1 && ! -L /dev/ttyS1 ]] || return 1
        stty -F /dev/ttyS1 115200 raw -echo clocal -crtscts
        exec > /dev/ttyS1
    fi
    phase=$1; local seconds=$2 expected=$3 history=${5-}
    require_policy=$4
    trap 'final rejected observer-error' ERR
    local disk uuid opts quiet=0 expired=no policy=no kopia=no identity=no
    local deadline=$((SECONDS + seconds)) next_progress=$SECONDS u
    local -A seen_failure=()
    local valkey_pending=yes
    if ! disk=$(findmnt -nro SOURCE --mountpoint "$site") || [[ ! -b $disk ]] ||
            [[ $(blkid -s LABEL -o value "$disk") != P0SITE || $(findmnt -nro FSTYPE --mountpoint "$site") != ext4 ]] ||
            ! opts=$(findmnt -nro OPTIONS --mountpoint "$site") || [[ ,$opts, != *,rw,* || ,$opts, != *,nodev,* || ,$opts, != *,nosuid,* ]] ||
            ! uuid=$(blkid -s UUID -o value "$disk") || [[ ! $uuid =~ ^[a-f0-9-]{36}$ ]]; then
        final rejected mount-error; return
    fi
    printf '%s mount ok %s\n' "$prefix" "$uuid"
    if ! load_plan; then final rejected manifest-error; return; fi
    printf '%s selected %s %s %s\n' "$prefix" "${#units[@]}" "${#initializer[@]}" "${#source[@]}"
    while :; do
        if snapshot && (( ${#pending[@]} == 0 )) &&
                [[ ${active[$prepare]--} != activating && ${active[$appliance]--} != activating ]]; then
            # Two samples avoid racing between list-jobs and a unit's last state transition.
            ((quiet+=1)); if (( quiet >= 2 )); then break; fi
        else quiet=0; fi
        # Report terminal states as observed, even if another branch still has a long start job.
        # The final native snapshot, not this notification, decides the witness outcome.
        for u in "$prepare" "${units[@]}"; do
            if [[ ${active[$u]-} == failed && ! ${seen_failure[$u]+yes} ]]; then
                printf '%s observed %s failed\n' "$prefix" "$u"; seen_failure[$u]=yes
            fi
        done
        if [[ $valkey_pending == yes && ${active[$prepare]-} == active &&
              ${active[p0v3-vm-valkey.service]-} =~ ^(active|failed)$ ]]; then
            report_valkey_start; valkey_pending=no
        fi
        if (( SECONDS >= next_progress )); then
            printf '%s progress %s %s %s\n' "$prefix" "${active[$prepare]--}" "${active[$appliance]--}" "${#pending[@]}"
            next_progress=$((SECONDS + 30))
        fi
        if (( SECONDS >= deadline )); then expired=yes; break; fi
        sleep 3
    done
    job_results
    report_units
    if [[ $units_ok == yes ]]; then check units ready; else check units incomplete; fi
    report_native
    report_custody
    report_files
    if commission_ok; then policy=yes; check commissioning ok; else check commissioning invalid; fi
    if file_is "$site/site-id" 0:0:400; then identity=yes; check site-id ok; else check site-id invalid; fi
    if [[ $expected =~ ^(118|111|115|135)$ ]] || has "$bundle/tasks/kopia.json"; then
        if manual_kopia_ok; then kopia=yes; check kopia manual; else check kopia invalid; fi
    else kopia=yes; check kopia not-selected; fi

    if ! dir_is "$site" 0:0:700; then final rejected mount-error
    elif (( ${#units[@]} != expected )); then final rejected selection-mismatch
    elif [[ $expired == yes ]]; then final timeout pending-jobs
    elif [[ $phase == unclaimed ]]; then
        if [[ $policy == yes && ${active[$prepare]--} == failed ]] &&
            timeout 15s journalctl -q -b -u "$prepare" --no-pager -o cat \
                --grep='^p0-commission: site is unclaimed:' | grep '^p0-commission: site is unclaimed:' >/dev/null; then
            final unclaimed site-is-unclaimed
        else final rejected expected-unclaimed; fi
    elif [[ $units_ok == yes && $files_ok == yes && $policy == yes && $kopia == yes && $identity == yes ]]; then
        finish_ready
    else final rejected not-ready; fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
