# Sourced only by the fixed disposable appliance observer, after site/issuer custody checks.
# Use the native Debian shell, openssl and Podman; nothing installed into the appliance.
seafile_observe() {
    local role login field email kind slot hex variant value root chain pin mail_ca mail_ip observed info bytes
    local -a roots=() pins=()
    [[ $seafile_image =~ ^[a-f0-9]{64}$ && $policy_hash =~ ^[a-f0-9]{64}$ && $site_id =~ ^[a-f0-9-]{36}$ ]]
    [[ $(/usr/libexec/p0/site-commission value "$site" seafile-roster) == enrolled &&
       $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]]
    info=$(head -n 1 -- "$site/commission.policy"); [[ $info == P0-COMMISSION-V4 ]]
    root=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    mail_ca=$site/inputs/mail-ca.pem
    for value in "$ca" "$root" "$site/inputs/seafile-ca.pem" "$mail_ca"; do
        [[ -f $value && ! -L $value && $(realpath -e -- "$value") == "$value" &&
           $(stat -c '%h' -- "$value") == 1 && $(stat -c '%s' -- "$value") -le 8192 ]]
        openssl x509 -in "$value" -noout >/dev/null
        roots+=("$(base64 -w0 < "$value")")
    done
    [[ $leaf =~ ^[a-f0-9]{64}$ ]]; pins+=("$leaf")
    mark seafile-tls
    for value in keycloak-auth.p0.home.arpa files.p0.home.arpa; do
        kind=$root; [[ $value != files.p0.home.arpa ]] || kind=$site/inputs/seafile-ca.pem
        chain=$(timeout 8 openssl s_client -connect "$ip:443" -servername "$value" -verify_hostname "$value" \
            -verify_return_error -CAfile "$kind" -no-CApath -no-CAstore </dev/null)
        pin=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum); [[ ${pin%% *} =~ ^[a-f0-9]{64}$ ]]; pins+=("${pin%% *}")
    done
    pin=$(openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum); pin=${pin%% *}; [[ $pin =~ ^[a-f0-9]{64}$ ]]
    if [[ $phase == first-use ]]; then
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"
        chain=$(timeout 8 openssl s_client -connect "$mail_ip:2993" -servername mail -verify_hostname mail \
            -verify_return_error -CAfile "$mail_ca" -no-CApath -no-CAstore </dev/null)
        observed=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum); [[ ${observed%% *} == "$pin" ]]
        public_pins=("$mail_ip")
    fi
    mark seafile-roles
    {
        printf '%s\n' "$site_id" "$policy_hash" "$seafile_image" "${pins[@]}" "$pin" "${roots[@]:0:3}"
        if [[ $phase == first-use ]]; then printf '%s\n' "${roots[3]}"; else sha256sum < "$mail_ca" | cut -d ' ' -f1; fi
        for role in owner reader outsider; do
            field=seafile-$role
            if [[ $role == owner ]]; then login=labowner; email=$login@p0.invalid; value=owner-login
            else login=files$role; email=$login@p0.home.arpa; value=$field; fi
            [[ $(/usr/libexec/p0/site-commission value "$site" "$value") == "$login" ]]
            slot=$site/site-render/slots/$field-sub; [[ $role != owner ]] || slot=$site/site-render/slots/site-owner-sub
            [[ -f $slot && ! -L $slot && $(stat -c '%u:%g:%a:%h:%s' "$slot") == 0:0:400:1:32 ]]
            hex=$(od -An -v -N16 -tx1 -- "$slot" | tr -d '[:space:]'); [[ $hex =~ ^[a-f0-9]{32}$ ]]
            variant=$(( (16#${hex:16:1} & 3) | 8 )); printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
            slot=$site/site-render/slots/$field-native; [[ $role != owner ]] || slot=$site/site-render/slots/seafile-owner-password
            [[ -f $slot && ! -L $slot && $(stat -c '%u:%g:%a:%h:%s' "$slot") == 0:0:400:1:32 ]]
            bytes=$(od -An -v -tx1 -- "$slot" | tr -d '[:space:]'); [[ $bytes =~ ^[a-f0-9]{64}$ ]]
            printf '%s' "$bytes" | sha256sum | cut -d ' ' -f1; unset bytes
            [[ $phase == first-use ]] || continue
            for kind in issuer mailbox native; do
                case $kind in issuer) value=$login;; mailbox) value=$login@p0.home.arpa;; native) value=$email;; esac
                info=$field-$kind
                if [[ $role == owner ]]; then case $kind in issuer) info=keycloak;; mailbox) info=mail;; native) info=seafile;; esac; fi
                /usr/libexec/p0/owner-access "$info" "$private/seafile-item"
                { IFS= read -r observed && IFS= read -r bytes && ! IFS= read -r value_extra && [[ -z $value_extra && $observed == "login=$value" && $bytes =~ ^initial-password=[a-f0-9]{64}$ ]]; } < "$private/seafile-item"
                printf '%s\n' "${bytes#initial-password=}"
                unset bytes; rm -- "$private/seafile-item"
            done
        done
    } > "$private/handoff"
}
