#!/bin/bash
# Source control only. No containers/guest, no consent and no network. Exercise
# the actual policy generator, guest validate(), and both original-time queries.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
cd "$w"; printf 'Public offline check only.\n' > notice
base=(python3 -IB "$repo/image/commission-policy.py" --owner-login labowner --owner-email labowner@p0.invalid --planka-notice notice)
validate(){ # Run the exact guest parser body, without running its root-only enrollment entry.
    (set -eu; export LC_ALL=C; fail(){ exit 1; }; declare -A people
     source <(awk '/^validate\(\) \{/{p=1} p{print} p && /^}/{exit}' "$repo/image/guest/site-commission.sh")
     validate "$1"; [[ $grafana_roster == "$2" ]] || exit 1
     if [[ $# == 3 ]]; then
         [[ $legal == false && ! ${people[grafana-maintainer]+set} && ! ${people[grafana-viewer]+set} ]] || exit 1
         tail -n +"$terms_start" -- "$1" | cmp -s -- "$3" - || exit 1
     fi); }
for n in 1 2 3 4; do
 args=(); [[ $n == 1 ]] || args+=(--private-owner-mail)
 case $n in 3) args+=(--wiki-roster memberone membertwo visitor);; 4) args+=(--seafile-roster reader outsider);; esac
 "${base[@]}" "${args[@]}" "p$n"; grep -Fxq P0-COMMISSION-V$n "p$n"; validate "p$n" off
done
"${base[@]}" --private-owner-mail --grafana-roster metricmaintainer metricviewer g
grep -Fxq qbittorrent=not-accepted g; validate g enrolled
for shape in unknown mixed duplicate; do
 case $shape in unknown) awk 'NR==1{$0="P0-COMMISSION-UNKNOWN"}1' g;; mixed) awk '{print}NR==7{print "wiki-member-a=wrong"}' g;; duplicate) awk 'NR==7{$0="grafana-viewer=metricmaintainer"}1' g;; esac > bad
 ! validate bad enrolled || exit 1
done
if "${base[@]}" --private-owner-mail --seafile-roster reader outsider --grafana-roster editor viewer conflict 2>/dev/null; then exit 1; fi
# Field-shaped text is inert in an ordinary V2 notice. The same text in
# an explicit GRAFANA1 notice is a mixed policy and must be refused.
printf 'grafana-viewer=wrong\n' >> notice
"${base[@]}" --private-owner-mail v2-text
grep -Fxq P0-COMMISSION-V2 v2-text; validate v2-text off notice
if validate v2-text enrolled; then exit 1; fi
{ command cat g; printf 'grafana-viewer=wrong\n'; } > bad
if validate bad enrolled; then exit 1; fi
if "${base[@]}" --private-owner-mail --grafana-roster metricmaintainer metricviewer mixed-text 2>/dev/null; then exit 1; fi
source "$repo/image/tests/qualify-observability.sh"; source "$repo/image/guest/grafana-handoff.sh"
site=$w/model; mkdir "$site"; phase=first-use
# Only container inspection, wall clock, HTTP wire and guest uid projection are doubled.
endpoint(){ [[ $* == 'prometheus prometheus-web' ]]; printf 'true %s 123 10.0.0.7\n' "$prom_image"; }
date(){ printf '%d\n' 1735732820; }
stat(){ if [[ $1 == -c && $2 == '%u:%g:%a:%h' ]]; then printf '0:0:%s\n' "$(command stat -c '%a:%h' "$3")"; else command stat "$@"; fi; }
scrape=1735732795.023
native_http(){ local text; case $1 in
 "$query$encoded&time=1735732800") text='{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"process_start_time_seconds","instance":"prometheus:9090","job":"prometheus"},"value":[1735732800,"1735731900.123"]}]}}';;
 "${query}scalar%28timestamp%28$encoded%29%29&time=1735732800") text='{"status":"success","data":{"resultType":"scalar","result":[1735732800,"'"$scrape"'"]}}';;
 *) return 1;; esac; printf 'HTTP/1.0 200 OK\r\nContent-Length: %s\r\n\r\n%s' "${#text}" "$text"; }
grafana_history > first; [[ $(wc -l < first) == 3 ]]
for phase in reboot restore; do grafana_history | cmp first -; done
scrape=1735732795.024; if (set -e; grafana_history) >/dev/null; then exit 1; fi
cmp first "$site/grafana-history.original"
printf 'Guest policy compatibility, opt-in rejection and original-time readback controls passed.\n'
