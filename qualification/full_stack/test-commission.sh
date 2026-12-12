#!/bin/bash
# Round-trip a compiled disposable bundle; this is not a boot or a journey receipt.
set -euo pipefail
umask 077
repo=$(realpath "$(dirname "$0")/../..")
if [[ ${1:-} != --guest ]]; then
    [[ $# == 1 ]] || { echo 'usage: test-commission.sh COMPILED_FULL_BUNDLE' >&2; exit 2; }
    bundle=$(realpath -e "$1"); grep -Fxq full-stack-sso-roster "$bundle/site-policy.list"
    w=$(mktemp -d /dev/shm/p0-render.XXXXXXXX); trap 'rm -rf -- "$w"' EXIT
    printf 'Disposable browser test site.\n' > "$w/notice"
    args=(--owner-login labowner --owner-email labowner@p0.invalid --private-owner-mail --planka-notice "$w/notice")
    choice=--full-stack-sso; wrong=--full-stack-sso-mail
    if grep -Fxq 'P0_SOGO_PROFILE=shared-site' "$bundle/site-templates/sogo-session.env"; then choice=--full-stack-sso-mail; wrong=--full-stack-sso; fi
    python3 -B "$repo/image/commission-policy.py" "${args[@]}" "$choice" "$w/policy"
    python3 -B "$repo/image/commission-policy.py" "${args[@]}" "$wrong" "$w/wrong-policy"
    if XDG_CONFIG_HOME="$w/missing-decision" python3 -B "$repo/image/commission-policy.py" "${args[@]}" "$choice" "$w/refused" 2>/dev/null; then exit 1; fi
    mkdir "$w/lib"; for fn in site-commission site-render site-vapid; do install -m 755 "$repo/image/guest/$fn.sh" "$w/lib/$fn"; done
    cc -O2 -Wall -Wextra -Werror "$repo/image/guest/site-password.c" -lcrypt -lcrypto -o "$w/lib/site-password"
    fakeroot -- bash "$0" --guest "$bundle" "$w"
    exit
fi
bundle=$2; w=$3; s=$w/site; mkdir -p "$s/inputs"
P=$w/lib/site-commission
if "$P" enroll "$s" "$bundle/site-policy.list" < "$w/wrong-policy" 2>/dev/null; then echo 'wrong commissioning profile admitted' >&2; exit 1; fi
"$P" enroll "$s" "$bundle/site-policy.list" < "$w/policy"
"$P" verify "$s"; [[ $("$P" value "$s" full-stack-sso-roster) == enrolled && $("$P" value "$s" qbt-fixture) == off ]]
expect=enrolled
if grep -Fxq 'P0_SOGO_PROFILE=shared-site' "$bundle/site-templates/sogo-session.env"; then expect=shared; fi
[[ $("$P" value "$s" sogo-sso-roster) == "$expect" && $("$P" value "$s" localmail-roster) == off ]]
"$repo/image/guest/site-pki.sh" "$s" "$bundle" no >/dev/null 2>&1
"$w/lib/site-render" "$s" "$bundle" no
python3 -IB - "$s/inputs" "$bundle" <<'PY'
import ast,json,sys,uuid
from pathlib import Path
site,bundle=map(Path,sys.argv[1:]); read=lambda name:json.loads((site/name).read_text())
users=read('identity-realm.json')['users']; mail=read('mail-users.json'); seed=read('mail-seed.json')
accounts=seed[-1]['arguments']['create']; assert set(accounts)==set(mail) and len(set(mail.values()))==len(mail)
# Check rendered identities, not just distinct names of policy markers.
assert len({uuid.UUID(u['id']) for u in users})==len({u['username'] for u in users})==len({u['email'] for u in users})==len(users)
assert all(not u['emailVerified'] and set(u['requiredActions'])>={'UPDATE_PASSWORD','CONFIGURE_TOTP'} for u in users)
assert len({e['name'] for e in accounts.values()})==len(accounts)
env=dict(line.split('=',1) for line in (site/'sogo-session.env').read_text().splitlines() if line)
shared=env.get('P0_SOGO_PROFILE')=='shared-site'
assert all('emailSend' not in accounts[k]['permissions']['enabledPermissions'] for k in accounts if k not in ({'sender','postwriter'} if shared else {'sender'}))
if shared:
    by_name={u['username']:u for u in users}
    targets={'writer':'groupwriter','guest':'groupvisitor','sender':'postwriter','receiver':'postreader','other':'postvisitor'}
    for role,native in targets.items():
        u=by_name['sogo'+role]; assert u['groups']==[] and env['P0_SOGO_'+role.upper()+'_SUB']==u['id']
        assert env['P0_SOGO_'+role.upper()+'_PASS']==mail[native]
        perms=accounts[native]['permissions']['enabledPermissions']; assert ('emailSend' in perms)==(native=='postwriter')
        assert ('imapExpunge' in perms)==(native=='postwriter') and ('emailReceive' in perms)==(native=='postreader')
    mapped={v for k,v in env.items() if k.endswith('_SUB')}; assert len(mapped)==5
    assert not mapped.intersection(by_name[n]['id'] for n in ('labowner','sogodraftdenied','sogopostdenied'))
assert not {'alice','bob','outsider'}.intersection(accounts) and {'groupwriter','groupvisitor'}<=accounts.keys()
# Evaluate no bootstrap code. Extract only its strict constant set comparison.
script=ast.parse((bundle/'release-inputs/mail-bootstrap.py').read_text()); guards=[n for n in ast.walk(script) if isinstance(n,ast.Compare) and ast.unparse(n.left)=='set(users)' and len(n.ops)==1 and isinstance(n.ops[0],ast.NotEq)]
assert len(guards)==1 and ast.literal_eval(guards[0].comparators[0])==set(accounts)
print(f'Full-stack templates rendered: {len(users)} unique issuer actors, {len(accounts)} distinct mail accounts; no journey run')
PY
