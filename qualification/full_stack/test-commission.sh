#!/bin/bash
# Round-trip a compiled disposable bundle; this is not a boot or a journey receipt.
set -euo pipefail
umask 077
repo=$(realpath "$(dirname "$0")/../..")
if [[ ${1:-} != --guest ]]; then
    [[ $# == 1 ]] || { echo 'usage: test-commission.sh COMPILED_FULL_BUNDLE' >&2; exit 2; }
    bundle=$(realpath -e "$1"); grep -Fxq full-stack-sso-roster "$bundle/site-policy.list"
    w=$(mktemp -d /dev/shm/p0-render.XXXXXXXX); trap 'rm -rf -- "$w"' EXIT
    # Model an acknowledged disposable site without reading or changing operator preferences.
    export XDG_CONFIG_HOME="$w/config"
    python3 -IB "$repo/image/qbt_notice.py" --remember-acceptance --version 5.3.1 >/dev/null
    printf 'Disposable browser test site.\n' > "$w/notice"
    args=(--owner-login labowner --owner-email labowner@p0.invalid --private-owner-mail --planka-notice "$w/notice")
    choice=--full-stack-sso; wrong=--full-stack-sso-mail
    if grep -Fxq 'P0_SOGO_PROFILE=shared-site' "$bundle/site-templates/sogo-session.env"; then choice=--full-stack-sso-mail; wrong=--full-stack-sso; fi
    if grep -Fxq disjoint-case-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-cases; wrong=--full-stack-sso-mail; fi
    if grep -Fxq disjoint-files-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-files; wrong=--full-stack-sso-cases; fi
    if grep -Fxq disjoint-social-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-social; wrong=--full-stack-sso-files; fi
    if grep -Fxq disjoint-importer-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-importer; wrong=--full-stack-sso-social; fi
    if grep -Fxq disjoint-operator-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-operators; wrong=--full-stack-sso-importer; fi
    if grep -Fxq board-project-lead "$bundle/site-policy.list"; then choice=--full-stack-sso-board; wrong=--full-stack-sso-operators; fi
    if grep -Fxq desk-customer-writer "$bundle/site-policy.list"; then choice=--full-stack-sso-desk; wrong=--full-stack-sso-board; fi
    if grep -Fxq chore-circle-lead "$bundle/site-policy.list"; then choice=--full-stack-sso-chore; wrong=--full-stack-sso-desk; fi
    if grep -Fxq home-case-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-home; wrong=--full-stack-sso-chore; fi
    if grep -Fxq qbt-terminal-case "$bundle/site-policy.list"; then choice=--full-stack-sso-transfer; wrong=--full-stack-sso-home; fi
    if grep -Fxq media-case-actors "$bundle/site-policy.list"; then choice=--full-stack-sso-media; wrong=--full-stack-sso-transfer; fi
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
if grep -Fxq desk-customer-writer "$bundle/site-policy.list"; then
    # Exercise the actual emitter on the private rendered test tree. Only the
    # test mount location/guard and helper path are adapted; no production path
    # is written and no credential is printed.
    h=$w/writer; mkdir -m 700 "$h"
    python3 -IB - "$repo/image/guest/owner-access.sh" "$s" "$P" "$h/access" <<'PY'
import shlex,sys
from pathlib import Path
source,site,policy,target=sys.argv[1:]
text=Path(source).read_text()
a='site=/var/lib/p0\nmountpoint -q "$site" || fail \'P0SITE is not mounted\''
assert text.count(a)==1
text=text.replace(a,'site='+shlex.quote(site)+'\n[[ -d "$site" && ! -L "$site" ]] || exit 1')
text=text.replace('/usr/libexec/p0/site-commission',shlex.quote(policy))
Path(target).write_text(text)
PY
    bash "$h/access" erp-writer-issuer "$h/owner-issuer"
    bash "$h/access" erp-writer-mailbox "$h/owner-mailbox"
    python3 -IB - "$h" <<'PY'
import re,sys
from pathlib import Path
p=Path(sys.argv[1]); prefix='login=deskwriter'
assert re.fullmatch(prefix+r'\ninitial-password=[0-9a-f]{64}\n',(p/'owner-issuer').read_text())
assert re.fullmatch(prefix+r'@p0\.home\.arpa\ninitial-password=[0-9a-f]{64}\n',(p/'owner-mailbox').read_text())
PY
fi
python3 -IB - "$s/inputs" "$bundle" "$repo/qualification/journeys/element/case-actors.json" <<'PY'
import ast,json,sys,uuid
from pathlib import Path
site,bundle,expected_matrix=map(Path,sys.argv[1:]); read=lambda name:json.loads((site/name).read_text())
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
if 'disjoint-case-actors' in (bundle/'site-policy.list').read_text().splitlines():
    assert shared
    subjects=set(); names=set(); mas=(site/'mas.yaml').read_text()
    for case,roles in json.loads(expected_matrix.read_text()).items():
        assert set(roles)=={'member-a','member-b','nonmember'}
        for role,name in roles.items():
            u=by_name[name]; assert u['id'] not in subjects and name not in names and u['groups']==[]
            assert u.get('clientRoles',{})==({'account':['view-profile']} if (case,role)==('original','member-a') else {})
            subjects.add(u['id']); names.add(name)
            assert mas.count('"'+name+'" if user.sub == "'+u['id']+'" else ')==1
            assert "'"+name+"'" in mas
            a,=[a for a in accounts.values() if a['name']==name]; assert a['permissions']==accounts['mailbox']['permissions']
    assert len(subjects)==12 and 'on_conflict: fail' in mas and 'enabled: false' in mas
    assert by_name['dashdenied']['groups']==[] and by_name['dashdenied']['clientRoles']=={'account':['view-profile']}
    assert accounts['grafanaexcluded']['permissions']==accounts['mailbox']['permissions']
if 'qbt-terminal-case' in (bundle/'site-policy.list').read_text().splitlines():
    qbt=dict(s.split('=',1) for s in (site/'qbittorrent-session.env').read_text().splitlines())
    for role in ('operator','denied'):
        u=by_name['transfer'+role]
        assert u['groups']==[] and not u.get('clientRoles')
        assert (qbt['P0_QBT_SUBJECT']==u['id'])==(role=='operator')
        ac=accounts['qbt'+role]; assert ac['name']==u['username'] and ac['permissions']==accounts['mailbox']['permissions']
    assert qbt['P0_QBT_OPERATOR']=='labowner' and qbt['P0_QBT_SUBJECT']!=by_name['labowner']['id']
if 'media-case-actors' in (bundle/'site-policy.list').read_text().splitlines():
    bound={'owner':by_name['labowner']['id']}
    for cast in ('web','phone'):
        for role in ('viewer','visitor','excluded'):
            n='media'+cast+role; u=by_name[n]
            assert u['groups']==[] and u.get('clientRoles',{})==({'account':['view-profile']} if cast=='web' and role!='visitor' else {})
            assert accounts[n]['name']==n and accounts[n]['permissions']==accounts['mailbox']['permissions']
            if role!='excluded': bound[cast+'-'+role]=u['id']
    assert read('jellyfin-oidc-subjects.json')==bound and len(set(bound.values()))==5
    assert (site/'jellyfin-full-case-profile').read_text()=='media-full-v1.0\n'
    init=(bundle/'units/p0v3-vm-jellyfin-media-init.container').read_text()
    assert '/media/web-clips/' in init and '/media/phone-clips/' in init
if 'hub-notebook-allocation' in (bundle/'site-policy.list').read_text().splitlines():
    h=read('jupyterhub-hub-settings.json')
    assert h['passwords']=={} and set(h['servers'])=={'alice','bob','notelab'}
    for name, sub in h['hubOidc']['subjects'].items():
        assert sub==by_name[name]['id'] and by_name[name]['groups']==[]
    assert set(h['hubOidc']['subjects'])=={'alice','bob','notelab','outsider','notevisitor'}
    assert len({v['controlKey'] for v in h['servers'].values()})==len({v['serverToken'] for v in h['servers'].values()})==3
    assert (bundle/'units/p0v3-vm-notelab.container').is_file()
    assert 'p0v3-vm-notelab.service' in (bundle/'units/p0v3-vm-hub-controller.container').read_text()
    assert 'SEPARATE_NOTEBOOK = True' in (bundle/'release-inputs/jupyterhub-hub-config.py').read_text()
if 'home-case-actors' in (bundle/'site-policy.list').read_text().splitlines():
    bound={'owner':by_name['labowner']['id']}
    for cast in ('web','phone'):
        for role in ('resident','observer','excluded'):
            n='home'+cast+role; u=by_name[n]
            assert u['groups']==[] and u.get('clientRoles',{})==({'account':['view-profile']} if cast=='web' and role!='observer' else {})
            assert accounts[n]['name']==n and accounts[n]['permissions']==accounts['mailbox']['permissions']
            if role!='excluded': bound[cast+'-'+role]=u['id']
    assert read('homeassistant-oidc-subjects.json')==bound and len(set(bound.values()))==5
    cfg=(site/'homeassistant-configuration.yaml').read_text()
    assert cfg.count('\ninput_boolean:\n')==1 and '  auth_providers: []' in cfg
    for cast in ('web','phone'):
        assert f'\n  {cast}_hall_switch:\n' in cfg and f'\n  {cast}_porch_lamp:\n' in cfg and f'\n    {cast}-controls:\n' in cfg
if 'chore-circle-lead' in (bundle/'site-policy.list').read_text().splitlines():
    assert 'P0_CHORE_ROSTER=four-private-circles-v1' in (site/'donetick-actor-enroll.env').read_text().splitlines()
    names=['labowner','taskdoer','taskvisitor','tasklead']
    signups=[read('donetick-'+name+'-signup.json') for name in ('owner','outsider','app-nonmember','circle-lead')]
    assert [a['username'] for a in signups]==names and len({a['password'] for a in signups})==4
    assert [a['subject'] for a in signups]==[by_name[n]['id'] for n in names]
    lead=by_name['tasklead']; assert lead['groups']==['/users'] and lead['clientRoles']=={'account':['view-profile']}
    assert accounts['chorelead']['name']=='tasklead' and accounts['chorelead']['permissions']==accounts['mailbox']['permissions']
    unit=(bundle/'units/p0v3-vm-donetick-actors-init.container').read_text()
    assert 'donetick-circle-lead-signup.json' in unit
    assert 'donetick-circle-lead-signup.json' not in (bundle/'units/p0v3-vm-donetick.container').read_text()
if 'desk-customer-writer' in (bundle/'site-policy.list').read_text().splitlines():
    env=dict(s.split('=',1) for s in (site/'erp-site-bootstrap.env').read_text().splitlines() if s)
    u=by_name['deskwriter']; v=by_name['deskvisitor']; owner=by_name['labowner']
    assert env['ERP_DESK_FIXTURE']=='workshop-v1' and env['ERP_OWNER_SUB']==owner['id']
    assert env['ERP_CUSTOMER_WRITER_SUB']==u['id'] and env['ERP_VISITOR_SUB']==v['id']
    assert len({u['id'],v['id'],owner['id']})==3 and u['groups']==v['groups']==['/erp-web']
    assert u['email']=='deskwriter@p0.home.arpa' and u['clientRoles']=={'account':['view-profile']} and not v.get('clientRoles')
    assert accounts['erpwriter']['name']=='deskwriter' and accounts['erpwriter']['permissions']==accounts['mailbox']['permissions']
    installer=(bundle/'release-inputs/erp-native-site-install.py').read_text(); ast.parse(installer)
    assert installer.count('def commission_customer_writer(')==installer.count('people.append(commission_customer_writer(frappe, require, people))')==1
if 'board-project-lead' in (bundle/'site-policy.list').read_text().splitlines():
    native=read('planka-oidc-subjects.json')
    assert native['owner']=={'email':'labowner@p0.invalid','subject':by_name['labowner']['id']}
    assert len(native['people'])==4
    assert {p['username']:p['subject'] for p in native['people']}=={n:by_name[n]['id'] for n in ('boardlead','boardeditor','boardviewer','boardoutsider')}
    for n in ('boardlead','boardeditor','boardviewer','boardoutsider','boardexcluded'):
        u=by_name[n]; assert u['groups']==[] and u.get('clientRoles',{})==({'account':['view-profile']} if n=='boardeditor' else {})
        a=accounts[n]; assert a['name']==n and a['permissions']==accounts['mailbox']['permissions']
    assert (bundle/'release-inputs/planka-commission-oidc.js').read_text().count('\nconst PROJECT_LEAD = true;\n')==1
if 'disjoint-operator-actors' in (bundle/'site-policy.list').read_text().splitlines():
    for cast in ['metrics','exporter','identity','backup','guard']:
        for role in ['operator','denied']:
            name=cast+role; u=by_name[name]; assert u['email']==name+'@p0.home.arpa'
            assert u['groups']==(['/operators'] if role=='operator' else [])
            assert u.get('clientRoles',{})==({'account':['view-profile']} if role=='operator' and cast in ('identity','backup','guard') else {})
            a=accounts[name]; assert a['name']==name and a['permissions']==accounts['mailbox']['permissions']
if 'disjoint-importer-actors' in (bundle/'site-policy.list').read_text().splitlines():
    casts={'finance':['ledgerwriter','ledgerpeer','ledgerdenied'], 'importer':['importwriter','importpeer','importdenied']}
    names=[n for cast in casts.values() for n in cast]; assert len(set(names))==6 and 'labowner' not in names
    for prefix,people in casts.items():
        for role,name in zip(['member','peer','excluded'],people,strict=True):
            u=by_name[name]; assert u['groups']==([] if role=='excluded' else ['/users'])
            assert u.get('clientRoles',{})==({'account':['view-profile']} if prefix=='finance' and role!='peer' else {})
            a=accounts[prefix+role]; assert a['name']==name and a['permissions']==accounts['mailbox']['permissions']
if 'disjoint-social-actors' in (bundle/'site-policy.list').read_text().splitlines():
    casts=[['socialwriter','labreader','labvisitor','socialexcluded'],['socialphonereceiver','socialphoneposter','socialphonevisitor','socialphonedenied']]
    native=read('mastodon-oidc-subjects.json'); names=[n for cast in casts for n in cast]; assert len(set(names))==8 and 'labowner' not in names
    admitted={n for cast in casts for n in cast[:3]}|{'labowner'}
    assert native=={n:by_name[n]['id'] for n in admitted}
    assert len(set(native.values()))==7
    for name in names:
        u=by_name[name]; assert u['groups']==[]
        assert u.get('clientRoles',{})==({'account':['view-profile']} if name in ('socialwriter','socialexcluded') else {})
        a,=[a for a in accounts.values() if a['name']==name]; assert a['permissions']==accounts['mailbox']['permissions']
    assert (bundle/'release-inputs/mastodon-fresh-users.rb').read_text().count('\nDISJOINT_SOCIAL = true\n')==1
if 'disjoint-files-actors' in (bundle/'site-policy.list').read_text().splitlines():
    assert shared
    casts=[['fileswriter','filesreader','filesoutsider'],['officewriter','officereader','officeoutsider'],
           ['phonefileswriter','phonefilesreader','phonefilesoutsider']]
    names=[n for cast in casts for n in cast]; assert len(set(names))==9 and 'labowner' not in names
    native=read('seafile-users.json'); bindings=read('seafile-oidc.json')['subjects']
    assert native.pop('schema')=='p0-seafile-case-actors-v1' and len(native)==10
    expected={n+'@p0.home.arpa' for n in names}|{'labowner@p0.invalid'}
    assert {a['email'] for a in native.values()}==expected and len({a['password'] for a in native.values()})==10
    assert len(bindings)==10 and set(bindings.values())==expected and bindings[by_name['labowner']['id']]=='labowner@p0.invalid'
    for n in names:
        u=by_name[n]; assert u['groups']==[] and bindings[u['id']]==n+'@p0.home.arpa'
        a,=[a for a in accounts.values() if a['name']==n]; assert a['permissions']==accounts['mailbox']['permissions']
    for script in ['seafile-users.py','seahub-p0-oidc.py']:
        assert (bundle/'release-inputs'/script).read_text().count('\nDISJOINT_FILES = True\n')==1
assert not {'alice','bob','outsider'}.intersection(accounts) and {'groupwriter','groupvisitor'}<=accounts.keys()
# Evaluate no bootstrap code. Extract only its strict constant set comparison.
script=ast.parse((bundle/'release-inputs/mail-bootstrap.py').read_text()); guards=[n for n in ast.walk(script) if isinstance(n,ast.Compare) and ast.unparse(n.left)=='set(users)' and len(n.ops)==1 and isinstance(n.ops[0],ast.NotEq)]
assert len(guards)==1 and ast.literal_eval(guards[0].comparators[0])==set(accounts)
print(f'Full-stack templates rendered: {len(users)} unique issuer actors, {len(accounts)} distinct mail accounts; no journey run')
PY
