#!/bin/bash
# Test-only fixed readbacks on a returning disposable pair; no enrollment or login.
set -euo pipefail
umask 077
exec 3<>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
printf '\nCUT-START\n' >&3
trap 'printf "CUT-FAIL %d\n" "$LINENO" >&3' ERR
if [[ $1 == services ]]; then
    site=/var/lib/p0
    mountpoint -q "$site"
    for ((n=0;n<1350;n+=3)); do
        systemctl is-active -q p0-appliance.service && break
        if systemctl is-failed -q p0-site-prepare.service p0-appliance.service; then false; fi
        sleep 3
    done
    grep -Fxq workplace-roster /usr/share/p0/site-policy.list
    [[ $(/usr/libexec/p0/site-commission value "$site" workplace-roster) == enrolled ]]
    systemctl is-active -q p0-appliance.service
    # @PRIVATE_PEER@
    # The integrated Workplace fixture does not perform any Office saves.
    # Its empty callback ledger is an invariant, not a general restore rule.
    printf 'return\n' | cmp -s - /run/p0-recorder-boot
    podman exec p0v3-vm-homeassistant cat /run/secrets/recorder-boot | cmp -s - /run/p0-recorder-boot
    python3 -IB - workplace >/dev/null 2>&1 <<'END_PUBLIC_DATABASE_PROBE'
raise SystemExit(1)  # @DATABASE_PROBE@
END_PUBLIC_DATABASE_PROBE
    printf 'CUT-DATABASES\n' >&3
    python3 -IB - >&3 <<'PY'
import hashlib,json,re,subprocess,sys
from pathlib import Path

def fail(kind,error,tb):
    print('CUT-FAIL',2000+tb.tb_lineno,flush=True)
sys.excepthook=fail
from uuid import UUID
s=Path('/var/lib/p0'); v=s/'volumes'
ident=str(UUID((s/'site-id').read_text().strip()))
def query(db,sql):
    return subprocess.check_output(['podman','exec','-i','p0v3-vm-postgres','psql','-XqAt','-U','postgres',
                                    '-d',db,'-v','ON_ERROR_STOP=1'],timeout=20,
                                   input=('BEGIN READ ONLY; '+sql+'; ROLLBACK;').encode())
# Grafana 13 stores the actual dashboard in unified storage. Its empty
# legacy dashboard/dashboard_version tables are not evidence of lost data.
dashboard=json.loads(query('grafana',"""SELECT jsonb_build_array(name,value::jsonb->'spec')
 FROM public.resource WHERE resource='dashboards' AND namespace='default'
 AND value::jsonb #>> '{spec,title}' ~ '^Scrape readings [0-9a-f]{12}$'"""))
uid,spec=dashboard
assert re.fullmatch('[a-zA-Z0-9_-]{1,40}',uid) and re.fullmatch('Scrape readings [0-9a-f]{12}',spec['title'])
panel,=spec['panels']
assert panel['title']=='Self-scrape CPU' and panel['datasource']['uid']=='p0-prometheus'
target,=panel['targets']
assert target['expr']=='process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}'
worker=query('jupyterhub',"SELECT id FROM public.users WHERE name='alice' AND NOT admin")
assert re.fullmatch(rb'[1-9][0-9]*\n',worker)
# Compare the first recorded on-transition, not a fresh state on reboot.
# This short-lived synthetic fixture must still be within Recorder retention.
history=query('recorder',"""SELECT m.entity_id,min(s.state_id) FROM public.states s
 JOIN public.states_meta m USING(metadata_id) WHERE s.state='on' AND
 m.entity_id IN ('input_boolean.hall_switch','input_boolean.porch_lamp')
 GROUP BY m.entity_id ORDER BY m.entity_id""")
assert re.fullmatch(rb'input_boolean\.hall_switch\|[1-9][0-9]*\ninput_boolean\.porch_lamp\|[1-9][0-9]*\n',history)
shared=hashlib.sha256(json.dumps(dashboard,sort_keys=True,separators=(',',':')).encode()+b'\n'+worker+history).hexdigest()
print('CUT-SHARED',flush=True)
raise SystemExit(1)  # @COMPLETION@
title,_=acknowledged(lambda sql: query('donetick',sql).splitlines())
print('CUT-TASK',flush=True)
books=[p for user in ('alice','bob') for p in (v/user/'work').glob('Untitled*.ipynb')]
book,=books
cell,=[x for x in json.loads(book.read_bytes())['cells'] if x['cell_type']=='code' and x.get('execution_count')]
assert cell['execution_count']==1
label,x,y=re.fullmatch(r'print\("(field-[0-9a-f]{10}):", (\d+) \* (\d+)\)', ''.join(cell['source']).strip()).groups()
assert ''.join(cell['outputs'][0]['text']).strip()==f'{label}: {int(x)*int(y)}'
print('CUT-NOTEBOOK',flush=True)
people=query('keycloak',"""SELECT u.id,u.username,u.enabled,coalesce(string_agg(m.role_id,',' ORDER BY m.role_id),'')
 FROM user_entity u JOIN realm r ON r.id=u.realm_id LEFT JOIN user_role_mapping m ON m.user_id=u.id
 WHERE r.name='p0v3' GROUP BY u.id,u.username,u.enabled ORDER BY u.id""")
rows=[line.split(b'|') for line in people.splitlines()]
assert len(rows)>=32 and len({r[0] for r in rows})==len(rows)
assert {b'labowner',b'chatalice',b'chatbob',b'chatvisitor'}<={r[1] for r in rows if r[2]==b't'}
print('CUT-ISSUER',flush=True)
search=query('keycloak',"""SELECT u.username,u.id,EXISTS(
 SELECT 1 FROM user_group_membership m JOIN keycloak_group g ON g.id=m.group_id
 WHERE m.user_id=u.id AND g.name='search-readers' AND g.realm_id=u.realm_id)
 FROM user_entity u JOIN realm r ON r.id=u.realm_id WHERE r.name='p0v3' AND u.enabled
 AND u.service_account_client_link IS NOT NULL AND u.username IN
 ('service-account-p0-search-research','service-account-p0-search-parked')""")
board=query('planka',"""SELECT u.username,u.id FROM user_account u
 WHERE u.username::text ~ '^lane[0-9a-f]{24}$' AND u.role='boardUser' AND NOT u.is_deactivated
 AND NOT EXISTS (SELECT 1 FROM board_membership m WHERE m.user_id=u.id)""")
claims=[line.split('|') for line in search.decode().splitlines()]
assert {name:flag for name,uid,flag in claims}=={'service-account-p0-search-research':'t','service-account-p0-search-parked':'f'}
ids=[[name,uid] for name,uid,_ in claims]+[line.split('|') for line in board.decode().splitlines()]
assert len(ids)==4 and len({uid for name,uid in ids})==4
accounts=hashlib.sha256(json.dumps(sorted(ids),separators=(',',':')).encode()).hexdigest()
print('CUT-ACCOUNTS',flush=True)
port=Path('/dev/virtio-ports/net.p0.cold-chat')
if port.exists():
    with port.open('r+b',buffering=0) as wire:
        print('CUT-QUERY',flush=True)
        event=wire.readline(128).strip().decode('ascii')
        assert re.fullmatch(r'\$[A-Za-z0-9_-]{43}',event)
        raw=query('synapse',"SELECT json FROM event_json WHERE event_id='"+event+"'")
        record=json.loads(raw)
        assert record['type']=='m.room.encrypted' and record['sender']=='@chatalice:matrix.p0.home.arpa'
        data=json.dumps({k:record[k] for k in ('sender','room_id','type','content')}).encode()+b'\n'
        assert len(data)<8192 and wire.write(data)==len(data)
print('CUT-SERVICES',ident,title,hashlib.sha256(book.read_bytes()).hexdigest(),hashlib.sha256(people).hexdigest(),accounts,shared,flush=True)
PY
elif [[ $1 == workplace ]]; then
    for ((n=0;n<120;n++)); do systemctl is-active -q ssh.service && break; sleep 1; done
    systemctl is-active -q ssh.service
    mountpoint -q /work
    test -f /work/ssh/disposable_ca
    python3 -IB - >&3 <<'PY'
import hashlib,json,re,subprocess,sys,time
from pathlib import Path

def fail(kind,error,tb):
    print('CUT-FAIL',3000+tb.tb_lineno,flush=True)
sys.excepthook=fail
from uuid import UUID
root=Path('/work'); accounts=json.loads((root/'accounts.json').read_bytes())
assert len(accounts)==2 and all(a['enabled'] for a in accounts)
records=[json.loads(f.read_bytes()) for f in (root/'actors').glob('*.json')]
assert len(records)==2 and len({a['actor']['sub'] for a in records})==2
owner,=[a for a in accounts if all(b['owner']=={'issuer':a['issuer'],'sub':a['sub']} for b in records)]
user=owner['name']; uid=str(owner['uid']); home=root/'home'/user
assert re.fullmatch('[a-z][a-z0-9_-]{0,30}',user)
assert not list(Path('/run/workplace/providers').glob('*/bedrock.json'))
run=['/usr/sbin/runuser','-u',user,'--','/usr/bin/env','-i','HOME='+str(home),'USER='+user,
     'PATH=/usr/bin:/bin','XDG_RUNTIME_DIR=/run/user/'+uid,'/usr/bin/podman']
def podman(*args):
    return subprocess.check_output([*run,*args],cwd='/',timeout=25).decode().strip()
for _ in range(90):
    if podman('inspect','--format','{{.State.Running}}','p0-lane-research')=='true': break
    time.sleep(1)
else: raise RuntimeError('missing active lane')
ids=[]
for name,state in [('research','true'),('parked','false')]:
    lane,who,running=podman('inspect','--format','{{index .Config.Labels "net.p0.worklane.uuid"}} {{index .Config.Labels "net.p0.worklane.owner"}} {{.State.Running}}','p0-lane-'+name).split()
    assert str(UUID(lane))==lane and uid==who and running==state
    ids.append(lane)
assert set(ids)=={r['lane'] for r in records}
print('CUT-LANES',flush=True)
# Read user-controlled paths only as that user, never as guest root.
def inside(*cmd):return podman('exec','p0-lane-research',*cmd)
assert inside('id','-u')=='1000' and inside('cat','/home/lane/identity')==ids[0]
assert inside('test','!','-e','/home/lane/parked')==''
matrix=inside('sha256sum','/home/lane/.local/share/p0/matrix/binding.json').split()[0]
assert re.fullmatch('[a-f0-9]{64}',matrix)
print('CUT-HOME',flush=True)
uri='https://auth.p0.home.arpa/realms/p0v3'
assert json.loads(inside('curl','--max-time','15','-fsS','--cacert','/etc/workplace-peer.pem',uri+'/.well-known/openid-configuration'))['issuer']==uri
ordered=sorted(records,key=lambda r:r['lane'])
actors=hashlib.sha256(json.dumps(ordered,sort_keys=True,separators=(',',':')).encode('ascii')).hexdigest()
port=Path('/dev/virtio-ports/net.p0.cold-chat')
if port.exists():
    with port.open('r+b',buffering=0) as wire:
        print('CUT-DECRYPT',flush=True)
        data=wire.readline(16385)
        assert data.endswith(b'\n') and len(data)<=16384
    program=__DEVICE_READER__
    digest=subprocess.check_output([*run,'exec','-i','p0-lane-research','python3','-IB','-c',program],
                                   cwd='/',timeout=25,input=data,stderr=subprocess.DEVNULL).decode().strip()
    assert digest==json.loads(data)['expected']['digest']
    print('CUT-DECRYPTED',digest,flush=True)
print('CUT-WORKPLACE',*ids,matrix,actors,flush=True)
PY
else
    exit 2
fi
# Keep the UART open until the whole final record has reached the reader.
IFS= read -r -t 10 -N 1 receipt <&3
[[ $receipt == + ]]
