# Appended only to a disposable private reader guest. Do not export row hashes.
read_state() {
    local state
    state=$(timeout 15 podman exec -i --user 999 p0v3-vm-postgres psql -XqAt -v ON_ERROR_STOP=1 -U postgres -d donetick <<'P0_READER_SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout=5000;
SET LOCAL timezone='UTC';
SELECT encode(sha256(convert_to(string_agg(h, '' ORDER BY h),'UTF8')),'hex') FROM (
  SELECT encode(sha256(convert_to('task:' || to_jsonb(c)::text,'UTF8')),'hex') h FROM public.chores c
  UNION ALL
  SELECT encode(sha256(convert_to('history:' || to_jsonb(h)::text,'UTF8')),'hex') FROM public.chore_histories h
) rows HAVING (SELECT count(*) FROM public.chores)>0;
ROLLBACK;
P0_READER_SQL
    ) || return 1
    [[ $state =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s' "$state"
}
fresh_scrape() {
    local addr
    addr=$(podman inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-metrics-private"}}{{.IPAddress}}{{end}}' p0v3-vm-prometheus)
    [[ $addr =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    timeout 5 python3 -IB - "$addr" <<'P0_READER_PROM'
import http.client,ipaddress,json,sys,time,urllib.parse
ip=ipaddress.IPv4Address(sys.argv[1]); assert ip in ipaddress.ip_network('10.0.0.0/8')
conn=http.client.HTTPConnection(str(ip),9090,timeout=2)
conn.request('GET','/api/v1/query?'+urllib.parse.urlencode({'query':'timestamp(up{job="node-exporter"} == 1)'}))
response=conn.getresponse(); assert response.status==200
raw=response.read(4097); assert len(raw)<=4096
result=json.loads(raw); assert result['status']=='success' and result['data']['resultType']=='vector'
sample,=result['data']['result']; assert 0<=time.time()-float(sample['value'][1])<=45
P0_READER_PROM
}
IFS= read -r -t 300 request <&3
[[ $request == READ-BASELINE ]]
prior=$(read_state)
fresh_scrape
printf 'READ-BASELINE-OK\n' >&3
for pass in 1 2; do
    IFS= read -r -t 300 request <&3
    [[ $request == "READ-CHECK-$pass" ]]
    current=$(read_state)
    [[ $prior == "$current" ]]
    fresh_scrape
    printf 'READ-UNCHANGED-%s\n' "$pass" >&3
done
unset prior current
