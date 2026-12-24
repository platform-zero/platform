package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Run the real runner against an isolated filesystem. No dependency on the
// developer's Podman, credentials, interfaces, KVM permissions, or site data.
func sandbox(t *testing.T) guest {
	t.Helper()
	g := localGuest()
	g.root = t.TempDir()
	for _, dir := range []string{"run/p0-metrics", "dev/disk/by-id", "usr/share/p0", "usr/libexec/p0"} {
		if err := os.MkdirAll(filepath.Join(g.root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	g.command = func(_ context.Context, program string, args ...string) *exec.Cmd {
		t.Fatalf("unexpected executable %s", program)
		return nil
	}
	g.transport = roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected HTTP"); return nil, nil })
	return g
}

func put(t *testing.T, g guest, name, data string) string {
	t.Helper()
	p := filepath.Join(g.root, name)
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

const receiptBoot = "a7fe5037-9701-47eb-a083-f132cb994e37"

func privateInput(t *testing.T, g guest, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(g.root, "proc/sys/kernel/random"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, g, "proc/sys/kernel/random/boot_id", receiptBoot+"\n")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(g.root, path)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(put(t, g, path, value), 0400); err != nil {
		t.Fatal(err)
	}
}

func enrollment(id string) string {
	return fmt.Sprintf(`{"journey": %q, "subjects": [11, 22]}`+"\n", id)
}

func committedRead(t *testing.T, g guest, id, challenge string) {
	t.Helper()
	if !uuidLine.MatchString(challenge + "\n") {
		t.Fatal("missing coordinator challenge")
	}
	pin := read(t, g, "var/lib/p0/ca-claims/"+id+".actors", 0400)
	now := time.Now().Unix()
	intent := fmt.Sprintf(`{"assessment": %q, "boot": %q, "journey": %q, "started": %d, "subjects": [11, 22]}`+"\n", challenge, receiptBoot, id, now)
	row, _ := json.Marshal(readCompletion{challenge, receiptBoot, now, fmt.Sprintf("%x", sha256.Sum256([]byte(intent))), now})
	raw, _ := json.Marshal(readReceipt{fmt.Sprintf("%x", sha256.Sum256(pin)), []json.RawMessage{row}})
	p := put(t, g, "var/lib/p0/ca-claims/"+id+".reads.pending", string(raw)+"\n")
	if os.Chmod(p, 0400) != nil || os.Rename(p, strings.TrimSuffix(p, ".pending")) != nil {
		t.Fatal("unable to publish new receipt")
	}
}
func read(t *testing.T, g guest, name string, mode os.FileMode) []byte {
	t.Helper()
	p := filepath.Join(g.root, name)
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != mode {
		t.Fatalf("unexpected mode or missing %s: %v", name, err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func fake(ctx context.Context, stdout string) *exec.Cmd {
	return exec.CommandContext(ctx, "/usr/bin/printf", "%s", stdout)
}
func fail(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/usr/bin/false") }

func TestExpectedNotObserved(t *testing.T) {
	g := sandbox(t)
	data := []byte(`{"schema":1,"units":[{"name":"p0v3-vm-a"},{"name":"p0v3-vm-b"}],"functional":[{"id":"a.share","client":"web"}]}`)
	r := g.assess(data, func(u unit) string {
		if u.Name == "p0v3-vm-a" {
			return "passed"
		}
		return "failed"
	})
	if len(r.Checks) != 3 || r.Checks["availability.p0v3-vm-a"] != "passed" || r.Checks["availability.p0v3-vm-b"] != "failed" || r.Checks["a.share"] != "blocked" {
		t.Fatal(r)
	}
	for _, bad := range []string{"", `{}`,
		strings.Replace(string(data), `"a.share"`, `"memcached.isolation"`, 1),
		strings.Replace(string(data), `"a.share"`, `"functional.inventory"`, 1),
		`{"schema":1,"units":[{"name":"p0v3-vm-a"},{"name":"p0v3-vm-a"}]}`, `{"schema":1,"units":[{"name":"a\n"}]}`,
		strings.Replace(string(data), `"p0v3-vm-b"`, `"p0v3-vm-b","readiness":["http","80"]`, 1), strings.Replace(string(data), `"p0v3-vm-b"`, `"p0v3-vm-b","readiness":["shell","bad"]`, 1), strings.Replace(string(data), `"a.share"`, `"availability.p0v3-vm-other"`, 1), strings.Replace(string(data), `"a.share"`, `"prometheus.api-window"`, 1), strings.Replace(string(data), `"web"`, `"web"},{"id":"a.share","client":"native"`, 1)} {
		r = g.assess([]byte(bad), func(unit) string { t.Fatal("dispatched invalid plan"); return "passed" })
		if len(r.Checks) != 1 || r.Checks["inventory"] != "unknown" {
			t.Fatal(r)
		}
	}
}

func TestMissingInventoryAndAndroidNeverPass(t *testing.T) {
	g := sandbox(t)
	probe := func(unit) string { return "passed" }
	unknown := g.assess([]byte(`{"schema":1,"units":[{"name":"p0-domain-edge"}],"functional":null}`), probe)
	if unknown.Checks["functional.inventory"] != "unknown" {
		t.Fatal(unknown)
	}
	data := []byte(`{"schema":1,"units":[{"name":"p0v3-vm-app"}],"functional":[{"client":"stock-android","id":"app.phone"}]}`)
	if g.assess(data, probe).Checks["app.phone"] != "unavailable" {
		t.Fatal("KVM missing")
	}
	put(t, g, "dev/kvm", "")
	if g.assess(data, probe).Checks["app.phone"] != "unavailable" {
		t.Fatal("KVM alone is not an emulator")
	}
	put(t, g, "usr/share/p0/ca-android.sha256", strings.Repeat("a", 64)+"\n")
	if g.assess(data, probe).Checks["app.phone"] != "unavailable" {
		t.Fatal("missing runtime disk")
	}
	put(t, g, "dev/disk/by-id/virtio-p0-ca-android", "")
	if g.assess(data, probe).Checks["app.phone"] != "blocked" {
		t.Fatal("KVM access is not an Android journey")
	}
}

func TestUnitProbeOrderingAndIsolation(t *testing.T) {
	g := sandbox(t)
	u := unit{"p0v3-vm-a", []string{"exec", "/bin/sh", "-ec", "private command"}}
	for _, stop := range []int{1, 2, 3} {
		calls := 0
		g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
			calls++
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded probe")
			}
			if calls == 1 && (program != "/usr/bin/systemctl" || strings.Join(args, " ") != "is-active --quiet p0v3-vm-a.service") {
				t.Fatal("not checking active unit first")
			}
			if calls == 2 && (program != "/usr/bin/timeout" || len(args) != 9 || args[3] != "/usr/libexec/p0/guest-ready" || args[4] != u.Name || args[8] != "private command") {
				t.Fatal("altered readiness argv")
			}
			if calls == stop {
				return fail(ctx)
			}
			return fake(ctx, "never publish")
		}
		if (g.observe(u) == "passed") != (stop == 3) || calls != min(stop, 2) {
			t.Fatal(stop, calls)
		}
	}
}

const matrix = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"process_cpu_seconds_total","instance":"prometheus:9090","job":"prometheus"},"values":[[41,"1"],[100,"2"]]}]}}`

func TestPrometheusWindow(t *testing.T) {
	if !window([]byte(matrix), 100) {
		t.Fatal("valid matrix refused")
	}
	for _, bad := range []string{`40,"1"`, `101,"1"`, `null,"1"`, `41,"NaN"`, `41,"-1"`, `41,"Inf"`, `41,"1",2`, `41,1`, `41,"invalid"`, `100,"1"`} {
		if window([]byte(strings.Replace(matrix, `41,"1"`, bad, 1)), 100) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"", strings.Replace(matrix, "9090", "9091", 1), strings.Replace(matrix, "matrix", "vector", 1), strings.Replace(matrix, "success", "error", 1), strings.Replace(matrix, `[41,"1"],[100,"2"]`, "", 1)} {
		if window([]byte(bad), 100) {
			t.Fatal("foreign, empty or malformed matrix")
		}
	}
}

const targets = `{"status":"success","data":{"activeTargets":[{"scrapePool":"node-exporter","labels":{"job":"node-exporter","instance":"node-exporter:9100"},"scrapeUrl":"http://node-exporter:9100/metrics","health":"up","lastError":"","lastScrape":"1970-01-01T00:01:30Z"}]}}`

func TestExporterAuthorityFreshnessAndHealth(t *testing.T) {
	if !exporter([]byte(targets), 100) {
		t.Fatal("healthy target refused")
	}
	for _, end := range []int64{150, 88} {
		if exporter([]byte(targets), end) {
			t.Fatal(end)
		}
	}
	for old, replacement := range map[string]string{"up": "down", "9100": "1234", "/metrics": "/other", `"lastError":""`: `"lastError":"bad"`, `"lastScrape"`: `"old"`, "success": "error", "activeTargets": "droppedTargets"} {
		if exporter([]byte(strings.Replace(targets, old, replacement, 1)), 100) {
			t.Fatal(old)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestPrivateReadTransport(t *testing.T) {
	g := sandbox(t)
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fail(ctx) }
	if g.prometheus("query", window) != "failed" {
		t.Fatal("inspection failure passed")
	}
	g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
		if program != "/usr/bin/podman" || args[0] != "inspect" || args[len(args)-1] != "p0v3-vm-prometheus" {
			t.Fatal("wrong inspect target")
		}
		return fake(ctx, "not-an-ip\n127.0.0.1\n203.0.113.1\n::1\n10.44.0.2\n")
	}
	for _, status := range []int{0, 200, 302, 503, 65537} {
		calls := 0
		g.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			if _, ok := r.Context().Deadline(); !ok || r.Method != "GET" || r.URL.Host != "10.44.0.2:9090" || r.URL.Path != "/api/v1/query" || !strings.HasPrefix(r.URL.Query().Get("query"), `process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}[1m] @ `) {
				t.Fatal("unreviewed request")
			}
			if status == 0 {
				return nil, errors.New("private detail")
			}
			resp := &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"http://example.invalid"}}, Body: io.NopCloser(strings.NewReader("valid"))}
			if status == 65537 {
				resp.StatusCode = 200
				resp.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", 65537)))
			}
			return resp, nil
		})
		got := g.prometheus("query", func(body []byte, end int64) bool {
			if string(body) != "valid" || end <= 0 {
				t.Fatal("unbounded response")
			}
			return true
		})
		if calls != 1 || (got == "passed") != (status == 200) {
			t.Fatal(status, got, calls)
		}
	}
	if g.prometheus("bad\npath", window) != "failed" {
		t.Fatal("malformed URL")
	}
}

func TestWorkplaceRosterAndLink(t *testing.T) {
	g := sandbox(t)
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fake(ctx, "off") }
	g.interfaces = func() ([]net.Interface, error) { return nil, errors.New("not available") }
	if g.workplaceLink() != "unknown" {
		t.Fatal("missing commissioning")
	}
	g.command = func(ctx context.Context, p string, a ...string) *exec.Cmd {
		if p != "/usr/libexec/p0/site-commission" || strings.Join(a, " ") != "value /var/lib/p0 workplace-roster" {
			t.Fatal(p)
		}
		return fake(ctx, "enrolled")
	}
	if g.workplaceLink() != "unknown" {
		t.Fatal("enumeration error")
	}
	flags := net.FlagRunning
	g.interfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Flags: net.FlagRunning}, {Flags: flags, HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0x50, 0, 3}}}, nil
	}
	g.addresses = func(*net.Interface) ([]net.Addr, error) { return nil, errors.New("missing link") }
	if g.workplaceLink() != "unknown" {
		t.Fatal("error in interface addresses")
	}
	g.addresses = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(10, 77, 0, 1), Mask: net.CIDRMask(30, 32)}}, nil
	}
	checks := map[string]string{"workplace.lifecycle": "blocked"}
	g.functional(checks)
	if checks["workplace.local-link"] != "passed" || checks["workplace.lifecycle"] != "blocked" || checks[laneReadID] != "blocked" {
		t.Fatal(checks)
	}
	privateInput(t, g, "run/p0-ca-grants/"+laneReadID+".json", "scoped lane login")
	for _, path := range []string{"opt/ca/qualification/journey_core/installed.py", "usr/bin/python3", "usr/bin/podman", "usr/share/p0/ca-client.id", "usr/share/p0/ca-client.oci"} {
		path = filepath.Join(g.root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0400); err != nil {
			t.Fatal(err)
		}
	}
	privateInput(t, g, "var/lib/p0/ca-claims/"+laneReadID+".actors", enrollment(laneReadID))
	original := g.command
	g.command = func(ctx context.Context, p string, a ...string) *exec.Cmd {
		if p == "/usr/bin/python3" && len(a) == 4 && strings.Join(a[:3], " ") == "-IB /opt/ca/qualification/journey_core/installed.py "+laneReadID {
			committedRead(t, g, laneReadID, a[3])
			return fake(ctx, "verified "+laneReadID+"\n")
		}
		return original(ctx, p, a...)
	}
	g.functional(checks)
	if checks[laneReadID] != "passed" || checks["workplace.lifecycle"] != "blocked" || checks[gatewayID] != "" {
		t.Fatal(checks)
	}
	flags = 0
	g.functional(checks)
	if checks[laneReadID] != "blocked" {
		t.Fatal(checks)
	}
	if g.workplaceLink() != "failed" {
		t.Fatal("down link")
	}
}

func TestProviderChecksAndDependencyFailure(t *testing.T) {
	g := sandbox(t)
	calls := 0
	g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
		calls++
		if program == "/usr/bin/python3" && strings.Join(args, " ") == "-IB /usr/libexec/p0/ca/ca-database.py valkey" {
			return fake(ctx, "verified\n")
		}
		if program != "/usr/bin/podman" || args[0] != "exec" {
			t.Fatal("foreign execution")
		}
		switch args[1] {
		case "-i":
			if !strings.HasSuffix(strings.Join(args, " "), "-U postgres -d postgres") {
				t.Fatal("wrong database")
			}
			return exec.CommandContext(ctx, "/bin/sh", "-ec", `grep -q 'CREATE TEMP TABLE ca_probe' && printf 't\nt\n'`)
		case "p0v3-vm-valkey":
			if !strings.Contains(args[len(args)-1], "GET p0:assurance:permission") {
				t.Fatal("wrong ACL check")
			}
			return fake(ctx, "ignored")
		}
		t.Fatal("other container")
		return nil
	}
	checks := map[string]string{"availability.p0v3-vm-postgres": "passed", "availability.p0v3-vm-valkey": "passed", "availability.p0v3-vm-prometheus": "failed", "availability.p0v3-vm-node-exporter": "passed", "provider.postgres": "blocked"}
	g.functional(checks)
	if calls != 3 || checks["valkey.persistence-policy"] != "passed" || checks["postgres.temp-transaction"] != "passed" || checks["valkey.health-denial"] != "passed" || checks["prometheus.api-window"] != "blocked" || checks["node-exporter.target"] != "blocked" || checks["provider.postgres"] != "blocked" {
		t.Fatal(checks)
	}
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fake(ctx, "t\n") }
	if g.postgres() != "failed" || g.database("donetick") != "failed" {
		t.Fatal("missing database evidence")
	}
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fail(ctx) }
	if g.valkey() != "failed" || g.postgres() != "failed" {
		t.Fatal("execution failure passed")
	}
	checks["availability.p0v3-vm-prometheus"] = "passed"
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/missing-test-interpreter")
	}
	checks["availability.p0v3-vm-hub"] = "passed"
	for _, name := range []string{"forgejo", "firefly", "keycloak", "mastodon", "planka", "wikijs"} {
		checks["availability.p0v3-vm-"+name] = "passed"
	}
	checks["availability.p0v3-vm-planka"] = "failed"
	checks["availability.p0v3-vm-memcached"] = "passed"
	checks["provider.memcached"] = "blocked"
	checks["provider.mariadb"] = "blocked"
	for _, unit := range []string{"mariadb", "seafile-backend", "onlyoffice-docservice"} {
		checks["availability.p0v3-vm-"+unit] = "passed"
	}
	g.functional(checks)
	if checks["mariadb.office-isolation"] != "unavailable" || checks["provider.mariadb"] != "blocked" {
		t.Fatal("schema isolation cannot certify recovery", checks)
	}
	if checks["memcached.isolation"] != "unavailable" || checks["provider.memcached"] != "blocked" {
		t.Fatal("network witness cannot certify a restart", checks)
	}
	for _, name := range []string{"forgejo", "firefly", "keycloak", "mastodon", "wikijs"} {
		if checks["postgres.binding-"+name] != "unavailable" {
			t.Fatal(name, checks)
		}
	}
	if checks["postgres.binding-planka"] != "blocked" || checks["postgres.binding-jupyterhub"] != "unavailable" || checks["postgres.binding-grafana"] != "" {
		t.Fatal(checks)
	}
	if checks["prometheus.api-window"] != "failed" || checks["node-exporter.target"] != "failed" {
		t.Fatal(checks)
	}
}

func TestGuardPermitCannotCertifyAStaleOrUncertainWrite(t *testing.T) {
	g := sandbox(t)
	const base = "run/p0-ca-grants/" + decisionsID
	const claim = "var/lib/p0/ca-claims/" + decisionsID
	for _, dir := range []string{"run/p0-ca-grants", "var/lib/p0/ca-claims", "usr/bin", "opt/ca/qualification/journey_core"} {
		if err := os.MkdirAll(filepath.Join(g.root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, g, "usr/bin/python3", "")
	put(t, g, "opt/ca/qualification/journey_core/installed.py", "")
	if g.returning(decisionsID) != "blocked" {
		t.Fatal("an installed guard is not a permit")
	}
	permit := fmt.Sprintf(`{"boot": "%s", "journey": "%s", "operation": "synthetic-decisions-once", "planSha256": "%s", "previous": "initial", "site": "0b5ea7f5-0db2-4b89-8720-4c73855f10cb", "until": %d}`+"\n", receiptBoot, decisionsID, strings.Repeat("b", 64), time.Now().Unix()+1200)
	privateInput(t, g, base+".json", permit)
	grant := filepath.Join(g.root, base+".json")
	pending := put(t, g, claim+".pending", "interrupted")
	if g.returning(decisionsID) != "unknown" || os.Remove(pending) != nil {
		t.Fatal("lost interrupted decision record")
	}
	calls := 0
	g.command = func(ctx context.Context, exe string, args ...string) *exec.Cmd {
		if exe == "/usr/bin/python3" && args[1] == "/opt/ca/qualification/journey_core/installed.py" {
			if args[2] != decisionsID {
				t.Fatal(args)
			}
			calls++
			if calls == 2 {
				if len(args) != 3 {
					t.Fatal("wrong guard protocol")
				}
				row := guardReceipt{Actor: "p0-local-agent", Boot: receiptBoot, Completed: time.Now().Unix(), Denied: 401,
					Expired: 1, Removed: 2, Journey: decisionsID, Older: []json.RawMessage{},
					Permit: fmt.Sprintf("%x", sha256.Sum256([]byte(permit))), Plan: strings.Repeat("b", 64), Site: "0b5ea7f5-0db2-4b89-8720-4c73855f10cb"}
				row.Intent = guardIntentDigest(row, "initial")
				data, _ := json.Marshal(row)
				for _, change := range [][2]string{{row.Intent, strings.Repeat("a", 64)}, {`"elapsed":0`, `"elapsed":1`}, {row.Site, receiptBoot}, {row.Permit, row.Plan}, {row.Plan, row.Intent}, {`"denied":401`, `"denied":200`}, {`"removed":2`, `"removed":1`}, {`"older":[]`, `"older":null`}, {`"removed":2`, `"reconciled":1,"removed":2`}} {
					altered := strings.Replace(string(data), change[0], change[1], 1)
					if committed([]byte(altered), []byte(permit), "", receiptBoot, row.Completed, row.Completed) {
						t.Fatal("unrelated guard completion accepted")
					}
				}
				last := put(t, g, claim+".last", string(data)+"\n")
				if os.Chmod(last, 0400) != nil || os.Remove(grant) != nil {
					t.Fatal("permit consumption")
				}
			}
			return fake(ctx, "verified "+decisionsID+"\n")
		}
		return fail(ctx)
	}
	checks := map[string]string{decisionsID: "blocked", "availability.p0v3-vm-guard": "passed", "availability.p0v3-vm-postgres": "failed"}
	g.functional(checks)
	if calls != 0 || checks[decisionsID] != "blocked" || g.returning(decisionsID) != "unknown" {
		t.Fatal("failed dependency or missing receipt accepted", checks)
	}
	checks["availability.p0v3-vm-postgres"] = "passed"
	g.functional(checks)
	if calls != 2 || checks[decisionsID] != "passed" || checks[gatewayID] != "" || g.returning(decisionsID) != "blocked" {
		t.Fatal("decision must consume its permit and cannot certify the gateway", checks)
	}
	privateInput(t, g, base+".json", permit)
	if g.returning(decisionsID) != "unknown" {
		t.Fatal("stale receipt accepted")
	}
	last := read(t, g, claim+".last", 0400)
	fresh := strings.Replace(permit, "initial", fmt.Sprintf("%x", sha256.Sum256(last)), 1)
	if err := os.Remove(grant); err != nil {
		t.Fatal(err)
	}
	privateInput(t, g, base+".json", fresh)
	if g.returning(decisionsID) != "blocked" || calls != 2 || string(read(t, g, base+".json", 0400)) != fresh {
		t.Fatal("early timer must not consume or invoke")
	}
	rows := []json.RawMessage{json.RawMessage(`{"completed":120}`)}
	if guardEligibility(rows, 119) != "unknown" || guardEligibility(rows, 3719) != "blocked" || guardEligibility(rows, 3720) != "" {
		t.Fatal("guard eligibility is one hour after completion")
	}
}

func TestReceiptInteroperability(t *testing.T) {
	// Exercise the actual Python encoders, including a nonempty older window.
	// Synthetic records only: no command execution in a guest or live API.
	const generate = `
import sys, uuid
sys.path.insert(0,'../../qualification/journey_core')
import ca_custody as c, decision_case as d
boot, assessment=sys.argv[1:]
site=str(uuid.uuid4())
actors=dict(journey='donetick.read-assignment',site=site,planSha256='a'*64,subjects=[123,456],
            assignment=dict(id=789,title='P0 CA assignment 0123456789abcdef',dueMs=1797760800000))
rows=[]
for i,key in enumerate((str(uuid.uuid4()),assessment)):
    row=dict(boot=boot,assessment=key,started=100+i,completed=101+i)
    row['intentSha256']=c.digest(c.encode(c.read_intent(actors,row)))
    rows.append(row)
c.validate_reads(actors,rows,102)
expect=dict(journey=d.KEY,operation=d.OPERATION,site=site,planSha256='b'*64,boot=boot)
previous='initial';history=[]
for i in range(2):
    start=3600*i+1
    permit=c.encode(dict(expect,previous=previous,until=start+1000))
    intent=dict(expect,started=start,previous=previous,permitSha256=c.digest(permit))
    witness=dict(denied=403,expired=10+i,removed=20+i)
    written=d.complete(history,expect,c.digest(permit),start+100,witness,intent=intent)
    if not i:
        written['reconciled']=start+101
        first=c.encode(written)
    previous=c.digest(c.encode(written))
    history=d.window(c.encode(written),site)
for raw in (c.encode(actors),c.encode(dict(actorsSha256=c.digest(c.encode(actors)),completions=rows)),permit,c.encode(written),first):
    sys.stdout.buffer.write(raw)
`
	const challenge = "17a01bed-7433-4d23-9919-0674f41de938"
	out, err := exec.Command("python3", "-IB", "-c", generate, receiptBoot, challenge).Output()
	lines := bytes.SplitAfter(out, []byte("\n"))
	if err != nil || len(lines) != 6 {
		t.Fatal("receipt generation", err)
	}
	g := sandbox(t)
	const name = "var/lib/p0/ca-claims/" + decisionsID + ".last"
	path := filepath.Join(g.root, name)
	privateInput(t, g, name, string(lines[4]))
	var permit struct{ Previous string }
	if json.Unmarshal(lines[2], &permit) != nil {
		t.Fatal("malformed permit")
	}
	before, ok := priorGuard(path, true, permit.Previous)
	if !ok || !appendedGuard(before, lines[3]) || appendedGuard(before, lines[4]) ||
		appendedGuard(before, bytes.Replace(lines[3], []byte(`"reconciled": 102`), []byte(`"reconciled": 103`), 1)) {
		t.Fatal("guard must preserve the prior reconciled result")
	}
	if _, ok := priorGuard(path, true, "initial"); ok {
		t.Fatal("prior window ignored")
	}
	for _, older := range []string{"null", "{}"} {
		bad := strings.Replace(string(lines[4]), `"older": []`, `"older": `+older, 1)
		if os.Remove(path) != nil {
			t.Fatal("cannot replace fixture")
		}
		privateInput(t, g, name, bad)
		if _, ok := priorGuard(path, true, fmt.Sprintf("%x", sha256.Sum256([]byte(bad)))); ok {
			t.Fatal("invalid older array accepted")
		}
	}
	for _, invalid := range []string{`null`, `{"journey":"test"}`, `{"journey": "test", "started": 1}` + "\n", `{"journey": "a", "journey": "b"}` + "\n"} {
		if readIntentDigest([]byte(invalid), challenge, receiptBoot, 101) != "" {
			t.Fatal("reconstructed malformed enrollment")
		}
	}
	var written readReceipt
	if !receiptJSON(lines[1], &written) || !appendedRead(written.Rows[:1], lines[1]) ||
		appendedRead(written.Rows[1:], lines[1]) || appendedRead(nil, lines[1]) {
		t.Fatal("lost or substituted Python read history")
	}
	var prior []json.RawMessage
	for i := 0; i < historyCount; i++ {
		prior = append(prior, json.RawMessage(fmt.Sprintf(`{"reconciled":%d}`, i+1)))
	}
	window, _ := json.Marshal(readReceipt{written.Actors, append(prior[1:historyCount:historyCount], written.Rows[1])})
	if !appendedRead(prior, window) || appendedRead(prior[:historyCount-1], window) {
		t.Fatal("only the oldest completed row may rotate at capacity")
	}
	guardWindow, _ := json.Marshal(guardReceipt{Older: prior[1:]})
	if !appendedGuard(prior, guardWindow) || appendedGuard(prior[:historyCount-1], guardWindow) {
		t.Fatal("guard lost a non-eligible historical association")
	}
	if !committed(lines[1], lines[0], challenge, receiptBoot, 101, 102) || !committed(lines[3], lines[2], "", receiptBoot, 3601, 3701) {
		t.Fatal("unable to read Python receipts")
	}
	for _, altered := range []string{`"elapsed": 99`, `"elapsed": 101`, `"elapsed": -1`, `"elapsed": 7200`} {
		if committed(bytes.ReplaceAll(lines[3], []byte(`"elapsed": 100`), []byte(altered)), lines[2], "", receiptBoot, 3601, 3701) {
			t.Fatal("stale or inconsistent guard intent accepted")
		}
	}
	if committed(lines[1], lines[0], challenge, receiptBoot, 102, 102) || committed(lines[1], lines[0], challenge, receiptBoot, 101, 101) ||
		committed(lines[1], lines[2], challenge, receiptBoot, 101, 102) || committed(lines[3], lines[2], "", receiptBoot, 3702, 3702) ||
		committed(lines[3], lines[2], "", receiptBoot, 3601, 3700) || committed(lines[3], append(lines[2][:len(lines[2]):len(lines[2])], ' '), "", receiptBoot, 3601, 3701) {
		t.Fatal("out-of-window or unrelated receipt accepted")
	}
}

func TestUnknownManualSelection(t *testing.T) {
	g := sandbox(t)
	g.exclusive = "not-an-application"
	state := map[string]string{g.exclusive: "blocked"}
	g.functional(state)
	if state[g.exclusive] != "blocked" || g.execute([]string{"--manual", memID}, io.Discard) != 2 {
		t.Fatal("unregistered manual operation")
	}
}

func TestExclusiveCacheReplacement(t *testing.T) {
	g := sandbox(t)
	for _, args := range [][]string{{memID}, {"--disruptive", "provider.postgres"}, {"--all", valID}} {
		if g.execute(args, io.Discard) != 2 {
			t.Fatal("ambiguous disruption")
		}
	}
	g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
		if len(args) > 1 && args[1] == "/opt/ca/qualification/journey_core/installed.py" {
			t.Fatal("unexpected replacement")
		}
		return fail(ctx)
	}
	if g.execute([]string{"--disruptive", memID}, io.Discard) != 1 {
		t.Fatal("missing deployment")
	}
	for _, id := range []string{memID, valID, backupID, transferID} {
		checks := map[string]string{id: "blocked", "availability.p0v3-vm-" + strings.TrimPrefix(id, "provider."): "passed"}
		if id == backupID || id == transferID {
			for _, dep := range []string{"auth-gateway", "valkey", "caddy", "keycloak", "postgres", "qbittorrent", "qbittorrent-session"} {
				checks["availability.p0v3-vm-"+dep] = "passed"
			}
		}
		claim := filepath.Join(g.root, "var/lib/p0/ca-claims", id+".inflight")
		if err := os.MkdirAll(filepath.Dir(claim), 0700); err != nil {
			t.Fatal(err)
		}
		put(t, g, "var/lib/p0/ca-claims/"+id+".inflight", "uncertain")
		g.exclusive = ""
		g.functional(checks)
		if checks[id] != "unknown" {
			t.Fatal("timer hid an unresolved replacement")
		}
		put(t, g, "var/lib/p0/ca-claims/"+notebookID+".artifacts.pending", "uncertain")
		put(t, g, "var/lib/p0/ca-claims/"+draftID+".enrolling", "interrupted")
		checks[id], checks[notebookID], checks[draftID] = "blocked", "unavailable", "blocked"
		g.exclusive = id
		g.functional(checks)
		if checks[id] != "unknown" || checks[notebookID] != "unknown" || checks[draftID] != "unknown" {
			t.Fatal("unresolved cache operation")
		}
	}
}

func TestReturningClientRequiresGrantAndAllDependencies(t *testing.T) {
	g := sandbox(t)
	const query = "prometheus.query-window"
	const exporter = "node-exporter.scrape-exporter"
	const base = "run/p0-ca-grants/"
	if g.returning(query) != "blocked" {
		t.Fatal("uncommissioned login")
	}
	if err := os.Mkdir(filepath.Join(g.root, base), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(g.root, "var/lib/p0/ca-claims"), 0700); err != nil {
		t.Fatal(err)
	}
	claim := put(t, g, "var/lib/p0/ca-claims/"+query+".inflight", "unresolved before reboot")
	if g.returning(query) != "unknown" {
		t.Fatal("lost uncertain login after reboot")
	}
	privateInput(t, g, base+query+".json", "unread by runner")
	if g.returning(query) != "unknown" || os.Remove(claim) != nil {
		t.Fatal("grant delivery cleared durable fence")
	}
	if g.returning(query) != "blocked" {
		t.Fatal("a grant is not proof of commissioning")
	}
	privateInput(t, g, "var/lib/p0/ca-claims/"+query+".actors", enrollment(exporter))
	put(t, g, base+exporter+".inflight", "uncertain login")
	for _, path := range []string{"opt/ca/qualification/journey_core/installed.py", "usr/bin/python3", "usr/bin/podman", "usr/share/p0/ca-client.id", "usr/share/p0/ca-client.oci"} {
		if g.returning(query) != "unavailable" {
			t.Fatal("missing client runtime", path)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(g.root, path)), 0700); err != nil {
			t.Fatal(err)
		}
		put(t, g, path, "")
	}
	actors := filepath.Join(g.root, "var/lib/p0/ca-claims/"+query+".actors")
	if g.returning(query) != "unknown" || os.Remove(actors) != nil {
		t.Fatal("wrong enrolled journey")
	}
	privateInput(t, g, "var/lib/p0/ca-claims/"+query+".actors", enrollment(query))
	if os.Chmod(actors, 0600) != nil || g.returning(query) != "unknown" || os.Chmod(actors, 0400) != nil {
		t.Fatal("untrusted enrollment")
	}
	grant := filepath.Join(g.root, base+query+".json")
	if os.Chmod(grant, 0600) != nil || g.returning(query) != "unknown" || os.Chmod(grant, 0400) != nil {
		t.Fatal("untrusted grant")
	}
	checks := map[string]string{query: "blocked", exporter: "blocked", gatewayID: "blocked"}
	for _, u := range []string{"prometheus", "node-exporter", "caddy", "auth-gateway", "keycloak", "valkey", "postgres"} {
		checks["availability.p0v3-vm-"+u] = "passed"
	}
	calls := 0
	g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
		if program == "/usr/bin/python3" && args[1] == "/opt/ca/qualification/journey_core/installed.py" {
			calls++
			if args[2] != query {
				t.Fatal("uncertain login replayed")
			}
			committedRead(t, g, query, args[3])
			return fake(ctx, "verified "+query+" "+gatewayID+"\n")
		}
		return fail(ctx)
	}
	checks["availability.p0v3-vm-keycloak"] = "failed"
	g.functional(checks)
	if calls != 0 || checks[query] != "blocked" || checks[gatewayID] != "blocked" {
		t.Fatal(checks)
	}
	checks["availability.p0v3-vm-keycloak"] = "passed"
	g.functional(checks)
	if calls != 1 || checks[query] != "passed" || checks[exporter] != "unknown" || checks[gatewayID] != "passed" {
		t.Fatal(checks)
	}
	fileName := "var/lib/p0/ca-claims/" + query + ".reads"
	old := string(read(t, g, fileName, 0400))
	opened, err := os.Open(filepath.Join(g.root, fileName))
	if err != nil {
		t.Fatal(err)
	}
	info, err := opened.Stat()
	if err != nil || os.Rename(opened.Name(), opened.Name()+".displaced") != nil {
		t.Fatal("missing read receipt")
	}
	privateInput(t, g, fileName, old)
	if unchangedRecord(opened, info) != nil {
		t.Fatal("published receipt was replaced during independent readback")
	}
	opened.Close()
	for _, fault := range []string{"copy", "foreign", "changed", "recreated", "reconciled", "duplicate", "invalid", "intent", "dropped", "grant-replaced", "grant-modified"} {
		called := false
		g.command = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
			called = true
			committedRead(t, g, query, args[3])
			file := "var/lib/p0/ca-claims/" + query + ".reads"
			raw := string(read(t, g, file, 0400))
			switch fault {
			case "copy":
				raw = old
			case "intent":
				at := strings.Index(raw, `"intentSha256":"`) + len(`"intentSha256":"`)
				raw = raw[:at] + strings.Repeat("a", 64) + raw[at+64:]
			case "foreign":
				raw = strings.Replace(raw, receiptBoot, "b7fe5037-9701-47eb-a083-f132cb994e37", 1)
			case "grant-replaced":
				privateInput(t, g, base+query+".json.new", "unread by runner")
				if err := os.Rename(grant+".new", grant); err != nil {
					t.Fatal(err)
				}
			case "grant-modified":
				if err := os.Chtimes(grant, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
					t.Fatal(err)
				}
			case "recreated":
				name := "var/lib/p0/ca-claims/" + query + ".actors"
				privateInput(t, g, name+".new", enrollment(query))
				if err := os.Rename(filepath.Join(g.root, name+".new"), filepath.Join(g.root, name)); err != nil {
					t.Fatal(err)
				}
			case "changed":
				if os.Remove(filepath.Join(g.root, "var/lib/p0/ca-claims/"+query+".actors")) != nil {
					t.Fatal("missing enrollment")
				}
			case "reconciled":
				raw = strings.Replace(raw, `"started":`, `"reconciled":1,"started":`, 1)
			case "duplicate":
				raw = strings.Replace(raw, `"assessment":`, `"assessment":"stale","assessment":`, 1)
			case "invalid":
				raw = "wrong"
			}
			if fault != "dropped" {
				var prior readReceipt
				if !receiptJSON([]byte(old), &prior) {
					t.Fatal("bad original receipt")
				}
				raw = strings.Replace(raw, `"completions":[`, `"completions":[`+string(prior.Rows[0])+`,`, 1)
			}
			if err := os.Chmod(filepath.Join(g.root, file), 0600); err != nil {
				t.Fatal(err)
			}
			privateInput(t, g, file, raw)
			return fake(ctx, "verified "+query+" "+gatewayID+"\n")
		}
		if g.returning(query) != "unknown" || !called {
			t.Fatal("credited an unrelated receipt or never reached publication", fault)
		}
		if fault == "invalid" && g.returning(query) != "unknown" {
			t.Fatal("accepted a corrupt previous history")
		}
		if os.Remove(filepath.Join(g.root, fileName)) != nil {
			t.Fatal("missing test publication")
		}
		privateInput(t, g, fileName, old)
		if fault == "changed" {
			privateInput(t, g, "var/lib/p0/ca-claims/"+query+".actors", enrollment(query))
		}
	}
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return fake(ctx, "verified "+query+" "+gatewayID+"\n")
	}
	if g.returning(query) != "unknown" {
		t.Fatal("stale committed login")
	}
	pending := put(t, g, "var/lib/p0/ca-claims/"+query+".reads.pending", "torn")
	if g.returning(query) != "unknown" || os.Remove(pending) != nil {
		t.Fatal("incomplete read publication")
	}
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fake(ctx, "verified\n") }
	if g.returning(query) != "failed" {
		t.Fatal("missing browser witness")
	}
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		put(t, g, "var/lib/p0/ca-claims/"+query+".inflight", "incomplete")
		return fake(ctx, "verified "+query+" "+gatewayID+"\n")
	}
	if g.returning(query) != "unknown" {
		t.Fatal("incomplete logout cannot pass")
	}
	privateInput(t, g, base+assignmentID+".json", "scoped task login")
	if g.returning(assignmentID) != "blocked" {
		t.Fatal("uncommissioned task login")
	}
	privateInput(t, g, "var/lib/p0/ca-claims/"+assignmentID+".actors", enrollment(assignmentID))
	tasks := map[string]string{assignmentID: "blocked", gatewayID: "blocked", "donetick.complete-task": "blocked"}
	for _, unit := range []string{"postgres", "caddy", "donetick"} {
		tasks["availability.p0v3-vm-"+unit] = "passed"
	}
	g.command = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		if len(args) == 4 && args[2] == assignmentID {
			committedRead(t, g, assignmentID, args[3])
			return fake(ctx, "verified "+assignmentID+"\n")
		}
		return fail(ctx)
	}
	g.functional(tasks)
	if tasks[assignmentID] != "passed" || tasks[gatewayID] != "blocked" || tasks["donetick.complete-task"] != "blocked" {
		t.Fatal("read-only assignment incorrectly credited another behavior", tasks)
	}
	issues := map[string]string{issueID: "blocked", gatewayID: "blocked", "forgejo.collaborate": "blocked"}
	for _, unit := range []string{"postgres", "caddy", "forgejo"} {
		issues["availability.p0v3-vm-"+unit] = "passed"
	}
	privateInput(t, g, base+issueID+".json", "unread by runner")
	privateInput(t, g, "var/lib/p0/ca-claims/"+issueID+".actors", enrollment(issueID))
	g.command = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		if len(args) == 4 && args[2] == issueID {
			committedRead(t, g, issueID, args[3])
			return fake(ctx, "verified "+issueID+"\n")
		}
		return fail(ctx)
	}
	g.functional(issues)
	if issues[issueID] != "passed" || issues[gatewayID] != "blocked" || issues["forgejo.collaborate"] != "blocked" {
		t.Fatal("read-only issue check incorrectly credited another behavior", issues)
	}
	const corpus = "searxng.search-local"
	privateInput(t, g, "var/lib/p0/ca-claims/"+corpus+".actors", enrollment(corpus))
	privateInput(t, g, base+corpus+".json", "unread by runner")
	delete(checks, "availability.p0v3-vm-prometheus")
	checks[corpus], checks[gatewayID] = "blocked", "blocked"
	checks["availability.p0v3-vm-searxng"] = "passed"
	checks["availability.p0v3-vm-searxng-web"] = "failed"
	g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
		if program == "/usr/bin/python3" && args[1] == "/opt/ca/qualification/journey_core/installed.py" {
			calls++
			if args[2] != corpus {
				t.Fatal("unexpected grant execution")
			}
			committedRead(t, g, corpus, args[3])
			return fake(ctx, "verified "+corpus+" "+gatewayID+"\n")
		}
		return fail(ctx)
	}
	g.functional(checks)
	if calls != 1 || checks[corpus] != "blocked" || checks[gatewayID] != "blocked" {
		t.Fatal("missing web edge", checks)
	}
	checks["availability.p0v3-vm-searxng-web"] = "passed"
	g.functional(checks)
	if calls != 2 || checks[corpus] != "passed" || checks[gatewayID] != "passed" {
		t.Fatal("corpus should not depend on Prometheus", checks)
	}
	for _, id := range []string{"keycloak.return-to-consumer", rssID, dashboardID, hubID, notebookID, homeID, mediaID, draftID, homePhoneID, mediaPhoneID, socialPhoneID, filesPhoneID, collaborationID, completeTaskID, customerID, expenseID, importID, socialID, deliveryID, boardID, chatID, chatPhoneID, callID, callPhoneID, guardConsoleID, handbookID, filesID, officeID} {
		g.exclusive = ""
		privateInput(t, g, "var/lib/p0/ca-claims/"+id+".actors", enrollment(id))
		privateInput(t, g, base+id+".json", "unread by runner")
		state := map[string]string{id: "blocked", gatewayID: "blocked"}
		for _, unit := range []string{"postgres", "auth-gateway", "valkey", "keycloak", "caddy"} {
			state["availability.p0v3-vm-"+unit] = "passed"
		}
		dep, suffix, gateway := "prometheus", " "+gatewayID, "passed"
		if id == rssID {
			dep, suffix, gateway = "mastodon-rss-publisher", "", "blocked"
		} else if id == mediaID || id == mediaPhoneID {
			dep, suffix, gateway = "jellyfin", "", "blocked"
		} else if id == draftID || id == deliveryID {
			for _, unit := range []string{"sogod", "sogo-session", "mail", "memcached"} {
				state["availability.p0v3-vm-"+unit] = "passed"
			}
			dep, suffix, gateway = "groupware", "", "blocked"
		} else if id == filesID || id == filesPhoneID || id == officeID {
			if id == officeID {
				state["availability.p0v3-vm-onlyoffice-docservice"] = "passed"
				state["availability.p0v3-vm-onlyoffice-front"] = "passed"
			}
			for _, unit := range []string{"seafile-files", "seafile-backend", "mariadb"} {
				state["availability.p0v3-vm-"+unit] = "passed"
			}
			dep, suffix, gateway = "seafile-server", "", "blocked"
		} else if id == handbookID {
			dep, suffix, gateway = "wikijs", "", "blocked"
		} else if id == guardConsoleID {
			state["availability.p0v3-vm-guard"] = "passed"
			dep, suffix, gateway = "guard-decisions", "", "blocked"
		} else if id == chatID || id == chatPhoneID || id == callID || id == callPhoneID {
			if id == callID || id == callPhoneID {
				for _, unit := range []string{"livekit", "rtc-web", "rtc-authorizer"} {
					state["availability.p0v3-vm-"+unit] = "passed"
				}
			}
			state["availability.p0v3-vm-mas"] = "passed"
			state["availability.p0v3-vm-synapse"] = "passed"
			dep, suffix, gateway = "element-web", "", "blocked"
		} else if id == boardID {
			dep, suffix, gateway = "planka", "", "blocked"
		} else if id == socialID || id == socialPhoneID {
			state["availability.p0v3-vm-mastodon-redis-bridge"] = "passed"
			dep, suffix, gateway = "mastodon", "", "blocked"
		} else if id == expenseID || id == importID {
			for _, unit := range []string{"firefly-sso", "firefly-php", "firefly-importer", "firefly-importer-sso"} {
				state["availability.p0v3-vm-"+unit] = "passed"
			}
			dep, suffix, gateway = "firefly", "", "blocked"
		} else if id == customerID {
			for _, unit := range []string{"backend", "mariadb", "erp-redis-bridge"} {
				state["availability.p0v3-vm-"+unit] = "passed"
			}
			dep, suffix, gateway = "erp", "", "blocked"
		} else if id == completeTaskID {
			dep, suffix, gateway = "donetick", "", "blocked"
		} else if id == collaborationID {
			dep, suffix, gateway = "forgejo", "", "blocked"
		} else if id == homeID || id == homePhoneID {
			dep, suffix, gateway = "homeassistant", "", "blocked"
		} else if id == dashboardID {
			state["availability.p0v3-vm-prometheus"] = "passed"
			dep, suffix, gateway = "grafana", "", "blocked"
		} else if id == hubID || id == notebookID {
			state["availability.p0v3-vm-hub"] = "passed"
			state["availability.p0v3-vm-hub-controller"] = "passed"
			dep, suffix, gateway = "notelab", "", "blocked"
			if id == hubID {
				state["availability.p0v3-vm-alice"] = "passed"
				dep = "bob"
			}
		}
		calls = 0
		g.command = func(ctx context.Context, program string, args ...string) *exec.Cmd {
			if program == "/usr/bin/python3" && len(args) == 4 && args[2] == id {
				calls++
				committedRead(t, g, id, args[3])
				return fake(ctx, "verified "+id+suffix+"\n")
			}
			return fail(ctx)
		}
		if id == homePhoneID || id == mediaPhoneID || id == socialPhoneID || id == filesPhoneID || id == collaborationID || id == completeTaskID || id == customerID || id == expenseID || id == importID || id == socialID || id == deliveryID || id == boardID || id == chatID || id == chatPhoneID || id == callID || id == callPhoneID || id == guardConsoleID || id == handbookID || id == filesID || id == officeID {
			state["availability.p0v3-vm-"+dep] = "passed"
			g.functional(state)
			if calls != 0 || state[id] != "blocked" {
				t.Fatal("timer spent manual authority", id)
			}
			g.exclusive = id
			if id == guardConsoleID {
				g.functional(state)
				if calls != 0 || state[id] != "blocked" {
					t.Fatal("console login grant alone authorized a decision")
				}
				privateInput(t, g, base+id+".permit", "unread by runner")
			}
		}
		state["availability.p0v3-vm-"+dep] = "failed"
		g.functional(state)
		if calls != 0 || state[id] != "blocked" {
			t.Fatal("failed dependency did not block", id)
		}
		state["availability.p0v3-vm-"+dep] = "passed"
		g.functional(state)
		if calls != 1 || state[id] != "passed" || state[gatewayID] != gateway {
			t.Fatal("incorrect witness attribution", state)
		}
	}
}

func TestAtomicReportRedactionAndLock(t *testing.T) {
	g := sandbox(t)
	var out bytes.Buffer
	plan := `{"schema":1,"units":[{"name":"p0v3-vm-b"},{"name":"p0v3-vm-a"},{"name":"p0v3-vm-c"}],"functional":[]}`
	put(t, g, "usr/share/p0/assurance.json", plan)
	put(t, g, "usr/libexec/p0/vm-metrics", "")
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return fake(ctx, "sensitive observer data")
	}
	if g.run(&out) != 0 {
		t.Fatal("clean availability failed")
	}
	raw := read(t, g, "run/p0-ca.json", 0600)
	metrics := read(t, g, "run/p0-metrics/assurance.prom", 0644)
	lines := strings.Split(strings.TrimSpace(string(metrics)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "p0_ca_timestamp_seconds ") || !sort.StringsAreSorted(lines[1:]) {
		t.Fatal("unstable metric order")
	}
	var r result
	if json.Unmarshal(raw, &r) != nil || r.At > time.Now().Unix() || r.At == 0 || r.Plan != fmt.Sprintf("%x", sha256.Sum256([]byte(plan))) || r.Checks["availability.p0v3-vm-a"] != "passed" || !bytes.Equal(bytes.TrimSpace(out.Bytes()), raw) {
		t.Fatal("wrong evidence")
	}
	if strings.Contains(string(metrics)+out.String(), "sensitive") || !strings.Contains(string(metrics), `p0_ca_result{check="availability.p0v3-vm-a",status="passed"} 1`) {
		t.Fatal("unexpected telemetry")
	}
	lock, err := os.OpenFile(filepath.Join(g.root, "run/p0-ca.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	put(t, g, "usr/share/p0/assurance.json", "bad")
	out.Reset()
	if g.run(&out) != 2 || out.Len() != 0 || !bytes.Equal(raw, read(t, g, "run/p0-ca.json", 0600)) {
		t.Fatal("lock did not exclude another writer")
	}
	lock.Close()
	if g.run(&out) != 1 || !strings.Contains(out.String(), `"inventory":"unknown"`) || strings.Contains(string(read(t, g, "run/p0-metrics/assurance.prom", 0644)), "passed") {
		t.Fatal("stale report")
	}
	want := string(raw) + "\n" + out.String()
	if string(read(t, g, "run/p0-ca-history.jsonl", 0600)) != want {
		t.Fatal("missing assessment or duplicate from lock contention")
	}
}

func TestHistoryLimitsAndCustody(t *testing.T) {
	g := sandbox(t)
	path := filepath.Join(g.root, "run/p0-ca-history.jsonl")
	for i := 0; i <= historyCount; i++ {
		if err := history(path, []byte(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(read(t, g, "run/p0-ca-history.jsonl", 0600))), "\n")
	if len(lines) != historyCount || lines[0] != "1" || lines[len(lines)-1] != "168" {
		t.Fatal("history did not retain exactly the latest assessments")
	}
	big := bytes.Repeat([]byte{'1'}, historyBytes-1)
	if history(path, big) != nil || history(path, append(big, '2')) == nil || history(path, []byte("3")) != nil {
		t.Fatal("wrong byte limit")
	}
	if string(read(t, g, "run/p0-ca-history.jsonl", 0600)) != "3\n" {
		t.Fatal("partial record retained")
	}
	if err := os.WriteFile(path, []byte("broken\n"), 0600); err != nil || history(path, big) == nil {
		t.Fatal("invalid history silently rewritten")
	}
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil || g.run(io.Discard) != 2 {
		t.Fatal("truncated history silently rewritten")
	}
	if err := os.Link(path, path+".alias"); err != nil || history(path, big) == nil {
		t.Fatal("accepted linked history")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".alias", path); err != nil || history(path, big) == nil {
		t.Fatal("followed history symlink")
	}
}

func TestSiteHistoryBootBoundary(t *testing.T) {
	g := sandbox(t)
	const site = "bbde32d8-6c45-465c-b065-c44755e35b31\n"
	const boot = "939bd110-28d0-443a-92fc-481b600f6837\n"
	const again = "76373a37-3ecf-437b-ab7c-073d2466b1ae\n"
	const historyFile = "var/lib/p0/ca-history.jsonl"
	const bootFile = "proc/sys/kernel/random/boot_id"
	for _, dir := range []string{"var/lib/p0", filepath.Dir(bootFile)} {
		if err := os.MkdirAll(filepath.Join(g.root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	id := put(t, g, "var/lib/p0/site-id", site)
	if g.run(io.Discard) != 2 {
		t.Fatal("wrote to a site without a preparation receipt")
	}
	marker := put(t, g, "run/p0-ca-site", site)
	if g.run(io.Discard) != 2 {
		t.Fatal("accepted mutable marker")
	}
	for _, path := range []string{marker, id} {
		if err := os.Chmod(path, 0400); err != nil {
			t.Fatal(err)
		}
	}
	if g.run(io.Discard) != 2 {
		t.Fatal("missing boot ID")
	}
	put(t, g, bootFile, boot)
	put(t, g, "usr/share/p0/assurance.json", `{"schema":1,"units":[{"name":"p0v3-vm-a"}],"functional":[]}`)
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fake(ctx, "") }
	if g.run(io.Discard) != 0 {
		t.Fatal("initial assessment failed")
	}
	first := read(t, g, historyFile, 0600)
	var record siteRecord
	if json.Unmarshal(first, &record) != nil || record.Report.Checks["availability.p0v3-vm-a"] != "passed" ||
		record.Site != fmt.Sprintf("%x", sha256.Sum256([]byte(site))) || record.Boot != fmt.Sprintf("%x", sha256.Sum256([]byte(boot))) {
		t.Fatal("wrong origin")
	}
	if err := os.Remove(filepath.Join(g.root, "run/p0-ca-history.jsonl")); err != nil {
		t.Fatal(err)
	}
	put(t, g, bootFile, again)
	g.command = func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return fail(ctx) }
	var now bytes.Buffer
	if g.run(&now) != 1 || strings.Contains(now.String(), "passed") || !bytes.Equal(now.Bytes(), read(t, g, "run/p0-ca-history.jsonl", 0600)) {
		t.Fatal("prior success leaked across boots")
	}
	prior := read(t, g, historyFile, 0600)
	var last siteRecord
	if !bytes.HasPrefix(prior, first) || json.Unmarshal(prior[len(first):], &last) != nil || last.Boot == record.Boot ||
		last.Site != record.Site || last.Report.Checks["availability.p0v3-vm-a"] != "failed" {
		t.Fatal("missing previous boot or failed assessment")
	}
	for _, bad := range []string{`{}`, strings.Replace(string(first), record.Site, record.Boot, 1),
		strings.Replace(string(first), "passed", "other", 1), strings.Replace(string(first), "availability.", "bad:", 1),
		strings.Replace(string(first), "{", `{"unreviewed":1,`, 1)} {
		if record.accepts([]byte(strings.TrimSpace(bad))) {
			t.Fatal("foreign or malformed history accepted")
		}
	}
	put(t, g, historyFile+".pending", "interrupted")
	if g.run(io.Discard) != 2 || !bytes.Equal(prior, read(t, g, historyFile, 0600)) {
		t.Fatal("interrupted publication overwritten")
	}
	if err := os.Remove(id); err != nil {
		t.Fatal(err)
	}
	if g.retain(record.Report) == nil {
		t.Fatal("missing site identity accepted")
	}
	if err := os.Chmod(filepath.Dir(id), 0777); err != nil {
		t.Fatal(err)
	}
	if g.retain(record.Report) == nil {
		t.Fatal("unsafe site directory")
	}
	if durable(filepath.Join(g.root, "absent/test"), first, 0600) == nil || durable(filepath.Dir(id), first, 0600) == nil {
		t.Fatal("missing parent or failed rename ignored")
	}
}

func TestPublicationErrors(t *testing.T) {
	g := sandbox(t)
	if g.run(io.Discard) != 1 {
		t.Fatal("missing inventory passed")
	}
	var b bytes.Buffer
	put(t, g, "usr/libexec/p0/vm-metrics", "")
	if err := os.Remove(filepath.Join(g.root, "run/p0-metrics")); err != nil {
		t.Fatal(err)
	}
	if g.run(&b) != 2 || b.Len() > 0 {
		t.Fatal("ignored metrics failure")
	}
	if err := os.Remove(filepath.Join(g.root, "run/p0-ca.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(g.root, "run/p0-ca.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if g.run(&b) != 2 {
		t.Fatal("ignored rename failure")
	}
	if entries, _ := filepath.Glob(filepath.Join(g.root, "run/.ca-*")); len(entries) != 0 {
		t.Fatal("orphaned temporary report")
	}
	if err := os.RemoveAll(filepath.Join(g.root, "run")); err != nil {
		t.Fatal(err)
	}
	if g.run(&b) != 2 {
		t.Fatal("ignored lock failure")
	}
}
