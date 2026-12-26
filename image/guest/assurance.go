// Services-local assurance. Never give availability observations journey credit.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type unit struct {
	Name      string
	Readiness []string
}
type inventory struct {
	Schema     int
	Units      []unit
	Functional []struct{ ID, Client string }
}
type result struct {
	Plan   string            `json:"planSha256"`
	At     int64             `json:"timestamp"`
	Checks map[string]string `json:"checks"`
}

var label = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,100}$`)
var androidDigest = regexp.MustCompile(`^[0-9a-f]{64}\n$`)
var daemon = regexp.MustCompile(`^(p0v3-vm-[a-z][a-z0-9-]{0,39}|p0-domain-edge)$`)

// Tests supply a private filesystem and fake peers. None of these paths or
// transports can be selected by a caller, the environment or a site policy.
type guest struct {
	root       string
	command    func(context.Context, string, ...string) *exec.Cmd
	transport  http.RoundTripper
	interfaces func() ([]net.Interface, error)
	addresses  func(*net.Interface) ([]net.Addr, error)
	exclusive  string
}

func localGuest() guest {
	return guest{"/", exec.CommandContext, &http.Transport{DisableKeepAlives: true}, net.Interfaces, (*net.Interface).Addrs, ""}
}

func (g guest) observe(u unit) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Run guest-ready under timeout to bound its children as well as its polling loop.
	if g.command(ctx, "/usr/bin/systemctl", "is-active", "--quiet", u.Name+".service").Run() != nil {
		return "failed"
	}
	args := []string{"-k", "1", "12", "/usr/libexec/p0/guest-ready", u.Name}
	if len(u.Readiness) > 0 && g.command(ctx, "/usr/bin/timeout", append(args, u.Readiness...)...).Run() != nil {
		return "failed"
	}
	return "passed"
}

// Independent observations must never overwrite a declared journey result.
func reserved(id string) bool {
	switch id {
	case "functional.inventory", "workplace.local-link", laneReadID, "prometheus.api-window", "node-exporter.target",
		"postgres.temp-transaction", "memcached.isolation", "valkey.health-denial", "valkey.persistence-policy", "mariadb.office-isolation":
		return true
	}
	return strings.HasPrefix(id, "availability.") || strings.HasPrefix(id, "postgres.binding-")
}

func (g guest) assess(data []byte, probe func(unit) string) result {
	r := result{Plan: fmt.Sprintf("%x", sha256.Sum256(data)), At: time.Now().Unix(), Checks: map[string]string{"inventory": "unknown"}}
	var p inventory
	if json.Unmarshal(data, &p) != nil || p.Schema != 1 || len(p.Units) == 0 {
		return r
	}
	checks := map[string]string{}
	for _, u := range p.Units {
		key := "availability." + u.Name
		args := u.Readiness
		valid := len(args) == 0 || len(args) == 3 && args[0] == "http" || len(args) > 1 && args[0] == "exec"
		if !daemon.MatchString(u.Name) || checks[key] != "" || !valid {
			return r
		}
		checks[key] = "unknown"
	}
	for _, c := range p.Functional {
		if !label.MatchString(c.ID) || checks[c.ID] != "" || c.Client == "" || reserved(c.ID) {
			return r
		}
		// An unported functional driver is a coverage gap, not an absent service.
		checks[c.ID] = "blocked"
		if c.Client == "stock-android" {
			// The emulator is not distributed with Services. Detect absent
			// commissioning separately from a present but unexecuted client.
			pin, _ := os.ReadFile(filepath.Join(g.root, "usr/share/p0/ca-android.sha256"))
			if !androidDigest.Match(pin) || syscall.Access(filepath.Join(g.root, "dev/kvm"), 6) != nil ||
				syscall.Access(filepath.Join(g.root, "dev/disk/by-id/virtio-p0-ca-android"), 4) != nil {
				checks[c.ID] = "unavailable"
			}
		}
	}
	if p.Functional == nil {
		checks["functional.inventory"] = "unknown"
	}
	for _, u := range p.Units {
		checks["availability."+u.Name] = probe(u)
	}
	r.Checks = checks
	return r
}

func atomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ca-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Check the API independently of the UI and its login. An active unit, a
// successful HTTP response and a fresh series are three different claims.
func window(body []byte, end int64) bool {
	var reply struct {
		Status string
		Data   struct {
			ResultType string
			Result     []struct {
				Metric map[string]string
				Values [][]json.RawMessage
			}
		}
	}
	if json.Unmarshal(body, &reply) != nil || reply.Status != "success" || reply.Data.ResultType != "matrix" || len(reply.Data.Result) != 1 {
		return false
	}
	series := reply.Data.Result[0]
	labels := series.Metric
	if len(labels) != 3 || labels["__name__"] != "process_cpu_seconds_total" || labels["job"] != "prometheus" || labels["instance"] != "prometheus:9090" || len(series.Values) == 0 {
		return false
	}
	last := float64(end - 60)
	for _, pair := range series.Values {
		var stamp float64
		var text string
		if len(pair) != 2 || json.Unmarshal(pair[0], &stamp) != nil || stamp <= last || stamp > float64(end) || json.Unmarshal(pair[1], &text) != nil {
			return false
		}
		v, err := strconv.ParseFloat(text, 64)
		if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
		last = stamp
	}
	return true
}

func (g guest) prometheus(path string, valid func([]byte, int64) bool) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	output, err := g.command(ctx, "/usr/bin/podman", "inspect", "--type", "container", "--format", "{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}", "p0v3-vm-prometheus").Output()
	if err != nil {
		return "failed"
	}
	end := time.Now().Unix()
	if path == "query" {
		expr := fmt.Sprintf(`process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}[1m] @ %d`, end)
		path += "?query=" + url.QueryEscape(expr)
	}
	client := http.Client{Transport: g.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, addr := range strings.Fields(string(output)) {
		ip := net.ParseIP(addr)
		if ip.To4() == nil || !ip.IsPrivate() {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+ip.String()+":9090/api/v1/"+path, nil)
		if err != nil {
			return "failed"
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		resp.Body.Close()
		if err == nil && len(body) <= 65536 && resp.StatusCode == 200 && valid(body, end) {
			return "passed"
		}
		return "failed"
	}
	return "failed"
}

// The image's roster requirement is intent, not proof of commissioning.
// Observe the private link locally without opening SSH on the Services NIC.
func (g guest) workplaceLink() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	roster, err := g.command(ctx, "/usr/libexec/p0/site-commission", "value", "/var/lib/p0", "workplace-roster").Output()
	if err != nil || string(roster) != "enrolled" {
		return "unknown"
	}
	links, err := g.interfaces()
	if err != nil {
		return "unknown"
	}
	for _, link := range links {
		if link.HardwareAddr.String() != "52:54:00:50:00:03" || link.Flags&net.FlagRunning == 0 {
			continue
		}
		addresses, err := g.addresses(&link)
		if err != nil {
			return "unknown"
		}
		for _, address := range addresses {
			if address.String() == "10.77.0.1/30" {
				return "passed"
			}
		}
	}
	return "failed"
}

func exporter(body []byte, end int64) bool {
	var reply struct {
		Status string
		Data   struct {
			ActiveTargets []struct {
				ScrapePool, ScrapeURL, Health string
				LastError                     *string
				LastScrape                    time.Time
				Labels                        map[string]string
			}
		}
	}
	if json.Unmarshal(body, &reply) != nil || reply.Status != "success" || len(reply.Data.ActiveTargets) != 1 {
		return false
	}
	t := reply.Data.ActiveTargets[0]
	return t.ScrapePool == "node-exporter" && t.Labels["job"] == "node-exporter" && t.Labels["instance"] == "node-exporter:9100" &&
		t.ScrapeURL == "http://node-exporter:9100/metrics" && t.Health == "up" && t.LastError != nil && *t.LastError == "" &&
		t.LastScrape.Unix() > end-60 && t.LastScrape.Unix() <= end+1
}

// The only writes are to a session-private temporary relation. No persistent
// table, identifier, retry or recovery job. Disconnect drops the relation even
// on timeout. The reads occur *after* the transaction boundaries.
const transaction = `SET statement_timeout = '3s';
SET lock_timeout = '1s';
SET idle_in_transaction_session_timeout = '5s';
SET search_path = pg_catalog;
BEGIN;
CREATE TEMP TABLE ca_probe (n integer) ON COMMIT PRESERVE ROWS;
INSERT INTO pg_temp.ca_probe VALUES (1);
COMMIT;
SELECT count(*)=1 AND min(n)=1 FROM pg_temp.ca_probe;
BEGIN;
INSERT INTO pg_temp.ca_probe VALUES (2);
ROLLBACK;
SELECT count(*)=1 AND max(n)=1 FROM pg_temp.ca_probe;
`

func (g guest) postgres() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := g.command(ctx, "/usr/bin/podman", "exec", "-i", "--user", "999", "p0v3-vm-postgres", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres")
	cmd.Stdin = strings.NewReader(transaction)
	if output, err := cmd.Output(); err != nil || string(output) != "t\nt\n" {
		return "failed"
	}
	return "passed"
}

// Verify the health user's real ACL. An empty key, an authentication failure
// and a connection error are not authorization denials. No reply leaves Valkey.
const denial = `export REDISCLI_AUTH="$VALKEY_HEALTH_PASSWORD"
cli() { valkey-cli --raw --user health -h 127.0.0.1 "$@"; }
test "$(cli PING)" = PONG
reply=$(cli GET p0:assurance:permission)
case "$reply" in 'NOPERM '*) exit 0;; *) exit 1;; esac`

func (g guest) valkey() string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if g.command(ctx, "/usr/bin/podman", "exec", "p0v3-vm-valkey", "/bin/sh", "-ec", denial).Run() != nil {
		return "failed"
	}
	return "passed"
}

const gatewayID = "provider.keycloak-auth-gateway"
const rssID = "provider.mastodon-rss-publisher"
const dashboardID = "grafana.save-dashboard"
const backupID = "kopia.verify-repository"
const transferID = "qbittorrent.manage-tags"
const mediaID = "jellyfin.play-resume"
const homeID = "homeassistant.toggle-virtual"
const homePhoneID = "homeassistant.phone-trigger"
const mediaPhoneID = "jellyfin.phone-play"
const draftID = "sogo.save-draft"
const hubID = "jupyterhub.isolate-workspace"
const notebookID = "jupyter-notebook.execute-notebook"
const decisionsID = "crowdsec.native-decisions"
const assignmentID = "donetick.read-assignment"
const completeTaskID = "donetick.complete-task"
const customerID = "erpnext.create-customer"
const expenseID = "firefly-iii.record-expense"
const importID = "firefly-iii.import-once"
const socialID = "mastodon.private-mention"
const socialPhoneID = "mastodon.phone-mention"
const deliveryID = "mailserver.local-delivery"
const boardID = "planka.move-card"
const guardConsoleID = "crowdsec.decide-address"
const callID = "livekit.peer-call"
const callPhoneID = "livekit.phone-call"
const chatID = "element.encrypted-reply"
const chatPhoneID = "element.phone-reply"
const handbookID = "wikijs.publish-revision"
const filesID = "seafile.share-revoke"
const filesPhoneID = "seafile.phone-transfer"
const officeID = "onlyoffice.coedit"

var filesDeps = []string{"seafile-server", "seafile-files", "seafile-backend", "mariadb", "valkey", "caddy", "keycloak", "postgres"}

var mailDeps = []string{"groupware", "sogod", "sogo-session", "mail", "memcached", "caddy", "keycloak", "postgres"}

// A manual selector is valid only when its complete dependency list is known.
var financeDeps = []string{"firefly", "firefly-sso", "firefly-php", "firefly-importer", "firefly-importer-sso", "caddy", "keycloak", "postgres"}
var manualDeps = map[string][]string{
	filesID:         filesDeps,
	filesPhoneID:    filesDeps,
	officeID:        append([]string{"onlyoffice-docservice", "onlyoffice-front"}, filesDeps...),
	handbookID:      {"wikijs", "caddy", "keycloak", "postgres"},
	guardConsoleID:  {"guard", "guard-decisions", "auth-gateway", "caddy", "keycloak", "postgres"},
	callID:          {"livekit", "rtc-authorizer", "rtc-web", "element-web", "mas", "synapse", "caddy", "keycloak", "postgres"},
	callPhoneID:     {"livekit", "rtc-authorizer", "rtc-web", "element-web", "mas", "synapse", "caddy", "keycloak", "postgres"},
	chatPhoneID:     {"element-web", "mas", "synapse", "caddy", "keycloak", "postgres"},
	chatID:          {"element-web", "mas", "synapse", "caddy", "keycloak", "postgres"},
	boardID:         {"planka", "caddy", "keycloak", "postgres"},
	deliveryID:      mailDeps,
	backupID:        {"auth-gateway", "valkey", "caddy", "keycloak", "postgres"},
	expenseID:       financeDeps,
	importID:        financeDeps,
	customerID:      {"erp", "backend", "mariadb", "erp-redis-bridge", "auth-gateway", "valkey", "caddy", "keycloak", "postgres"},
	completeTaskID:  {"donetick", "auth-gateway", "valkey", "caddy", "keycloak", "postgres"},
	collaborationID: {"forgejo", "caddy", "keycloak", "postgres"},
	homePhoneID:     {"homeassistant", "caddy", "keycloak", "postgres"},
	mediaPhoneID:    {"jellyfin", "caddy", "keycloak", "postgres"},
	transferID:      {"qbittorrent", "qbittorrent-session", "caddy", "keycloak", "postgres"},
	socialPhoneID:   {"mastodon", "mastodon-redis-bridge", "valkey", "caddy", "keycloak", "postgres"},
	socialID:        {"mastodon", "mastodon-redis-bridge", "valkey", "caddy", "keycloak", "postgres"},
}

const issueID = "forgejo.read-issue"
const collaborationID = "forgejo.collaborate"
const laneReadID = "workplace.read-lane"

// The coordinator checks the latest committed association independently of
// installed.py's exit status. It never opens a returning user's login grant.
// The guard's one-use permit contains no credentials.
func privateRecord(path string, limit int64, prior os.FileInfo) []byte {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != 0400 || info.Size() <= 0 || info.Size() > limit || os.SameFile(prior, info) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil
	}
	return unchangedRecord(f, info)
}

func unchangedRecord(f *os.File, info os.FileInfo) []byte {
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	current, statErr := os.Lstat(f.Name())
	if err != nil || statErr != nil || int64(len(data)) != info.Size() || !os.SameFile(info, current) ||
		info.Sys().(*syscall.Stat_t).Ctim != current.Sys().(*syscall.Stat_t).Ctim {
		return nil
	}
	return data
}

// Python publishes sorted fields with spaces. Check the exact current schema
// after removing insignificant whitespace; duplicate and reconciled fields
// must not be interpreted as a new success. Python validates older rows;
// the coordinator checks that publication preserves the retained prefix.
func receiptJSON(raw []byte, target any) bool {
	if json.Unmarshal(raw, target) != nil {
		return false
	}
	canonical, _ := json.Marshal(target)
	var compact bytes.Buffer
	return json.Compact(&compact, raw) == nil && bytes.Equal(compact.Bytes(), canonical)
}

type readCompletion struct {
	Assessment string `json:"assessment"`
	Boot       string `json:"boot"`
	Completed  int64  `json:"completed"`
	Intent     string `json:"intentSha256"`
	Started    int64  `json:"started"`
}

type readReceipt struct {
	Actors string            `json:"actorsSha256"`
	Rows   []json.RawMessage `json:"completions"`
}

type guardReceipt struct {
	Actor     string            `json:"actor"`
	Boot      string            `json:"boot"`
	Completed int64             `json:"completed"`
	Denied    int               `json:"denied"`
	Elapsed   int64             `json:"elapsed"`
	Expired   int64             `json:"expired"`
	Intent    string            `json:"intentSha256"`
	Journey   string            `json:"journey"`
	Older     []json.RawMessage `json:"older"`
	Permit    string            `json:"permitSha256"`
	Plan      string            `json:"planSha256"`
	Removed   int64             `json:"removed"`
	Site      string            `json:"site"`
}

// The enrollment is a sorted Python JSON object. Reuse its exact nested
// values (including assignment timestamps) rather than round-tripping through
// floating point or assuming a particular application schema. Reconstruct the
// durable intent independently, using the coordinator's challenge and boot.
func readIntentDigest(binding []byte, challenge, boot string, started int64) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(binding, &fields) != nil || fields["journey"] == nil || fields["assessment"] != nil || fields["started"] != nil || fields["boot"] != nil {
		return ""
	}
	parts := make([]string, 0, len(fields)+3)
	for name, value := range fields {
		parts = append(parts, strconv.Quote(name)+": "+string(value))
	}
	encode := func() string {
		sort.Strings(parts)
		return "{" + strings.Join(parts, ", ") + "}\n"
	}
	if encode() != string(binding) {
		return ""
	}
	parts = append(parts, `"assessment": `+strconv.Quote(challenge), `"boot": `+strconv.Quote(boot), `"started": `+strconv.FormatInt(started, 10))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(encode())))
}

// Recreate the exact credential-free intent published before either native
// decision. The bounded elapsed seconds keep 168 pairs within 96 KiB.
func guardIntentDigest(row guardReceipt, previous string) string {
	intent := fmt.Sprintf(`{"boot": %q, "journey": %q, "operation": "synthetic-decisions-once", "permitSha256": %q, "planSha256": %q, "previous": %q, "site": %q, "started": %d}`+"\n",
		row.Boot, decisionsID, row.Permit, row.Plan, previous, row.Site, row.Completed-row.Elapsed)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(intent)))
}

func committed(raw, binding []byte, challenge, boot string, started, now int64) bool {
	pin := fmt.Sprintf("%x", sha256.Sum256(binding))
	if challenge == "" {
		var row guardReceipt
		var permit struct {
			Boot, Site, Journey, Operation, Previous string
			Plan                                     string `json:"planSha256"`
			Until                                    int64
		}
		return json.Unmarshal(binding, &permit) == nil && permit.Operation == "synthetic-decisions-once" &&
			permit.Boot == boot && permit.Journey == decisionsID && receiptJSON(raw, &row) &&
			row.Older != nil && len(row.Older) < historyCount && row.Completed < permit.Until &&
			row.Journey == decisionsID && row.Actor == "p0-local-agent" && row.Permit == pin && row.Boot == boot &&
			row.Site == permit.Site && row.Plan == permit.Plan && uuidLine.MatchString(row.Site+"\n") &&
			digest.MatchString(row.Plan) && (permit.Previous == "initial" || digest.MatchString(permit.Previous)) &&
			row.Completed >= started && row.Completed <= now && row.Elapsed >= 0 && row.Elapsed < 7200 &&
			row.Completed-row.Elapsed >= started && row.Intent == guardIntentDigest(row, permit.Previous) &&
			(row.Denied == 401 || row.Denied == 403) &&
			row.Expired > 0 && row.Removed > 0 && row.Expired != row.Removed
	}
	var receipt readReceipt
	var row readCompletion
	return receiptJSON(raw, &receipt) && receipt.Actors == pin && len(receipt.Rows) > 0 && len(receipt.Rows) <= historyCount &&
		receiptJSON(receipt.Rows[len(receipt.Rows)-1], &row) && row.Assessment == challenge && row.Boot == boot &&
		started <= row.Started && row.Started <= row.Completed && row.Completed <= now &&
		row.Intent != "" && row.Intent == readIntentDigest(binding, challenge, boot, row.Started)
}

// Require exactly one append. Reconciled entries are not new completions,
// but until they age out they must survive byte-for-byte like any other row.
func appendedRead(before []json.RawMessage, raw []byte) bool {
	var after readReceipt
	if len(before) == historyCount {
		before = before[1:]
	}
	if !receiptJSON(raw, &after) || len(after.Rows) != len(before)+1 {
		return false
	}
	for i, row := range before {
		if !bytes.Equal(row, after.Rows[i]) {
			return false
		}
	}
	return true
}

// A guard permit commits to the entire prior window. Capture that window
// before launching the writer. The previous top-level result (including any
// reconciliation) becomes the last historical row, without its older array.
func priorGuard(path string, exists bool, previous string) ([]json.RawMessage, bool) {
	if !exists {
		return nil, previous == "initial"
	}
	raw := privateRecord(path, 96<<10, nil)
	var fields map[string]json.RawMessage
	if raw == nil || previous != fmt.Sprintf("%x", sha256.Sum256(raw)) || !receiptJSON(raw, &fields) ||
		string(fields["journey"]) != strconv.Quote(decisionsID) {
		return nil, false
	}
	var rows []json.RawMessage
	if older, ok := fields["older"]; ok {
		if json.Unmarshal(older, &rows) != nil || rows == nil || len(rows) >= historyCount {
			return nil, false
		}
		delete(fields, "older")
	}
	latest, _ := json.Marshal(fields)
	return append(rows, latest), true
}

// The timer is activation-relative, the permit cooldown is completion-relative.
// Do not spend a one-shot grant on early activation. The worker still validates
// the entire window under its own fence immediately before consuming authority.
func guardEligibility(rows []json.RawMessage, now int64) string {
	if len(rows) == 0 {
		return ""
	}
	var row struct{ Completed, Reconciled int64 }
	if json.Unmarshal(rows[len(rows)-1], &row) != nil || row.Completed <= 0 || row.Completed > now || row.Reconciled > now {
		return "unknown"
	}
	if now-row.Completed < 3600 {
		return "blocked"
	}
	return ""
}

func appendedGuard(before []json.RawMessage, raw []byte) bool {
	var after guardReceipt
	if len(before) == historyCount {
		before = before[1:]
	}
	if !receiptJSON(raw, &after) || after.Older == nil || len(after.Older) != len(before) {
		return false
	}
	// Marshal both to normalize Python's spaces on the formerly top-level row.
	for i, row := range before {
		want, _ := json.Marshal(row)
		got, _ := json.Marshal(after.Older[i])
		if !bytes.Equal(want, got) {
			return false
		}
	}
	return true
}

// The coordinator never parses returning credentials. The client moves the
// same grant into a hold and back, so ctime changes but mtime must not.
func readGrantInfo(path string) os.FileInfo {
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0400 || info.Size() < 1 || info.Size() > 4096 ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil
	}
	return info
}

func (g guest) fenced(id string) bool {
	claim := filepath.Join(g.root, "var/lib/p0/ca-claims", id)
	for _, path := range []string{
		filepath.Join(g.root, "run/p0-ca-grants", id+".inflight"),
		claim + ".inflight", claim + ".pending", claim + ".reads.pending", claim + ".artifacts.pending", claim + ".enrolling",
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func (g guest) returning(id string) string {
	base := filepath.Join(g.root, "run/p0-ca-grants", id)
	// A reboot discards /run, not an attempt whose outcome is unknown.
	claims := filepath.Join(g.root, "var/lib/p0/ca-claims", id)
	const client = "/opt/ca/qualification/journey_core/installed.py"
	required := []string{base + ".json"}
	if id == guardConsoleID {
		required = append(required, base+".permit")
	}
	programs := []string{client, "/usr/bin/python3"}
	expect := "verified " + id
	if id != decisionsID {
		required = append(required, claims+".actors")
		programs = append(programs, "/usr/bin/podman")
		if id != rssID && id != memID && id != valID {
			programs = append(programs, "/usr/share/p0/ca-client.id", "/usr/share/p0/ca-client.oci")
		}
		switch id {
		case "prometheus.query-window", "node-exporter.scrape-exporter", "searxng.search-local", "keycloak.return-to-consumer":
			expect += " " + gatewayID
		}
	}
	fenced := func() bool { return g.fenced(id) }
	bindingPath, receiptPath, limit := base+".json", claims+".last", int64(96<<10)
	if id != decisionsID {
		bindingPath, receiptPath, limit = claims+".actors", claims+".reads", 64<<10
	}
	prior, statErr := os.Lstat(receiptPath)
	if (statErr != nil && !os.IsNotExist(statErr)) || fenced() {
		return "unknown"
	}
	for _, path := range required {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return "blocked"
		}
	}
	for _, path := range programs {
		if info, err := os.Stat(filepath.Join(g.root, path)); err != nil || !info.Mode().IsRegular() {
			return "unavailable"
		}
	}
	args := []string{"-IB", client, id}
	challenge := ""
	if id != decisionsID {
		var nonce [16]byte
		rand.Read(nonce[:])
		nonce[6] = nonce[6]&15 | 64
		nonce[8] = nonce[8]&63 | 128
		challenge = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
		args = append(args, challenge)
	}
	// The enrollment is immutable across a read. Recreating it with the same
	// bytes must not authorize finishing an attempt under a new enrollment.
	original, _ := os.Lstat(bindingPath)
	binding := privateRecord(bindingPath, 4096, nil)
	boot, _ := os.ReadFile(filepath.Join(g.root, "proc/sys/kernel/random/boot_id"))
	if original == nil || binding == nil || !uuidLine.Match(boot) {
		return "unknown"
	}
	var scope struct{ Journey, Previous string }
	if json.Unmarshal(binding, &scope) != nil || scope.Journey != id {
		return "unknown"
	}
	var grant os.FileInfo
	if id != decisionsID {
		grant = readGrantInfo(base + ".json")
		if grant == nil {
			return "unknown"
		}
	}
	var previous readReceipt
	var guardRows []json.RawMessage
	if id == decisionsID {
		var ok bool
		guardRows, ok = priorGuard(receiptPath, prior != nil, scope.Previous)
		if !ok {
			return "unknown"
		}
		if status := guardEligibility(guardRows, time.Now().Unix()); status != "" {
			return status
		}
	} else if prior != nil {
		if !receiptJSON(privateRecord(receiptPath, limit, nil), &previous) || len(previous.Rows) == 0 ||
			len(previous.Rows) > historyCount || previous.Actors != fmt.Sprintf("%x", sha256.Sum256(binding)) {
			return "unknown"
		}
	}
	started := time.Now().Unix()
	limitTime := 9 * time.Minute
	if id == homePhoneID || id == mediaPhoneID || id == socialPhoneID || id == filesPhoneID || id == chatPhoneID || id == callPhoneID || id == callID {
		limitTime = 45 * time.Minute // Networkless setup, one cold clone and teardown; never the timer.
	} else if id == chatID || id == hubID || id == notebookID || id == mediaID || id == collaborationID || id == importID {
		limitTime = 11 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limitTime)
	if g.root == "/" && (id == rssID || id == memID || id == valID) && os.Getenv("P0_PROVIDER_WATCH") == "1" {
		// Only the coordinated observer binds this service to its live proof
		// relay. Never remove the installed timer's ordinary fallback.
		cancel()
		fd, err := syscall.Open("/run/p0-observe/proofs", syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "unknown"
		}
		var st syscall.Stat_t
		err = syscall.Fstat(fd, &st)
		syscall.Close(fd)
		if err != nil || st.Uid != 0 || st.Mode != syscall.S_IFIFO|0600 {
			return "unknown"
		}
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()
	cmd := g.command(ctx, "/usr/bin/python3", args...)
	out, err := cmd.Output()
	if fenced() {
		return "unknown"
	}
	if err != nil || string(out) != expect+"\n" {
		return "failed"
	}
	if id == decisionsID {
		if _, err := os.Lstat(bindingPath); !os.IsNotExist(err) {
			return "unknown"
		}
	} else {
		restored := readGrantInfo(base + ".json")
		if restored == nil || !os.SameFile(grant, restored) || grant.Size() != restored.Size() || !grant.ModTime().Equal(restored.ModTime()) {
			return "unknown"
		}
		current := privateRecord(bindingPath, 4096, nil)
		info, err := os.Lstat(bindingPath)
		if err != nil || !os.SameFile(original, info) || !bytes.Equal(binding, current) ||
			original.Sys().(*syscall.Stat_t).Ctim != info.Sys().(*syscall.Stat_t).Ctim {
			return "unknown"
		}
	}
	raw := privateRecord(receiptPath, limit, prior)
	if !committed(raw, binding, challenge, strings.TrimSuffix(string(boot), "\n"), started, time.Now().Unix()) ||
		(id == decisionsID && !appendedGuard(guardRows, raw)) ||
		(id != decisionsID && !appendedRead(previous.Rows, raw)) || fenced() {
		return "unknown"
	}
	return "passed"
}

func (g guest) database(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := g.command(ctx, "/usr/bin/python3", "-IB", "/usr/libexec/p0/ca/ca-database.py", name)
	out, err := cmd.Output()
	if os.IsNotExist(err) {
		return "unavailable"
	}
	if err != nil || string(out) != "verified\n" {
		return "failed"
	}
	return "passed"
}

func (g guest) functional(checks map[string]string) {
	// A different selection or an unavailable dependency cannot clear a
	// previous uncertainty. Inspect fences only; do not consume authority.
	defer func() {
		for id, status := range checks {
			if (status == "blocked" || status == "unavailable") && label.MatchString(id) && !reserved(id) && g.fenced(id) {
				checks[id] = "unknown"
			}
		}
	}()
	if _, ok := checks["workplace.lifecycle"]; ok && g.exclusive == "" {
		checks["workplace.local-link"] = g.workplaceLink()
		checks[laneReadID] = "blocked"
		if checks["workplace.local-link"] == "passed" {
			checks[laneReadID] = g.returning(laneReadID)
		}
	}
	// Only fixed, reviewed probes can run. Missing units are not applicable;
	// stopped units block their dependants without erasing the failed unit.
	probe := func(id string, run func() string, units ...string) {
		// Check the complete selection before considering dependency health.
		for _, unit := range units {
			if _, ok := checks["availability.p0v3-vm-"+unit]; !ok {
				return
			}
		}
		for _, unit := range units {
			if checks["availability.p0v3-vm-"+unit] != "passed" {
				checks[id] = "blocked"
				return
			}
		}
		checks[id] = run()
	}
	// A controlled activation must not also spend ordinary application grants.
	if id := g.exclusive; id != "" {
		if checks[id] == "blocked" {
			deps := manualDeps[id]
			if id == memID || id == valID {
				deps = []string{strings.TrimPrefix(id, "provider.")}
			}
			if len(deps) == 0 {
				return
			}
			probe(id, func() string { return g.returning(id) }, deps...)
		}
		return
	}
	probe("prometheus.api-window", func() string { return g.prometheus("query", window) }, "prometheus")
	probe("node-exporter.target", func() string { return g.prometheus("targets?scrapePool=node-exporter", exporter) }, "prometheus", "node-exporter")
	for _, id := range []string{"prometheus.query-window", "node-exporter.scrape-exporter", "searxng.search-local", "keycloak.return-to-consumer"} {
		if checks[id] != "blocked" {
			continue
		}
		deps := []string{"auth-gateway", "caddy", "keycloak", "valkey", "postgres"}
		switch id {
		case "searxng.search-local":
			deps = append(deps, "searxng", "searxng-web")
		case "node-exporter.scrape-exporter":
			deps = append(deps, "prometheus", "node-exporter")
		default:
			deps = append(deps, "prometheus")
		}
		probe(id, func() string { return g.returning(id) }, deps...)
		// The returning receipt covers both actors, callback, cookie scope and
		// independent logout. Never infer this from a healthy edge or query API.
		if checks[id] == "passed" && checks[gatewayID] == "blocked" {
			checks[gatewayID] = "passed"
		}
	}
	if checks[mediaID] == "blocked" {
		probe(mediaID, func() string { return g.returning(mediaID) }, "jellyfin", "caddy", "keycloak", "postgres")
	}
	if checks[draftID] == "blocked" {
		probe(draftID, func() string { return g.returning(draftID) }, mailDeps...)
	}
	if checks[homeID] == "blocked" {
		probe(homeID, func() string { return g.returning(homeID) }, "homeassistant", "caddy", "keycloak", "postgres")
	}
	if checks[hubID] == "blocked" {
		probe(hubID, func() string { return g.returning(hubID) }, "hub", "hub-controller", "caddy", "keycloak", "postgres", "alice", "bob")
	}
	if checks[notebookID] == "blocked" {
		probe(notebookID, func() string { return g.returning(notebookID) }, "hub", "hub-controller", "caddy", "keycloak", "postgres", "notelab")
	}
	if checks[dashboardID] == "blocked" {
		probe(dashboardID, func() string { return g.returning(dashboardID) }, "grafana", "caddy", "keycloak", "postgres", "prometheus")
	}
	if checks[rssID] == "blocked" {
		probe(rssID, func() string { return g.returning(rssID) }, "mastodon-rss-publisher")
	}
	if checks[assignmentID] == "blocked" {
		probe(assignmentID, func() string { return g.returning(assignmentID) }, "donetick", "caddy", "postgres")
	}
	if checks[issueID] == "blocked" {
		probe(issueID, func() string { return g.returning(issueID) }, "forgejo", "caddy", "postgres")
	}
	if checks[decisionsID] == "blocked" {
		probe(decisionsID, func() string { return g.returning(decisionsID) }, "guard", "postgres")
	}
	probe("postgres.temp-transaction", g.postgres, "postgres")
	probe("mariadb.office-isolation", func() string { return g.database("office-isolation") }, "mariadb", "seafile-backend", "onlyoffice-docservice")
	probe("memcached.isolation", func() string { return g.database("memcached") }, "memcached")
	probe("valkey.health-denial", g.valkey, "valkey")
	probe("valkey.persistence-policy", func() string { return g.database("valkey") }, "valkey")
	for _, binding := range [][2]string{{"guard", "crowdsec"}, {"donetick", "donetick"}, {"grafana", "grafana"},
		{"hub", "jupyterhub"}, {"homeassistant", "recorder"}, {"mastodon-rss-publisher", "rss"},
		{"firefly", "firefly"}, {"forgejo", "forgejo"}, {"keycloak", "keycloak"},
		{"mastodon", "mastodon"}, {"planka", "planka"}, {"wikijs", "wikijs"}} {
		app, db := binding[0], binding[1]
		probe("postgres.binding-"+db, func() string { return g.database(db) }, "postgres", app)
	}
}

// Keep the most recent assessments, including failures and on-demand runs in
// the same second. Neither history is ever input to the current assessment.
const historyCount = 168
const historyBytes = 4 << 20

func history(path string, body []byte) error {
	return appendReport(path, body, json.Valid, atomic)
}

func appendReport(path string, body []byte, valid func([]byte) bool, publish func(string, []byte, os.FileMode) error) error {
	if len(body)+1 > historyBytes {
		return fmt.Errorf("assurance report exceeds history budget")
	}
	var old []byte
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.Mode() != 0600 || info.Size() > historyBytes ||
			info.Sys().(*syscall.Stat_t).Nlink != 1 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return fmt.Errorf("unsafe assurance history")
		}
		old, err = io.ReadAll(io.LimitReader(f, historyBytes+1))
		if err != nil || len(old) > historyBytes || !bytes.HasSuffix(old, []byte{'\n'}) {
			return fmt.Errorf("incomplete assurance history")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Trim whole records only. Publication is serialized by p0-ca.lock.
	n := 0
	for rest := old; len(rest) > 0; n++ {
		line, tail, _ := bytes.Cut(rest, []byte{'\n'})
		if n >= historyCount || !valid(line) {
			return fmt.Errorf("invalid assurance history")
		}
		rest = tail
	}
	for ; n >= historyCount || len(old)+len(body)+1 > historyBytes; n-- {
		old = old[bytes.IndexByte(old, '\n')+1:]
	}
	return publish(path, append(append(old, body...), '\n'), 0600)
}

// Only private, bounded observations cross the boot boundary. A cold copy can
// carry prior failures or successes but can never supply a current login grant.
type siteRecord struct {
	Site   string `json:"siteSha256"`
	Boot   string `json:"bootSha256"`
	Report result `json:"report"`
}

var uuidLine = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\n$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (entry siteRecord) accepts(line []byte) bool {
	var prior siteRecord
	if json.Unmarshal(line, &prior) != nil || prior.Site != entry.Site || !digest.MatchString(prior.Boot) ||
		!digest.MatchString(prior.Report.Plan) || prior.Report.At <= 0 || len(prior.Report.Checks) == 0 {
		return false
	}
	for id, status := range prior.Report.Checks {
		if !label.MatchString(id) {
			return false
		}
		switch status {
		case "passed", "blocked", "failed", "unknown", "unavailable":
		default:
			return false
		}
	}
	// Reject duplicate or unexpected fields, even if json.Unmarshal ignored them.
	canonical, _ := json.Marshal(prior)
	return bytes.Equal(line, canonical)
}

// One fixed pending name bounds debris on power loss. An interrupted write
// cannot silently replace the original: leave the pending file for inspection.
func durable(path string, data []byte, mode os.FileMode) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	pending := path + ".pending"
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(pending, path)
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}

func privateSiteID(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != 0400 || info.Size() != 37 || info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, fmt.Errorf("unsafe site identity")
	}
	return io.ReadAll(io.LimitReader(f, 38))
}

func (g guest) retain(r result) error {
	// Only prepare-site can enable persistence, after successfully verifying
	// the mount and committing or checking the site's original identity.
	root := filepath.Join(g.root, "var/lib/p0")
	marker, err := privateSiteID(filepath.Join(g.root, "run/p0-ca-site"))
	if os.IsNotExist(err) {
		// Boot failures still need an assessment in /run. Never write into
		// the live root or an unprepared disk as a fallback. If the site
		// already exists, missing admission is a reporting error.
		if _, statErr := os.Lstat(filepath.Join(root, "site-id")); os.IsNotExist(statErr) {
			return nil
		}
		return err
	}
	if err != nil || !uuidLine.Match(marker) {
		return fmt.Errorf("invalid preparation receipt")
	}
	dir, err := os.Lstat(root)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || int(dir.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fmt.Errorf("unsafe site root")
	}
	site, err := privateSiteID(filepath.Join(root, "site-id"))
	if err != nil || !bytes.Equal(marker, site) {
		return fmt.Errorf("prepared site changed")
	}
	boot, err := os.ReadFile(filepath.Join(g.root, "proc/sys/kernel/random/boot_id"))
	if err != nil || !uuidLine.Match(boot) {
		return fmt.Errorf("missing boot identity")
	}
	entry := siteRecord{fmt.Sprintf("%x", sha256.Sum256(site)), fmt.Sprintf("%x", sha256.Sum256(boot)), r}
	body, _ := json.Marshal(entry)
	return appendReport(filepath.Join(root, "ca-history.jsonl"), body, entry.accepts, durable)
}

func (g guest) run(out io.Writer) int {
	run := filepath.Join(g.root, "run")
	lock, err := os.OpenFile(filepath.Join(run, "p0-ca.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return 2
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return 2
	}
	data, _ := os.ReadFile(filepath.Join(g.root, "usr/share/p0/assurance.json"))
	r := g.assess(data, g.observe)
	g.functional(r.Checks)
	body, err := json.Marshal(r)
	if err != nil || atomic(filepath.Join(run, "p0-ca.json"), body, 0600) != nil {
		return 2
	}
	var metrics strings.Builder
	fmt.Fprintf(&metrics, "p0_ca_timestamp_seconds %d\n", r.At)
	code := 0
	ids := make([]string, 0, len(r.Checks))
	for id := range r.Checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		status := r.Checks[id]
		fmt.Fprintf(&metrics, "p0_ca_result{check=%q,status=%q} 1\n", id, status)
		if status != "passed" {
			code = 1
		}
	}
	if _, err = os.Stat(filepath.Join(g.root, "usr/libexec/p0/vm-metrics")); err == nil {
		if atomic(filepath.Join(run, "p0-metrics/assurance.prom"), []byte(metrics.String()), 0644) != nil {
			return 2
		}
	}
	if history(filepath.Join(run, "p0-ca-history.jsonl"), body) != nil || g.retain(r) != nil {
		return 2
	}
	if _, err = fmt.Fprintln(out, string(body)); err != nil {
		return 2
	}
	return code
}

const memID = "provider.memcached"
const valID = "provider.valkey"

func (g guest) execute(args []string, out io.Writer) int {
	if len(args) != 0 {
		if len(args) != 2 || !(args[0] == "--disruptive" && (args[1] == memID || args[1] == valID) || args[0] == "--manual" && len(manualDeps[args[1]]) > 0) {
			return 2
		}
		g.exclusive = args[1]
	}
	return g.run(out)
}

func main() { os.Exit(localGuest().execute(os.Args[1:], os.Stdout)) }
