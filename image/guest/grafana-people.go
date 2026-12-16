// Opt-in Grafana observer helper; runs only in the disposable guest. No listener,
// arbitrary URL or credential arguments. stdout is the private handoff file.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func need(ok bool) {
	if !ok {
		panic("refused")
	}
}
func checked(err error)    { need(err == nil) }
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

var token = regexp.MustCompile(`^[a-f0-9]{64}$`)
var uuid = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

const site = "/var/lib/p0"
const dir = site + "/grafana-personal"
const admin = "p0v3_private_operator"

func read(p string) []byte {
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	checked(e)
	defer f.Close()
	s, e := f.Stat()
	checked(e)
	st := s.Sys().(*syscall.Stat_t)
	need(s.Mode().IsRegular() && st.Uid == 0 && st.Nlink == 1 && s.Mode().Perm() == 0400 && s.Size() > 0 && s.Size() < 65536)
	b, e := io.ReadAll(io.LimitReader(f, 65536))
	checked(e)
	need(int64(len(b)) == s.Size())
	return b
}
func syncDir(p string) { f, e := os.Open(p); checked(e); checked(f.Sync()); checked(f.Close()) }
func seal(p string, v any) {
	b, e := json.Marshal(v)
	checked(e)
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0400)
	checked(e)
	n, e := f.Write(b)
	checked(e)
	need(n == len(b))
	checked(f.Sync())
	checked(f.Close())
	syncDir(filepath.Dir(p))
}

type account struct {
	Login, Password string
	ID, Org         int
}
type session struct {
	ID, OrgId      int
	Login, Email   string
	IsGrafanaAdmin *bool
}
type member struct {
	UserId             int
	Login, Email, Role string
}
type request func(method, path string, a account, input, output any)

func nativeAddress() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const format = `{{.State.Running}} {{.Image}} {{.State.Pid}} {{with index .NetworkSettings.Networks "p0v3-vm-net-grafana-web"}}{{.IPAddress}}{{end}}`
	out, e := exec.CommandContext(ctx, "/usr/bin/podman", "--remote=false", "inspect", "--type", "container", "--format", format, "p0v3-vm-grafana").Output()
	checked(e)
	ip, ok := nativeEndpoint(out)
	need(ok)
	return ip
}

var inspectedGrafana = regexp.MustCompile(`^true (?:sha256:)?([0-9a-f]{64}) [1-9][0-9]* (10\.[0-9.]+)\n$`)

func nativeEndpoint(out []byte) (string, bool) {
	m := inspectedGrafana.FindSubmatch(out)
	if m == nil {
		return "", false
	}
	switch string(m[1]) {
	case "6afa1ab7f6e662c739a45a1d458598d7eb6ab70fc7c0ab45af64864e1503d4b6", // original 13.3
		"3b3c2137b369800528bd8085ff938dc16c7f7e1966c005bdc67e6cfa09a1ba2f": // 13.4.0
		ip := string(m[2])
		addr, err := netip.ParseAddr(ip)
		return ip, err == nil && addr.Is4() && addr.As4()[0] == 10 && addr.String() == ip
	default:
		return "", false
	}
}
func transport(ip string) request {
	addr, e := netip.ParseAddr(ip)
	checked(e)
	need(addr.Is4() && addr.As4()[0] == 10 && addr.String() == ip)
	client := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(method, path string, a account, input, output any) {
		var body []byte
		if input != nil {
			body, e = json.Marshal(input)
			checked(e)
		}
		r, e := http.NewRequest(method, "http://"+ip+":3000"+path, bytes.NewReader(body))
		checked(e)
		r.SetBasicAuth(a.Login, a.Password)
		r.Header.Set("Accept", "application/json")
		if input != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		res, e := client.Do(r)
		checked(e)
		defer res.Body.Close()
		need(res.StatusCode == 200 || method == "POST" && res.StatusCode == 201)
		b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
		checked(e)
		need(len(b) <= 65536 && strings.HasPrefix(res.Header.Get("Content-Type"), "application/json"))
		checked(json.Unmarshal(b, output))
	}
}
func personal(req request, a account, role string) {
	var u session
	req("GET", "/api/user", a, nil, &u)
	need(u.IsGrafanaAdmin != nil && !*u.IsGrafanaAdmin && u.Login == a.Login && u.ID == a.ID && u.OrgId == a.Org && u.Email == a.Login+"@p0.home.arpa")
	var orgs []struct {
		OrgId int
		Role  string
	}
	req("GET", "/api/user/orgs", a, nil, &orgs)
	need(len(orgs) == 1 && orgs[0].OrgId == a.Org && orgs[0].Role == role)
}
func enroll(req request, op account, names [2]string, seed func() string, intent func(string, any)) [2]account {
	var u session
	req("GET", "/api/user", op, nil, &u)
	need(u.Login == admin && u.IsGrafanaAdmin != nil && *u.IsGrafanaAdmin && u.ID > 0 && u.OrgId > 0)
	var members []member
	req("GET", "/api/org/users", op, nil, &members)
	need(len(members) == 1 && members[0].UserId == u.ID && members[0].Login == admin && members[0].Role == "Admin")
	var result [2]account
	for i, name := range names {
		a := account{Login: name, Password: seed(), Org: u.OrgId}
		need(token.MatchString(a.Password) && a.Password != op.Password && (i == 0 || a.Password != result[0].Password))
		body := map[string]string{"name": name, "login": name, "email": name + "@p0.home.arpa", "password": a.Password}
		intent("create-"+name, body)
		var ack struct{ ID int }
		req("POST", "/api/admin/users", op, body, &ack)
		need(ack.ID > 0 && ack.ID != u.ID && (i == 0 || ack.ID != result[0].ID))
		a.ID = ack.ID
		personal(req, a, "Viewer")
		if i == 0 {
			intent("assign-editor", a.ID)
			req("PATCH", fmt.Sprintf("/api/org/users/%d", a.ID), op, map[string]string{"role": "Editor"}, &map[string]any{})
			personal(req, a, "Editor")
		}
		result[i] = a
	}
	return result
}
func peoplePolicy(policy []byte) bool {
	const workplace = "P0-COMMISSION-WORKPLACE1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n" +
		"qbittorrent=not-accepted\nowner-mail=private-delivery\nworkplace=native-clients-v1\nDisposable browser test site.\n"
	return bytes.HasPrefix(policy, []byte("P0-COMMISSION-GRAFANA1\n")) ||
		bytes.HasPrefix(policy, []byte("P0-COMMISSION-GRAFANANATIVE1\n")) || string(policy) == workplace
}

func run() {
	need(os.Geteuid() == 0 && len(os.Args) == 3)
	phase, pol := os.Args[1], os.Args[2]
	first := phase == "first-use"
	need((first || phase == "restore" || phase == "reboot") && token.MatchString(pol))
	policy := read(site + "/commission.policy")
	need(hash(policy) == pol && peoplePolicy(policy))
	sid := strings.TrimSpace(string(read(site + "/site-id")))
	need(uuid.MatchString(sid))
	names := [2]string{}
	for i, r := range []string{"maintainer", "viewer"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		v, e := exec.CommandContext(ctx, "/usr/libexec/p0/site-commission", "value", site, "grafana-"+r).Output()
		cancel()
		checked(e)
		names[i] = string(v)
		need(regexp.MustCompile(`^[a-z][a-z0-9]{2,23}$`).Match(v))
	}
	need(names[0] != names[1])
	ip := nativeAddress()
	req := transport(ip)
	var record struct {
		Site, Policy string
		People       [2]account
	}
	credDir := os.Getenv("CREDENTIALS_DIRECTORY")
	need(filepath.IsAbs(credDir) && filepath.Clean(credDir) == credDir)
	importedPath := filepath.Join(credDir, "p0-commission-v1")
	if first {
		imported, e := os.ReadFile(importedPath)
		checked(e)
		need(bytes.Equal(imported, policy))
		checked(os.Mkdir(dir, 0700))
		syncDir(site)
		seal(dir+"/install.intent", []string{sid, pol})
		env := map[string]string{}
		for _, l := range strings.Split(strings.TrimSpace(string(read(site+"/inputs/grafana-runtime.env"))), "\n") {
			k, v, ok := strings.Cut(l, "=")
			_, dupe := env[k]
			need(ok && !dupe && strings.HasPrefix(k, "GF_"))
			env[k] = v
		}
		op := account{Login: env["GF_SECURITY_ADMIN_USER"], Password: env["GF_SECURITY_ADMIN_PASSWORD"]}
		need(op.Login == admin && token.MatchString(op.Password))
		record.Site = sid
		record.Policy = pol
		record.People = enroll(req, op, names, func() string { b := make([]byte, 32); _, e := rand.Read(b); checked(e); return hex.EncodeToString(b) }, func(label string, v any) {
			b, e := json.Marshal(v)
			checked(e)
			seal(dir+"/"+label+".intent", []string{sid, pol, hash(b)})
		})
		seal(dir+"/original", record)
	} else {
		_, e := os.Lstat(importedPath)
		need(os.IsNotExist(e))
		s, e := os.Lstat(dir)
		checked(e)
		need(s.IsDir() && s.Mode().Perm() == 0700 && s.Sys().(*syscall.Stat_t).Uid == 0)
		checked(json.Unmarshal(read(dir+"/original"), &record))
		need(record.Site == sid && record.Policy == pol)
	}
	for i, a := range record.People {
		need(a.Login == names[i] && a.ID > 0 && a.Org > 0 && token.MatchString(a.Password))
		need(nativeAddress() == ip)
		personal(req, a, []string{"Editor", "Viewer"}[i])
		fmt.Printf("%s\n%d\n%d\n%s\n", a.Login, a.ID, a.Org, hash([]byte(a.Password)))
		if first {
			fmt.Println(a.Password)
		}
	}
}
func main() {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "Grafana personal handoff refused; no replay")
			os.Exit(1)
		}
	}()
	run()
}
