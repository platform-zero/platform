// Private Unix-socket UI for one operator's manual CrowdSec decisions. Caddy is
// the only peer mounted on the socket; it validates the gateway and replaces
// identity headers. No token, raw LAPI method, shell, or cscli flags from HTTP.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const host = "decisions.p0.home.arpa"
const socket = "/run/p0-decisions/operator.sock"

var subjectPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var numericID = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
var page = template.Must(template.New("console").Parse(`<!doctype html><meta charset=utf-8><title>CrowdSec decisions</title><h1>CrowdSec decisions</h1><p>Operator subject: <code id="subject">{{.Subject}}</code></p>
<form action="/" method="get"><label>Inspect IP <input required name="ip" value="{{.IP}}"></label><button>Inspect</button></form>
<form action="/ban" method="post"><label>Ban IP <input required name="ip" value="{{.IP}}"></label><label>Duration <select name="duration"><option>30m</option><option>18s</option></select></label><button>Add ban</button></form>
{{if .IP}}<h2>My bans for {{.IP}}</h2>{{range .IDs}}<form action="/remove" method="post"><input type="hidden" name="ip" value="{{$.IP}}"><input type="hidden" name="id" value="{{.}}"><span>Ban {{.}}</span> <button>Remove</button></form>{{else}}<p>No active ban</p>{{end}}{{end}}`))

type command func(context.Context, ...string) ([]byte, error)
type console struct {
	run  command
	slot chan struct{}
}

func cscli(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/cscli", append([]string{"-c", "/run/secrets/crowdsec.yaml", "decisions"}, args...)...)
	cmd.Env = []string{"SSL_CERT_FILE=/run/secrets/ca.pem", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(stdout, limit+1))
	if err != nil || len(data) > limit {
		cancel()
		_ = cmd.Wait()
		return nil, errors.New("invalid command output")
	}
	return data, cmd.Wait()
}
func (c console) ids(ctx context.Context, ip, reason string) ([]string, error) {
	data, err := c.run(ctx, "list", "--ip", ip, "-o", "json")
	if err != nil {
		return nil, err
	}
	type decision struct {
		ID                           json.Number
		Scope, Type, Scenario, Value string
	}
	var rows []struct{ Decisions []decision }
	if err = json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	var ids []string
	for _, row := range rows {
		for _, d := range row.Decisions {
			if d.Scenario == reason && d.Type == "ban" && strings.EqualFold(d.Scope, "ip") && d.Value == ip && numericID.MatchString(d.ID.String()) {
				ids = append(ids, d.ID.String())
			}
		}
	}
	return ids, nil
}
func has(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func exact(v url.Values, keys ...string) bool {
	if len(v) != len(keys) {
		return false
	}
	for _, k := range keys {
		if len(v[k]) != 1 {
			return false
		}
	}
	return true
}
func (c console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	deny := func(code int) { http.Error(w, http.StatusText(code), code) }
	w.Header().Set("Cache-Control", "no-store")
	// Same-origin forms must send their real Origin; no referrer goes off-site.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	subject := r.Header.Get("X-Webservices-SSO-Subject")
	groups := strings.FieldsFunc(r.Header.Get("Remote-Groups"), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if r.Host != host || len(r.Header.Values("X-Webservices-SSO-Subject")) != 1 || !subjectPattern.MatchString(subject) || !has(groups, "operators") {
		deny(403)
		return
	}
	var values url.Values
	var err error
	switch {
	case r.Method == "GET" && r.URL.Path == "/":
		values, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil || (len(values) > 0 && !exact(values, "ip")) {
			deny(400)
			return
		}
	case r.Method == "POST" && (r.URL.Path == "/ban" || r.URL.Path == "/remove"):
		if r.Header.Get("Origin") != "https://"+host {
			deny(403)
			return
		}
		if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			deny(400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		if r.ParseForm() != nil {
			deny(400)
			return
		}
		values = r.PostForm
		if r.URL.Path == "/ban" && (!exact(values, "ip", "duration") || !has([]string{"18s", "30m"}, values.Get("duration"))) || r.URL.Path == "/remove" && (!exact(values, "ip", "id") || !numericID.MatchString(values.Get("id"))) {
			deny(400)
			return
		}
	default:
		deny(404)
		return
	}
	ip := values.Get("ip")
	var ids []string
	if len(values) > 0 {
		a, e := netip.ParseAddr(ip)
		if e != nil || a.Zone() != "" || !a.IsGlobalUnicast() || a.Is4In6() {
			deny(400)
			return
		}
		ip = a.String()
		select {
		case c.slot <- struct{}{}:
			defer func() { <-c.slot }()
		default:
			deny(503)
			return
		}
		reason := "p0-operator-" + subject
		ids, err = c.ids(r.Context(), ip, reason)
		if err != nil {
			deny(502)
			return
		}
		switch r.URL.Path {
		case "/ban":
			if len(ids) > 0 {
				deny(409)
				return
			}
			_, err = c.run(r.Context(), "add", "--ip", ip, "--type", "ban", "--duration", values.Get("duration"), "--reason", reason)
		case "/remove":
			id := values.Get("id")
			if !has(ids, id) {
				deny(404)
				return
			}
			_, err = c.run(r.Context(), "delete", "--id", id)
		}
		if err != nil {
			deny(502)
			return
		}
		if r.Method == "POST" {
			http.Redirect(w, r, "/?ip="+url.QueryEscape(ip), 303)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, struct {
		Subject, IP string
		IDs         []string
	}{subject, ip, ids})
}
func main() {
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		os.Exit(1)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		os.Exit(1)
	}
	defer l.Close()
	if os.Chmod(socket, 0600) != nil {
		os.Exit(1)
	}
	s := http.Server{Handler: console{cscli, make(chan struct{}, 1)}, ReadTimeout: 5 * time.Second, WriteTimeout: 22 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16384}
	if s.Serve(l) != nil {
		os.Exit(1)
	}
}
