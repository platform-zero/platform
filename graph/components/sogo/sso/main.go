// The SOGo app owns each browser session and IMAP credential. The fixed
// OIDC callback may request a fresh session for a provisioned draft user.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	host     = "groupware.p0.home.arpa"
	origin   = "https://" + host
	issuer   = "https://auth.p0.home.arpa/realms/p0v3"
	clientID = "sogo-web"
	start    = "/p0/groupware/sign-in"
	callback = "/p0/groupware/callback"
	cookie   = "__Host-p0-sogo-state"
	protocol = issuer + "/protocol/openid-connect"
)

var (
	hex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuid   = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	opaque = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

type transaction struct {
	nonce, verifier string
	deadline        time.Time
}

type bridge struct {
	conf     oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	native   map[string]http.Handler
	mu       sync.Mutex
	pending  map[string]transaction
}

func randString() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (b *bridge) issue(old string, now time.Time) (string, transaction, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, tx := range b.pending {
		if !now.Before(tx.deadline) {
			delete(b.pending, key)
		}
	}
	delete(b.pending, old)
	if len(b.pending) >= 128 {
		return "", transaction{}, false
	}
	state := randString()
	tx := transaction{randString(), oauth2.GenerateVerifier(), now.Add(5 * time.Minute)}
	b.pending[state] = tx
	return state, tx, true
}

func (b *bridge) consume(state string, now time.Time) (transaction, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx, ok := b.pending[state]
	delete(b.pending, state)
	return tx, ok && now.Before(tx.deadline)
}

func normalizeSessionResponse(r *http.Response, user string) error {
	var auth, xsrf bool
	var headers []string
	for _, c := range r.Cookies() {
		if c.Domain != "" || (c.Path != "/" && c.Path != "/SOGo" && c.Path != "/SOGo/") {
			continue
		}
		switch {
		case c.Name == "XSRF-TOKEN":
			if xsrf || c.Value == "" || c.HttpOnly {
				return errors.New("invalid native CSRF cookie")
			}
			xsrf = true
		case c.HttpOnly && c.Secure && c.Path == "/SOGo/":
			if auth || c.Value == "" {
				return errors.New("invalid native session")
			}
			auth = true
		default:
			continue
		}
		c.Secure = true
		c.SameSite = http.SameSiteLaxMode
		headers = append(headers, c.String())
	}
	if r.StatusCode != http.StatusOK || !auth || !xsrf {
		return fmt.Errorf("native-status-%d-auth-%t-xsrf-%t", r.StatusCode, auth, xsrf)
	}
	r.Body.Close()
	r.Body = io.NopCloser(strings.NewReader(""))
	r.StatusCode = http.StatusSeeOther
	r.Status = "303 See Other"
	r.ContentLength = 0
	r.Header = http.Header{"Location": {"/SOGo/so/" + user + "/Mail/view"}, "Set-Cookie": headers, "Cache-Control": {"no-store"}, "Referrer-Policy": {"no-referrer"}}
	return nil
}

func nativeProxy(user, password string, ca *x509.CertPool) http.Handler {
	upstream := &url.URL{Scheme: "https", Host: "groupware:8443"}
	body, _ := json.Marshal(map[string]any{"userName": user, "password": password, "language": "en_US", "rememberLogin": false})
	return &httputil.ReverseProxy{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: 15 * time.Second},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = host
			r.Out.Method = http.MethodPost
			r.Out.URL.Path = "/SOGo/connect"
			r.Out.URL.RawPath = ""
			r.Out.URL.RawQuery = ""
			r.Out.Header = make(http.Header)
			r.Out.Header.Set("Origin", origin)
			r.Out.Header.Set("Referer", origin+"/SOGo/")
			r.Out.Header.Set("X-Requested-With", "XMLHttpRequest")
			r.Out.Header.Set("Content-Type", "application/json")
			r.Out.Body = io.NopCloser(strings.NewReader(string(body)))
			r.Out.ContentLength = int64(len(body))
		},
		ModifyResponse: func(r *http.Response) error { return normalizeSessionResponse(r, user) },
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			reason := "transport"
			if regexp.MustCompile(`^native-status-[1-5][0-9]{2}-auth-(true|false)-xsrf-(true|false)$`).MatchString(err.Error()) {
				reason = err.Error()
			}
			log.Printf("SOGO-SESSION %s", reason)
			http.Error(w, "Groupware service unavailable", http.StatusBadGateway)
		},
	}
}

func (b *bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet && r.URL.Path == "/ready" && r.URL.RawQuery == "" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodGet || r.Host != host || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	reject := func() { http.Error(w, "Operator sign-in refused", http.StatusForbidden) }
	prior, _ := r.Cookie(cookie)
	switch r.URL.Path {
	case start:
		if r.URL.RawQuery != "" {
			reject()
			return
		}
		old := ""
		if prior != nil {
			old = prior.Value
		}
		state, tx, ok := b.issue(old, time.Now())
		if !ok {
			http.Error(w, "Sign-in busy", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: state, MaxAge: 300, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, b.conf.AuthCodeURL(state, oauth2.S256ChallengeOption(tx.verifier), oidc.Nonce(tx.nonce)), http.StatusFound)
	case callback:
		if len(r.URL.RawQuery) > 4096 {
			reject()
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["state"]) != 1 || len(q["code"]) != 1 || q.Has("error") || prior == nil {
			reject()
			return
		}
		state, code := q.Get("state"), q.Get("code")
		if !opaque.MatchString(state) || subtle.ConstantTimeCompare([]byte(prior.Value), []byte(state)) != 1 || len(code) == 0 || len(code) > 2048 {
			reject()
			return
		}
		tx, ok := b.consume(state, time.Now())
		if !ok {
			reject()
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, MaxAge: -1, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		ctx = oidc.ClientContext(ctx, b.client)
		tokens, err := b.conf.Exchange(ctx, code, oauth2.VerifierOption(tx.verifier))
		if err != nil {
			reject()
			return
		}
		idRaw, ok := tokens.Extra("id_token").(string)
		if !ok || len(idRaw) > 16384 {
			reject()
			return
		}
		id, err := b.verifier.Verify(ctx, idRaw)
		var claim struct {
			AuthorizedParty string `json:"azp"`
		}
		if err != nil || id.Claims(&claim) != nil || claim.AuthorizedParty != clientID || len(id.Audience) != 1 ||
			id.Nonce != tx.nonce || b.native[id.Subject] == nil || id.IssuedAt.IsZero() || time.Since(id.IssuedAt) > 5*time.Minute || time.Until(id.IssuedAt) > 5*time.Second {
			reject()
			return
		}
		b.native[id.Subject].ServeHTTP(w, r.WithContext(ctx))
	default:
		http.NotFound(w, r)
	}
}

// Only these commissioned account sets may be used for native session issuance.
func bindings(get func(string) string) (map[string][2]string, error) {
	users := map[string]string{"OWNER": "groupwriter", "VISITOR": "groupvisitor"}
	switch get("P0_SOGO_PROFILE") {
	case "":
		if get("P0_SOGO_READER_SUB") != "" || get("P0_SOGO_READER_PASS") != "" {
			return nil, errors.New("reader outside delivery profile")
		}
	case "local-delivery":
		users = map[string]string{"OWNER": "alice", "READER": "bob", "VISITOR": "outsider"}
	case "operator-private-drafts-v1":
		// Never bind the private verification inbox or its service-only sender.
		users = map[string]string{"OWNER": "groupoperator"}
	case "shared-site":
		// Five distinct UUID/password pairs; a draft writer cannot become a sender.
		users = map[string]string{"WRITER": "groupwriter", "GUEST": "groupvisitor", "SENDER": "postwriter", "RECEIVER": "postreader", "OTHER": "postvisitor"}
	default:
		return nil, errors.New("unknown SOGo profile")
	}
	for _, role := range []string{"OWNER", "VISITOR", "READER", "WRITER", "GUEST", "SENDER", "RECEIVER", "OTHER"} {
		if _, ok := users[role]; !ok && (get("P0_SOGO_"+role+"_SUB") != "" || get("P0_SOGO_"+role+"_PASS") != "") {
			return nil, errors.New("binding outside selected SOGo profile")
		}
	}
	result := make(map[string][2]string)
	passwords := make(map[string]bool)
	for role, user := range users {
		prefix := "P0_SOGO_" + role
		sub, pass := get(prefix+"_SUB"), get(prefix+"_PASS")
		if !uuid.MatchString(sub) || !hex.MatchString(pass) || passwords[pass] || result[sub][0] != "" {
			return nil, errors.New("invalid SOGo account binding")
		}
		result[sub] = [2]string{user, pass}
		passwords[pass] = true
	}
	return result, nil
}

func main() {
	secret := os.Getenv("P0_SOGO_CLIENT")
	accounts, accountErr := bindings(os.Getenv)
	pem, err := os.ReadFile("/run/secrets/identity-ca.pem")
	appPem, appErr := os.ReadFile("/run/secrets/sogo-ca.pem")
	pool, appCA := x509.NewCertPool(), x509.NewCertPool()
	if err != nil || appErr != nil || !pool.AppendCertsFromPEM(pem) || !appCA.AppendCertsFromPEM(appPem) ||
		!hex.MatchString(secret) || accountErr != nil {
		log.Fatal("invalid SOGo site inputs")
	}
	h := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 5 * time.Second},
		Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), h), protocol+"/certs")
	verifier := oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}})
	native := make(map[string]http.Handler, len(accounts))
	for sub, account := range accounts {
		native[sub] = nativeProxy(account[0], account[1], appCA)
	}
	b := &bridge{conf: oauth2.Config{ClientID: clientID, ClientSecret: secret, RedirectURL: origin + callback, Scopes: []string{"openid"},
		Endpoint: oauth2.Endpoint{AuthURL: protocol + "/auth", TokenURL: protocol + "/token", AuthStyle: oauth2.AuthStyleInParams}},
		verifier: verifier, client: h, native: native, pending: make(map[string]transaction)}
	err = (&http.Server{Addr: ":4182", Handler: b, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}).ListenAndServe()
	if err != nil {
		log.Fatal("SOGo authentication listener stopped")
	}
}
