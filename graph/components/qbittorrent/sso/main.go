// The pinned qBittorrent WebUI authenticates its single operator with Basic
// and starts a fresh cookie session. This bridge supplies the internal
// credential only to the one authorized browser callback's upstream request.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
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
	host     = "qbittorrent.p0.home.arpa"
	origin   = "https://" + host
	issuer   = "https://auth.p0.home.arpa/realms/p0v3"
	clientID = "qbittorrent-web"
	start    = "/p0/qbt/sign-in"
	callback = "/p0/qbt/callback"
	cookie   = "__Host-p0-qbt-state"
	protocol = issuer + "/protocol/openid-connect"
)

var (
	hex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuid   = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	login  = regexp.MustCompile(`^[a-z][a-z0-9]{2,23}$`)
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
	native   http.Handler
	subject  string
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

func normalizeSessionResponse(r *http.Response) error {
	c := r.Cookies()
	if r.StatusCode != http.StatusOK || len(c) != 1 || !strings.HasPrefix(c[0].Name, "QBT_SID") || c[0].Value == "" ||
		!c[0].HttpOnly || c[0].Path != "/" || c[0].Domain != "" || !c[0].Expires.After(time.Now()) {
		return errors.New("invalid qBittorrent session response")
	}
	// Native issuance only. No extracted SID is shared, cached or replayed.
	// The internal HTTP hop may omit Secure; the public origin is HTTPS only.
	c[0].Secure = true
	c[0].SameSite = http.SameSiteLaxMode
	r.Body.Close()
	r.Body = io.NopCloser(strings.NewReader(""))
	r.StatusCode = http.StatusSeeOther
	r.Status = "303 See Other"
	r.ContentLength = 0
	r.Header = http.Header{"Location": {"/"}, "Set-Cookie": {c[0].String()}, "Cache-Control": {"no-store"}, "Referrer-Policy": {"no-referrer"}}
	return nil
}

func nativeProxy(user, password string) http.Handler {
	upstream := &url.URL{Scheme: "http", Host: "qbittorrent:8080"}
	return &httputil.ReverseProxy{
		Transport: &http.Transport{ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: 15 * time.Second},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = host
			r.Out.URL.Path = "/"
			r.Out.URL.RawPath = ""
			r.Out.URL.RawQuery = ""
			r.Out.Header = make(http.Header)
			r.Out.Header.Set("Referer", origin+"/")
			r.Out.Header.Set("X-Forwarded-Proto", "https")
			r.Out.SetBasicAuth(user, password)
		},
		ModifyResponse: normalizeSessionResponse,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Transfer service unavailable", http.StatusBadGateway)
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
			id.Nonce != tx.nonce || id.Subject != b.subject || id.IssuedAt.IsZero() || time.Since(id.IssuedAt) > 5*time.Minute || time.Until(id.IssuedAt) > 5*time.Second {
			reject()
			return
		}
		b.native.ServeHTTP(w, r.WithContext(ctx))
	default:
		http.NotFound(w, r)
	}
}

func main() {
	user, password, secret, subject := os.Getenv("P0_QBT_OPERATOR"), os.Getenv("P0_QBT_NATIVE"), os.Getenv("P0_QBT_CLIENT"), os.Getenv("P0_QBT_SUBJECT")
	pem, err := os.ReadFile("/run/secrets/identity-ca.pem")
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(pem) || !login.MatchString(user) || !hex.MatchString(password) || !hex.MatchString(secret) || !uuid.MatchString(subject) {
		log.Fatal("invalid qBittorrent site inputs")
	}
	h := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 5 * time.Second},
		Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), h), protocol+"/certs")
	verifier := oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}})
	b := &bridge{conf: oauth2.Config{ClientID: clientID, ClientSecret: secret, RedirectURL: origin + callback, Scopes: []string{"openid"},
		Endpoint: oauth2.Endpoint{AuthURL: protocol + "/auth", TokenURL: protocol + "/token", AuthStyle: oauth2.AuthStyleInParams}},
		verifier: verifier, client: h, native: nativeProxy(user, password), subject: subject, pending: make(map[string]transaction)}
	err = (&http.Server{Addr: ":4182", Handler: b, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}).ListenAndServe()
	if err != nil {
		log.Fatal("qBittorrent authentication listener stopped")
	}
}
