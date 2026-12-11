package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSingleUseState(t *testing.T) {
	b := &bridge{pending: make(map[string]transaction)}
	now := time.Now()
	old, _, ok := b.issue("", now)
	if !ok {
		t.Fatal("initial transaction refused")
	}
	state, tx, ok := b.issue(old, now)
	if !ok || state == old || !opaque.MatchString(state) || tx.nonce == state {
		t.Fatal("invalid replacement")
	}
	if _, ok := b.consume(old, now); ok {
		t.Fatal("previous transaction remained")
	}
	if got, ok := b.consume(state, now); !ok || got != tx {
		t.Fatal("transaction did not resolve")
	}
	if _, ok := b.consume(state, now); ok {
		t.Fatal("transaction replay accepted")
	}
	expired, _, _ := b.issue("", now)
	if _, ok := b.consume(expired, now.Add(5*time.Minute)); ok {
		t.Fatal("expired transaction accepted")
	}
}

func TestCallbackCannotStartNativeSessionWithoutState(t *testing.T) {
	b := &bridge{pending: make(map[string]transaction), native: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("invoked native proxy") })}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, origin+callback, nil),
		httptest.NewRequest(http.MethodGet, origin+callback+"?state=invalid&code=placeholder", nil),
	} {
		w := httptest.NewRecorder()
		b.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Fatal("callback not refused")
		}
	}
}

func TestOnlyNativeSessionResponse(t *testing.T) {
	for _, withCookie := range []bool{false, true} {
		r := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("qBittorrent"))}
		if withCookie {
			r.Header.Set("Set-Cookie", (&http.Cookie{Name: "QBT_SID_fixture", Value: "test", HttpOnly: true, Path: "/", Expires: time.Now().Add(time.Hour)}).String())
		}
		err := normalizeSessionResponse(r)
		if !withCookie {
			if err == nil {
				t.Fatal("unproven native session admitted")
			}
			continue
		}
		c := r.Cookies()
		if err != nil || r.StatusCode != 303 || r.Header.Get("Location") != "/" || len(c) != 1 || c[0].Value != "test" || !c[0].HttpOnly || !c[0].Secure {
			t.Fatal("invalid response")
		}
	}
}
