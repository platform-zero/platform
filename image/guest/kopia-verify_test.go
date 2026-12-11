package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestKopiaConsoleOnlyAcceptsFixedSameOriginOperation(t *testing.T) {
	called := make(chan string, 1)
	release := make(chan struct{})
	defer close(release)
	c := &console{verify: func(id string) error { called <- id; <-release; return nil }}
	request := func(method, path, origin, body string, assigned bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = authority
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if assigned {
			r.Header.Set("X-Webservices-SSO-Subject", "acdeae47-42de-4a68-bef1-6d5f431358be")
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		return w
	}
	for _, v := range []struct {
		method, path, origin, body string
		bound                      bool
		status                     int
	}{
		{"POST", "/verify", "https://" + authority, "", false, 403},
		{"POST", "/verify", "https://elsewhere.invalid", "", true, 403},
		{"POST", "/verify", "https://" + authority, "operation=restore", true, 403},
		{"POST", "/verify?operation=restore", "https://" + authority, "", true, 404},
		{"POST", "/restore", "https://" + authority, "", true, 404},
		{"GET", "/verify", "https://" + authority, "", true, 404},
	} {
		if w := request(v.method, v.path, v.origin, v.body, v.bound); w.Code != v.status {
			t.Fatalf("%s %s: got %d", v.method, v.path, w.Code)
		}
	}
	select {
	case <-called:
		t.Fatal("denial started native task")
	default:
	}
	w := request("POST", "/verify", "https://"+authority, "", true)
	if w.Code != http.StatusAccepted {
		t.Fatal(w.Code)
	}
	var pending receipt
	if json.Unmarshal(w.Body.Bytes(), &pending) != nil || pending.Status != "pending" || len(pending.Verification) != 32 {
		t.Fatal("invalid receipt")
	}
	select {
	case id := <-called:
		if id != pending.Verification {
			t.Fatal("native witness mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("no native call")
	}
	if got := request("POST", "/verify", "https://"+authority, "", true).Code; got != 409 {
		t.Fatal(got)
	}
	if got := request("GET", "/receipt", "", "", false).Code; got != 403 {
		t.Fatal(got)
	}
}
