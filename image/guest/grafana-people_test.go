package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestWorkplacePolicy(t *testing.T) {
	const header = "P0-COMMISSION-WORKPLACE1\n"
	const policy = header + "owner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nworkplace=native-clients-v1\nDisposable browser test site.\n"
	if !peoplePolicy([]byte(policy)) || peoplePolicy([]byte(header)) || peoplePolicy([]byte(policy+"extra\n")) {
		t.Fatal("expected only complete disposable workplace policy")
	}
}

func TestNativeEndpoint(t *testing.T) {
	old := "6afa1ab7f6e662c739a45a1d458598d7eb6ab70fc7c0ab45af64864e1503d4b6"
	current := "3b3c2137b369800528bd8085ff938dc16c7f7e1966c005bdc67e6cfa09a1ba2f"
	for _, tc := range []struct {
		running, pin, pid, ip string
		want                  bool
	}{
		{"true", old, "42", "10.90.0.2", true},
		{"true", "sha256:" + current, "42", "10.90.0.2", true},
		{"true", strings.Repeat("a", 64), "42", "10.90.0.2", false},
		{"false", current, "42", "10.90.0.2", false},
		{"true", current, "0", "10.90.0.2", false},
		{"true", current, "42", "192.168.1.1", false},
		{"true", current, "42", "10.300.0.2", false},
	} {
		raw := fmt.Sprintf("%s %s %s %s\n", tc.running, tc.pin, tc.pid, tc.ip)
		ip, ok := nativeEndpoint([]byte(raw))
		if ok != tc.want || ok && ip != tc.ip {
			t.Errorf("nativeEndpoint(%q) = %q, %t; want accepted=%t", raw, ip, ok, tc.want)
		}
	}
}
