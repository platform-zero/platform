package main

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

const actor = "00000000-0000-0000-0000-000000000001"

func TestDecisionBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, group, origin string
		status, calls                           int
	}{
		{"inspect", "GET", "/?ip=192.0.2.81", "", "operators", "", 200, 1},
		{"nonoperator", "GET", "/?ip=192.0.2.81", "", "users", "", 403, 0},
		{"admin-only", "GET", "/", "", "admins", "", 403, 0},
		{"wrong-origin", "POST", "/remove", "ip=192.0.2.81&id=1", "operators", "https://other.invalid", 403, 0},
		{"extra-argument", "POST", "/ban", "ip=192.0.2.81&duration=30m&scope=all", "operators", "https://" + host, 400, 0},
		{"duplicate", "POST", "/ban", "ip=192.0.2.81&ip=192.0.2.82&duration=30m", "operators", "https://" + host, 400, 0},
		{"network", "GET", "/?ip=192.0.2.0/24", "", "operators", "", 400, 0},
		{"unknown-method", "POST", "/delete-all", "", "operators", "https://" + host, 404, 0},
		{"not-owned", "POST", "/remove", "ip=192.0.2.81&id=2", "operators", "https://" + host, 404, 1},
		{"owned", "POST", "/remove", "ip=192.0.2.81&id=1", "operators", "https://" + host, 303, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			c := console{func(_ context.Context, args ...string) ([]byte, error) {
				calls++
				switch strings.Join(args, " ") {
				case "list --ip 192.0.2.81 -o json":
					return []byte(fmt.Sprintf(`[{"decisions":[{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.81","scenario":"p0-operator-%s"},{"id":2,"type":"ban","scope":"Ip","value":"192.0.2.81","scenario":"different"}]}]`, actor)), nil
				case "delete --id 1":
					return nil, nil
				default:
					t.Fatalf("unexpected command %q", args)
					return nil, nil
				}
			}, make(chan struct{}, 1)}
			req := httptest.NewRequest(tc.method, "https://"+host+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Remote-Groups", tc.group)
			req.Header.Set("X-Webservices-SSO-Subject", actor)
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			c.ServeHTTP(rec, req)
			if rec.Code != tc.status || calls != tc.calls {
				t.Fatalf("status=%d calls=%d", rec.Code, calls)
			}
		})
	}
}
