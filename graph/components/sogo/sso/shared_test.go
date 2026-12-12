package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestSharedSiteDisjointBindings(t *testing.T) {
	env := map[string]string{"P0_SOGO_PROFILE": "shared-site"}
	roles := []string{"WRITER", "GUEST", "SENDER", "RECEIVER", "OTHER"}
	native := []string{"groupwriter", "groupvisitor", "postwriter", "postreader", "postvisitor"}
	get := func(k string) string { return env[k] }
	for i, role := range roles {
		env["P0_SOGO_"+role+"_SUB"] = fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1)
		env["P0_SOGO_"+role+"_PASS"] = strings.Repeat(fmt.Sprint(i+1), 64)
	}
	out, err := bindings(get)
	if err != nil || len(out) != 5 {
		t.Fatal("expected five disjoint bindings")
	}
	for i, role := range roles {
		if out[get("P0_SOGO_"+role+"_SUB")][0] != native[i] {
			t.Fatal("wrong native account")
		}
	}
	for _, field := range []string{"SUB", "PASS"} {
		k := "P0_SOGO_WRITER_" + field
		for _, bad := range []string{get("P0_SOGO_SENDER_" + field), ""} {
			old := env[k]
			env[k] = bad
			if _, err := bindings(get); err == nil {
				t.Fatal("missing or shared binding accepted")
			}
			env[k] = old
		}
	}
	env["P0_SOGO_OWNER_SUB"] = get("P0_SOGO_SENDER_SUB")
	if _, err := bindings(get); err == nil {
		t.Fatal("legacy owner admitted")
	}
}
