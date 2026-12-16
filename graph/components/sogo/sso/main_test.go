package main

import (
	"strings"
	"testing"
)

func TestOperatorBindingKeepsVerificationInboxAndLabAccountsUnbound(t *testing.T) {
	const subject = "00000000-0000-4000-8000-000000000001"
	env := map[string]string{"P0_SOGO_PROFILE": "operator-private-drafts-v1", "P0_SOGO_OWNER_SUB": subject,
		"P0_SOGO_OWNER_PASS": strings.Repeat("a", 64)}
	get := func(k string) string { return env[k] }
	out, err := bindings(get)
	if err != nil || len(out) != 1 || out[subject] != [2]string{"groupoperator", env["P0_SOGO_OWNER_PASS"]} {
		t.Fatal("operator was not bound only to the independent draft account")
	}
	for _, role := range []string{"VISITOR", "READER", "WRITER", "GUEST", "SENDER", "RECEIVER", "OTHER"} {
		k := "P0_SOGO_" + role + "_PASS"
		env[k] = strings.Repeat("b", 64)
		if _, err := bindings(get); err == nil {
			t.Fatal("accepted a second profile's credential")
		}
		delete(env, k)
	}
	delete(env, "P0_SOGO_PROFILE")
	if _, err := bindings(get); err == nil {
		t.Fatal("owner-only binding fell back to the legacy draft roster")
	}
}

func TestBindingsSeparateDeliveryFromDrafts(t *testing.T) {
	env := map[string]string{}
	for i, role := range []string{"OWNER", "VISITOR", "READER"} {
		digit := string(rune('1' + i))
		env["P0_SOGO_"+role+"_SUB"] = "00000000-0000-4000-8000-00000000000" + digit
		env["P0_SOGO_"+role+"_PASS"] = strings.Repeat(digit, 64)
	}
	get := func(k string) string { return env[k] }
	if _, err := bindings(get); err == nil {
		t.Fatal("draft profile accepted a reader binding")
	}
	env["P0_SOGO_PROFILE"] = "local-delivery"
	out, err := bindings(get)
	if err != nil || len(out) != 3 {
		t.Fatal("delivery profile not bound")
	}
	for role, user := range map[string]string{"OWNER": "alice", "READER": "bob", "VISITOR": "outsider"} {
		if out[get("P0_SOGO_"+role+"_SUB")][0] != user {
			t.Fatal("mismatched delivery authorization")
		}
	}
	env["P0_SOGO_READER_SUB"] = env["P0_SOGO_OWNER_SUB"]
	if _, err := bindings(get); err == nil {
		t.Fatal("accepted duplicate subjects")
	}
	delete(env, "P0_SOGO_READER_SUB")
	delete(env, "P0_SOGO_READER_PASS")
	if _, err := bindings(get); err == nil {
		t.Fatal("accepted incomplete delivery profile")
	}
	delete(env, "P0_SOGO_PROFILE")
	out, err = bindings(get)
	if err != nil || len(out) != 2 || out[get("P0_SOGO_OWNER_SUB")][0] != "groupwriter" || out[get("P0_SOGO_VISITOR_SUB")][0] != "groupvisitor" {
		t.Fatal("draft profile mapping changed")
	}
}
