package main

// Only the fixed native HTTP exchange is doubled. Never open the listener, run
// podman, or read a site. The real enroll/personal predicates process each DTO.
import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPersonalCommission(t *testing.T) {
	for _, fault := range []string{"", "existing", "viewer-admin", "wrong-user", "lost-ack"} {
		t.Run(fault, func(t *testing.T) {
			names := [2]string{"metricmaintainer", "metricviewer"}
			op := account{Login: admin, Password: strings.Repeat("f", 64)}
			ids := map[string]int{}
			roles := map[string]string{}
			writes := []string{}
			intents := []string{}
			seq := 0
			req := func(method, path string, a account, input, output any) {
				var dto any
				switch {
				case path == "/api/user" && method == "GET":
					id, priv := ids[a.Login], a.Login == admin
					if priv {
						id = 1
					}
					if fault == "viewer-admin" && a.Login == names[1] {
						priv = true
					}
					if fault == "wrong-user" && a.Login == names[0] {
						id = 1
					}
					dto = map[string]any{"login": a.Login, "id": id, "orgId": 1, "email": a.Login + "@p0.home.arpa", "isGrafanaAdmin": priv}
				case path == "/api/user/orgs" && method == "GET":
					dto = []map[string]any{{"orgId": 1, "role": roles[a.Login]}}
				case path == "/api/org/users" && method == "GET" && a == op:
					dto = []member{{Login: admin, UserId: 1, Role: "Admin"}}
					if fault == "existing" {
						dto = []member{}
					}
				case method == "POST" && path == "/api/admin/users" && a == op:
					name := input.(map[string]string)["login"]
					writes = append(writes, "create-"+name)
					if fault == "lost-ack" {
						panic("uncertain")
					}
					ids[name] = len(ids) + 2
					roles[name] = "Viewer"
					dto = map[string]int{"id": ids[name]}
				case method == "PATCH" && path == "/api/org/users/2" && a == op:
					if !reflect.DeepEqual(input, map[string]string{"role": "Editor"}) {
						t.Fatal("unexpected assignment")
					}
					writes = append(writes, "assign-editor")
					roles[names[0]] = "Editor"
					dto = map[string]string{}
				default:
					t.Fatal("unexpected native call")
				}
				if method != "GET" && !reflect.DeepEqual(writes, intents) {
					t.Fatal("unfenced write")
				}
				b, _ := json.Marshal(dto)
				checked(json.Unmarshal(b, output))
			}
			stopped := func() (stop bool) {
				defer func() { stop = recover() != nil }()
				result := enroll(req, op, names, func() string { seq++; return strings.Repeat([]string{"a", "b"}[seq-1], 64) }, func(label string, _ any) { intents = append(intents, label) })
				prior := len(writes)
				for i, v := range result {
					personal(req, v, []string{"Editor", "Viewer"}[i])
				}
				if prior != len(writes) {
					t.Fatal("readback wrote")
				}
				return false
			}()
			if stopped != (fault != "") {
				t.Fatal("wrong outcome")
			}
			if (fault == "" && !reflect.DeepEqual(writes, []string{"create-" + names[0], "assign-editor", "create-" + names[1]})) || (fault == "existing" && len(writes) != 0) || (fault == "lost-ack" && len(writes) != 1) {
				t.Fatal("wrong operations")
			}
		})
	}
}
