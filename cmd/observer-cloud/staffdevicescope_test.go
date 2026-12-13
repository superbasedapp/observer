package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
)

// staffRouteActions reads staff.go's route table: each row's pattern and the
// name of its staffauth action constant ("" for a pre-session route). The
// one pattern built from another package's constant is kept as its source
// text, like staffConsoleRoutes.
func staffRouteActions(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "..", "internal", "cloudserver", "api", "staff.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		pattern, action := "", ""
		for _, el := range cl.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch k.Name {
			case "pattern":
				if lit, ok := kv.Value.(*ast.BasicLit); ok {
					pattern, _ = strconv.Unquote(lit.Value)
				}
			case "action":
				if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
					action = sel.Sel.Name
				}
			}
		}
		if pattern != "" {
			out[pattern] = action
		}
		return true
	})
	return out
}

// staffActionValues reads staffauth's Action constants: name to value.
func staffActionValues(t *testing.T) map[string]staffauth.Action {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "..", "internal", "cloudserver", "staffauth", "authorize.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]staffauth.Action{}
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
			return true
		}
		if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Action" {
			return true
		}
		if lit, ok := vs.Values[0].(*ast.BasicLit); ok {
			v, _ := strconv.Unquote(lit.Value)
			out[vs.Names[0].Name] = staffauth.Action(v)
		}
		return true
	})
	return out
}

// TestStaffWriteVerbsReachDeviceSessions (fork review CLD-1): every route the
// CLI sends with its stored device session (each write verb, and logout) is
// one a device session is admitted to, so narrowing the device set can never
// break a verb; and support sign-in and the device approvals stay refused.
func TestStaffWriteVerbsReachDeviceSessions(t *testing.T) {
	routes := staffRouteActions(t)
	actions := staffActionValues(t)
	if len(routes) < 15 || len(actions) < 10 {
		t.Fatalf("read %d routes and %d actions; the walk would be vacuous", len(routes), len(actions))
	}
	now := time.Now()
	admitted := func(pattern string) (bool, string) {
		name, ok := routes[pattern]
		if !ok || name == "" {
			return false, "no session route " + pattern
		}
		a, ok := actions[name]
		if !ok {
			return false, "unknown action constant " + name
		}
		d := staffauth.AuthorizeSession(staffauth.RoleAdmin, staffauth.MethodDevice, a, now, now)
		return d.Allowed, d.Code
	}
	sent := []string{"POST /staff/auth/logout"}
	for _, v := range staffWriteVerbs {
		sent = append(sent, v.Method+" "+v.Route)
	}
	for _, p := range sent {
		if ok, why := admitted(p); !ok {
			t.Errorf("%s: the CLI sends it with a device session, but a device session is refused (%s)", p, why)
		}
	}
	for _, p := range []string{
		"GET /staff/api/device/pending",
		"POST /staff/api/device/approve/begin",
		"POST /staff/api/device/approve/finish",
		"POST /staff/api/device/deny",
		"GET /staff/api/staff/{id}/credentials",
		"GET /staff/api/orgs",
	} {
		if ok, why := admitted(p); ok || why != staffauth.CodeDeviceSession {
			t.Errorf("%s: a device session is admitted (%v, %q), want %s", p, ok, why, staffauth.CodeDeviceSession)
		}
	}
	// Support sign-in's pattern is built from oidcissuer's constant, so it
	// is checked by its action.
	if a, ok := actions["ActionSupportSignIn"]; !ok || staffauth.AuthorizeSession(staffauth.RoleAdmin, staffauth.MethodDevice, a, now, now).Code != staffauth.CodeDeviceSession {
		t.Error("support sign-in admits a device session")
	}
}
