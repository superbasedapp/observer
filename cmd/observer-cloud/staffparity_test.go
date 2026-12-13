package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// staffParityRow is one staff console route's CLI answer (T10 web/CLI
// parity): the `observer-cloud` verb that does the same on the cloud box, a
// reasoned exemption, or a TODO (the screen has no verb yet).
type staffParityRow struct{ Verb, Exempt, TODO string }

// staffConsoleTODOMax is the ratchet: lower it when a verb lands.
const staffConsoleTODOMax = 0

// staffConsoleParity maps every staff console route (internal/cloudserver/api
// staff.go staffRoutes, plus the console shell staffconsole.go mounts).
var staffConsoleParity = map[string]staffParityRow{
	"POST /staff/auth/webauthn/register/begin":        {Exempt: "staff passkey registration (WebAuthn ceremony), browser only; `staff enrol` issues the enrolment"},
	"POST /staff/auth/webauthn/register/finish":       {Exempt: "staff passkey registration (WebAuthn ceremony), browser only"},
	"POST /staff/auth/webauthn/assert/begin":          {Exempt: "staff sign-in (WebAuthn ceremony), browser only"},
	"POST /staff/auth/webauthn/assert/finish":         {Exempt: "staff sign-in (WebAuthn ceremony), browser only"},
	"POST /staff/auth/logout":                         {Verb: "staff logout"},
	"GET /staff/api/me":                               {Exempt: "the browser staff session's own identity; the CLI runs as the operator on the cloud box"},
	"GET oidcissuer.SupportAuthorizePath":             {Exempt: "staff support sign-in into a customer org: an OIDC browser redirect with a passkey step"},
	"GET /staff/api/log":                              {Verb: "staff log"},
	"GET /staff/api/availability":                     {Verb: "staff availability list"},
	"PUT /staff/api/availability/{section}/{key}":     {Verb: "staff availability set"},
	"DELETE /staff/api/availability/{section}/{key}":  {Verb: "staff availability delete"},
	"GET /staff/api/availability/document":            {Verb: "signer document"},
	"GET /staff/api/availability/preview":             {Verb: "staff availability preview"},
	"POST /staff/api/availability/issue":              {Verb: "staff availability issue"},
	"POST /staff/api/availability/issue/{id}/cancel":  {Verb: "staff availability cancel"},
	"GET /staff/api/deletions":                        {Verb: "deletions status"},
	"GET /staff/api/team-allowlist":                   {Verb: "staff team-allowlist list"},
	"POST /staff/api/team-allowlist":                  {Verb: "staff team-allowlist add"},
	"DELETE /staff/api/team-allowlist/{id}":           {Verb: "staff team-allowlist remove"},
	"GET /staff/api/features":                         {Verb: "staff features"},
	"GET /staff/api/orgs":                             {Verb: "staff orgs list"},
	"GET /staff/api/orgs/{id}":                        {Verb: "staff orgs show"},
	"GET /staff/api/orgs/{id}/components":             {Verb: "staff orgs components"},
	"PUT /staff/api/orgs/{id}/components/{component}": {Verb: "staff orgs component set"},
	"GET /staff/api/assistant":                        {Verb: "staff assistant"},
	// The web twins of three operator verbs (T18.3b): each route calls the
	// function its verb calls (staffdeletions.go).
	"GET /staff/api/staff/{id}/credentials":     {Verb: "staff credentials"},
	"GET /staff/api/orgs/{id}/deletion/dry-run": {Verb: "deletions dry-run"},
	"POST /staff/api/deletions/{id}/resume":     {Verb: "deletions resume"},
	// The staff device login (L3): the CLI's own sign-in, and the console
	// page that approves it with a passkey in the browser.
	"POST /staff/auth/device/code":          {Verb: "staff login"},
	"POST /staff/auth/device/token":         {Verb: "staff login"},
	"GET /staff/api/device/pending":         {Exempt: "the approval page of a CLI sign-in: a staff member approves it in the browser with a passkey; the CLI is what is being approved"},
	"POST /staff/api/device/approve/begin":  {Exempt: "the approval of a CLI sign-in (WebAuthn ceremony), browser only"},
	"POST /staff/api/device/approve/finish": {Exempt: "the approval of a CLI sign-in (WebAuthn ceremony), browser only"},
	"POST /staff/api/device/deny":           {Exempt: "refusing a CLI sign-in on its approval page, browser only"},
	// The telemetry lane's screen (private fork).
	"GET /staff/api/telemetry/overview": {Verb: "staff telemetry overview"},
	"GET /staff/api/telemetry/models":   {Verb: "staff telemetry models"},
	"GET /staff/api/telemetry/errors":   {Verb: "staff telemetry errors"},
	"GET /staff/api/telemetry/install":  {Verb: "staff telemetry install"},
}

// staffConsoleRoutes reads staffRoutes' patterns from staff.go: every
// composite-literal field `pattern:`, resolving "METHOD " + a selector to its
// source text (the one pattern built from another package's constant).
func staffConsoleRoutes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "..", "internal", "cloudserver", "api", "staff.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var resolve func(e ast.Expr) (string, bool)
	resolve = func(e ast.Expr) (string, bool) {
		switch v := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(v.Value)
			return s, err == nil
		case *ast.SelectorExpr:
			if x, ok := v.X.(*ast.Ident); ok {
				return x.Name + "." + v.Sel.Name, true
			}
		case *ast.BinaryExpr:
			l, lok := resolve(v.X)
			r, rok := resolve(v.Y)
			return l + r, lok && rok
		}
		return "", false
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "pattern" {
			return true
		}
		p, ok := resolve(kv.Value)
		if !ok {
			t.Errorf("%s: a staff route pattern this test cannot resolve", fset.Position(kv.Pos()))
			return true
		}
		out = append(out, p)
		return true
	})
	return out
}

// TestStaffConsoleCLIParity: every staff console route has an observer-cloud
// verb, a reasoned exemption, or a TODO row; the TODO list never grows.
func TestStaffConsoleCLIParity(t *testing.T) {
	routes := staffConsoleRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("only %d staff routes found; the walk would be vacuous", len(routes))
	}
	root := newRootCmd()
	seen := map[string]bool{}
	todo := 0
	for _, r := range routes {
		seen[r] = true
		p, ok := staffConsoleParity[r]
		if !ok {
			t.Errorf("staff console route %q has no CLI verb: add one, or a reasoned exemption", r)
			continue
		}
		set := 0
		for _, v := range []string{p.Verb, p.Exempt, p.TODO} {
			if strings.TrimSpace(v) != "" {
				set++
			}
		}
		if set != 1 {
			t.Errorf("row %q must set exactly one of Verb, Exempt, TODO", r)
		}
		if p.Verb != "" {
			c, rest, err := root.Find(strings.Fields(p.Verb))
			if err != nil || c == root || len(rest) != 0 || !strings.HasSuffix(c.CommandPath(), p.Verb) {
				t.Errorf("row %q names `observer-cloud %s`, which is not in the command tree", r, p.Verb)
			}
		}
		if p.TODO != "" {
			todo++
		}
	}
	for r := range staffConsoleParity {
		if !seen[r] {
			t.Errorf("row %q names a route staff.go does not register (stale row)", r)
		}
	}
	if todo != staffConsoleTODOMax {
		t.Errorf("%d TODO rows, staffConsoleTODOMax is %d: lower it when a verb lands, never raise it", todo, staffConsoleTODOMax)
	}
}
