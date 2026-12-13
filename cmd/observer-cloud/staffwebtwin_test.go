package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/webscan"
)

// staffwebtwin_test.go: the reverse of TestStaffConsoleCLIParity (T18, Rahul
// 2026-12-07: "anything that we do on console, we should also be able to do
// via the web UI"). Every leaf verb of `observer-cloud staff`, `deletions`
// and `signer` has a web twin in the staff console (webcloud/src/staff), a
// written exemption, or a counted TODO. A route verb (a staffConsoleParity
// row) has its twin when the staff console calls its route, which this test
// finds by scanning the console's sources.

// staffWebTwin is one row for a verb that is not a staff route verb.
type staffWebTwin struct{ Page, Route, Exempt, TODO string }

// staffWebTwinTODOMax only shrinks.
const staffWebTwinTODOMax = 0

// staffWebTwins: the staff, deletions and signer verbs with no route row.
var staffWebTwins = map[string]staffWebTwin{
	"staff serve":                         {Exempt: "daemon: it is the staff console's own server"},
	"staff enrol":                         {Exempt: "trust: creates a staff member and prints the one-time code their first passkey is registered with; it is the staff console's trust root, run by the box operator with the staff database login, so a stolen staff session cannot mint staff members"},
	"staff revoke-credential":             {Exempt: "trust: the staff console's only recovery path for a lost or stolen passkey (it ends every session that passkey signed in); it must work when no passkey does, so it runs on the box with the staff database login"},
	"staff sessions":                      {Exempt: "trust: lists a staff member's live sessions beside end-sessions, on the box with the staff database login; the browser shows its own session at /staff/api/me"},
	"staff end-sessions":                  {Exempt: "trust: ends a staff member's sessions (a lost laptop holding a CLI sign-in) without revoking a passkey; like revoke-credential it must work when no passkey does, so it runs on the box with the staff database login"},
	"staff login":                         {Exempt: "trust: the CLI's own staff device login; its web side is the approval page /staff/device (a passkey assertion)"},
	"staff logout":                        {Exempt: "trust: revokes the CLI's own staff device session and deletes its file; the browser signs out with its own session"},
	"signer document build":               {Exempt: "trust: builds and signs the availability document with the signer's key on the signer host; the staff console issues it through the signer (staff availability issue) and never holds the key"},
	"signer document keygen":              {Exempt: "trust: creates the document signer's private key on the signer host; a web path to it would defeat the signer's isolation"},
	"signer document public-key":          {Exempt: "trust: prints the document signer's public key on the signer host, for the verifiers' pin"},
	"signer document raise-floor history": {Exempt: "trust: reads the signer host's own floor history file, where the signer's state lives"},
	"signer document serve":               {Exempt: "daemon: the document signer's own process on its own socket"},
	"signer oidc build":                   {Exempt: "trust: builds the support OIDC issuer's signed key set on the signer host"},
	"signer oidc keygen":                  {Exempt: "trust: creates a support OIDC issuer signing key on the signer host"},
	"signer oidc promote":                 {Exempt: "trust: rotates the support OIDC issuer's current key on the signer host"},
	"signer oidc public-key":              {Exempt: "trust: prints a support OIDC issuer public key on the signer host"},
	"signer oidc retire":                  {Exempt: "trust: retires a support OIDC issuer key on the signer host"},
	"signer oidc serve":                   {Exempt: "daemon: the support OIDC signer's own process on its own socket"},
}

func staffLeaves(root *cobra.Command) []string {
	var out []string
	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		for _, k := range c.Commands() {
			if k.Name() == "help" || k.Name() == "completion" {
				continue
			}
			p := strings.TrimSpace(path + " " + k.Name())
			if len(k.Commands()) == 0 {
				out = append(out, p)
				continue
			}
			walk(k, p)
		}
	}
	for _, top := range []string{"staff", "deletions", "signer"} {
		c, _, err := root.Find([]string{top})
		if err != nil || c == root {
			continue
		}
		walk(c, top)
	}
	sort.Strings(out)
	return out
}

// TestEveryStaffVerbHasAWebTwin: see the file comment.
func TestEveryStaffVerbHasAWebTwin(t *testing.T) {
	web, err := webscan.Load("../../webcloud/src/staff")
	if err != nil {
		t.Fatal(err)
	}
	routeOf := map[string][]string{}
	for r, row := range staffConsoleParity {
		if row.Verb != "" {
			routeOf[row.Verb] = append(routeOf[row.Verb], r)
		}
	}
	leaves := staffLeaves(newRootCmd())
	if len(leaves) < 20 {
		t.Fatalf("only %d staff verbs; the walk would be vacuous", len(leaves))
	}
	isLeaf := map[string]bool{}
	todo := 0
	for _, v := range leaves {
		isLeaf[v] = true
		if row, ok := staffWebTwins[v]; ok {
			set := 0
			for _, s := range []string{row.Page, row.Exempt, row.TODO} {
				if s != "" {
					set++
				}
			}
			if set != 1 {
				t.Errorf("staffWebTwins[%q]: set exactly one of Page, Exempt, TODO", v)
			}
			if row.TODO != "" {
				todo++
			}
			if row.Page != "" && len(web.Callers(row.Route, "/staff")) == 0 {
				t.Errorf("staffWebTwins[%q]: the staff console never calls %s", v, row.Route)
			}
			continue
		}
		rs, ok := routeOf[v]
		if !ok {
			t.Errorf("`observer-cloud %s` has no web twin: add a staffWebTwins row (the staff console screen, or an exemption)", v)
			continue
		}
		called := false
		for _, r := range rs {
			if strings.HasPrefix(webscan.RoutePath(r), "/staff/auth/") || len(web.Callers(r, "/staff")) > 0 {
				called = true
			}
		}
		if !called {
			t.Errorf("`observer-cloud %s` calls %v, which no staff console screen calls", v, rs)
		}
	}
	for v := range staffWebTwins {
		if !isLeaf[v] {
			t.Errorf("staffWebTwins row %q names no verb (stale row)", v)
		}
	}
	if todo != staffWebTwinTODOMax {
		t.Errorf("%d TODO rows, staffWebTwinTODOMax is %d: lower it when a twin lands", todo, staffWebTwinTODOMax)
	}
}
