package cedar

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
)

var update = flag.Bool("update", false, "regenerate the golden files under testdata/")

const (
	projA = "0123456789abcdef"
	projB = "fedcba9876543210"
)

func registry() mcpaccess.Registry {
	return mcpaccess.Registry{
		Issuer: "https://auth.acme.superbased.app", Org: "acme", GatewayBaseURI: "https://mcp-gw.acme.superbased.app", PolicyGen: 41,
		JudgeConfigured: true,
		VServers: []mcpaccess.VServer{
			{ID: "vs-gh", Slug: "gh", SenderConstraint: "bearer", Servers: []mcpaccess.Server{
				{ID: "srv_0011223344556677", Target: "srv_0011223344556677", CredentialMode: "service"},
				{ID: "gh-mirror", Target: "gh-mirror", CredentialMode: "service"},
			}},
			{ID: "vs-db", Slug: "db", SenderConstraint: "bearer", Projects: []string{projA}, Servers: []mcpaccess.Server{
				{ID: "db", Target: "db", Snapshot: &mcpaccess.ApprovedSnapshot{ID: "snap-1", Tools: []string{"query", "describe"}}},
				{ID: "docs", Target: "docs"},
			}},
		},
	}
}

func grant(id string, ord int, subj mcpaccess.Subject, res mcpaccess.Resource, eff mcpaccess.Effect) mcpaccess.Grant {
	return mcpaccess.Grant{ID: id, Ord: ord, Subject: subj, Resource: res, Action: mcpaccess.ActionCall, Effect: eff, Enabled: true}
}

func anySubj() mcpaccess.Subject { return mcpaccess.Subject{Kind: mcpaccess.SubjectAny} }

func gh(name string) mcpaccess.Resource { return mcpaccess.Resource{VServer: "vs-gh", Name: name} }

func pdp(c *mcpaccess.Conditions) *mcpaccess.PDPConditions {
	if c.PDPConditions == nil {
		c.PDPConditions = &mcpaccess.PDPConditions{}
	}
	return c.PDPConditions
}

func f64(v float64) *float64 { return &v }

func raw(s string) json.RawMessage { return json.RawMessage(s) }

type goldenCase struct {
	name   string
	now    int64
	grants func() []mcpaccess.Grant
}

func goldenCases() []goldenCase {
	return []goldenCase{
		{name: "allow_any_subject", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{grant("g-any", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)}
		}},
		{name: "product_attested", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{grant("g-product", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectProduct, Value: "claude-code"}, gh("create_issue"), mcpaccess.EffectAllow)}
		}},
		{name: "user_subject", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{grant("g-user", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectUser, Value: "usr_42"}, gh("create_issue"), mcpaccess.EffectAllow)}
		}},
		{name: "group_subject", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{grant("g-group", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectGroup, Value: "platform-eng"}, gh("create_issue"), mcpaccess.EffectAllow)}
		}},
		{name: "team_context_gated", grants: func() []mcpaccess.Grant {
			team := mcpaccess.Subject{Kind: mcpaccess.SubjectTeam, Value: "team-payments"}
			return []mcpaccess.Grant{
				grant("g-team-allow", 1, team, gh("create_issue"), mcpaccess.EffectAllow),
				grant("g-team-deny", 2, team, gh("delete_repo"), mcpaccess.EffectDeny),
			}
		}},
		{name: "project_context_gated", grants: func() []mcpaccess.Grant {
			declared := mcpaccess.Subject{Kind: mcpaccess.SubjectProject, Value: projA}
			other := mcpaccess.Subject{Kind: mcpaccess.SubjectProject, Value: projB}
			return []mcpaccess.Grant{
				// vs-gh declares no project scope: an allow fails closed.
				grant("g-proj-allow-undeclared", 1, declared, gh("create_issue"), mcpaccess.EffectAllow),
				// vs-db declares projA: the absent branch is the constant true.
				grant("g-proj-allow-declared", 2, declared, mcpaccess.Resource{VServer: "vs-db", Name: "query"}, mcpaccess.EffectAllow),
				// vs-db declares projA only: projB's absent branch is false even for a deny.
				grant("g-proj-deny-undeclared", 3, other, mcpaccess.Resource{VServer: "vs-db", Name: "describe"}, mcpaccess.EffectDeny),
				// an ask on vs-gh: no declared scope, fail closed = matches.
				grant("g-proj-ask", 4, other, gh("merge_pr"), mcpaccess.EffectAsk),
			}
		}},
		{name: "deny", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{
				grant("g-allow-all", 1, anySubj(), gh(""), mcpaccess.EffectAllow),
				grant("g-deny-delete", 2, anySubj(), gh("delete_repo"), mcpaccess.EffectDeny),
			}
		}},
		{name: "ask", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{
				grant("g-allow-all", 1, anySubj(), gh(""), mcpaccess.EffectAllow),
				grant("g-ask-merge", 2, mcpaccess.Subject{Kind: mcpaccess.SubjectEnv, Value: "prod"}, gh("merge_pr"), mcpaccess.EffectAsk),
			}
		}},
		{name: "judge_criterion", grants: func() []mcpaccess.Grant {
			g := grant("g-judge", 1, anySubj(), gh("create_issue"), mcpaccess.EffectJudge)
			pdp(&g.Conditions).Judge = &mcpaccess.JudgeSpec{Criterion: "refuse issues that mention \"credentials\"\nor tokens"}
			return []mcpaccess.Grant{g}
		}},
		{name: "floors", grants: func() []mcpaccess.Grant {
			g := grant("g-floors", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectAgentKind, Value: "coding"}, gh("create_issue"), mcpaccess.EffectAllow)
			g.Conditions.RequiresCredAssurance = "workload_bound"
			g.Conditions.RequiresClientAttestation = "configured"
			return []mcpaccess.Grant{g}
		}},
		{name: "server_narrowed", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{
				grant("g-by-id", 1, anySubj(), mcpaccess.Resource{VServer: "vs-gh", Server: "srv_0011223344556677", Name: "create_issue"}, mcpaccess.EffectAllow),
				grant("g-by-target", 2, anySubj(), mcpaccess.Resource{VServer: "vs-gh", Server: "gh-mirror", Name: "*"}, mcpaccess.EffectAllow),
			}
		}},
		{name: "any_name", grants: func() []mcpaccess.Grant {
			g := grant("g-read-any", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectWorkspace, Value: "ws-main"}, gh("*"), mcpaccess.EffectAllow)
			g.Action = mcpaccess.ActionRead
			l := grant("g-list", 2, anySubj(), gh(""), mcpaccess.EffectAllow)
			l.Action = mcpaccess.ActionList
			return []mcpaccess.Grant{grant("g-call-any", 0, anySubj(), gh(""), mcpaccess.EffectAllow), g, l}
		}},
		{name: "snapshot_pinned", grants: func() []mcpaccess.Grant {
			db := func(server, name string) mcpaccess.Resource {
				return mcpaccess.Resource{VServer: "vs-db", Server: server, Name: name}
			}
			return []mcpaccess.Grant{
				grant("g-snap-any", 1, anySubj(), db("", ""), mcpaccess.EffectAllow),
				grant("g-snap-approved", 2, anySubj(), db("", "query"), mcpaccess.EffectAllow),
				grant("g-snap-unapproved", 3, anySubj(), db("db", "drop_table"), mcpaccess.EffectAllow),
				grant("g-snap-pinned-server", 4, anySubj(), db("db", ""), mcpaccess.EffectAllow),
				grant("g-snap-unpinned-server", 5, anySubj(), db("docs", "search"), mcpaccess.EffectAllow),
			}
		}},
		{name: "args_expressible", grants: func() []mcpaccess.Grant {
			g := grant("g-args", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			pdp(&g.Conditions).Args = []mcpaccess.ArgPredicate{
				{Path: "repo", Op: mcpaccess.ArgEquals, Value: raw(`"acme/web"`)},
				{Path: "priority", Op: mcpaccess.ArgEquals, Value: raw(`2`)},
				{Path: "draft", Op: mcpaccess.ArgEquals, Value: raw(`false`)},
				{Path: "labels.0", Op: mcpaccess.ArgEquals, Value: raw(`{"name": "bug", "color":"red"}`)},
				{Path: "state", Op: mcpaccess.ArgIn, Values: []json.RawMessage{raw(`"open"`), raw(`"closed"`)}},
				{Path: "kind", Op: mcpaccess.ArgIn, Values: []json.RawMessage{raw(`"x"`), raw(`7`), raw(`null`)}},
				{Path: "title", Op: mcpaccess.ArgPrefix, Prefix: `[*] "q" \ `},
				{Path: "count", Op: mcpaccess.ArgRange, Min: f64(0.5), Max: f64(10)},
				{Path: "page", Op: mcpaccess.ArgRange, Max: f64(1e300)},
			}
			return []mcpaccess.Grant{g}
		}},
		{name: "args_inexpressible", grants: func() []mcpaccess.Grant {
			g := grant("g-args-x", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			pdp(&g.Conditions).Args = []mcpaccess.ArgPredicate{
				{Path: "repo", Op: mcpaccess.ArgPrefix, Prefix: "acme/"},
				{Path: "branch", Op: mcpaccess.ArgRegex, Pattern: `feature/[a-z0-9-]+`},
				{Path: "body", Op: mcpaccess.ArgSize, Max: f64(4096)},
			}
			return []mcpaccess.Grant{g}
		}},
		{name: "taints", grants: func() []mcpaccess.Grant {
			g := grant("g-taints", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			pdp(&g.Conditions).Taints = []string{"pii", "secrets.github_pat"}
			return []mcpaccess.Grant{g}
		}},
		{name: "result_scan", grants: func() []mcpaccess.Grant {
			g := grant("g-scan", 1, anySubj(), gh("get_file"), mcpaccess.EffectAllow)
			pdp(&g.Conditions).ResultScan = &mcpaccess.ResultScan{Detectors: []string{"secrets", "pii.card"}, Action: mcpaccess.ResultRedact}
			return []mcpaccess.Grant{g}
		}},
		{name: "dropped_disabled_expired", now: 1_800_000_000, grants: func() []mcpaccess.Grant {
			off := grant("g-disabled", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			off.Enabled = false
			old := grant("g-expired", 2, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			old.Conditions.ExpiresAt = 1_700_000_000
			live := grant("g-live", 3, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			live.Conditions.ExpiresAt = 1_900_000_000
			return []mcpaccess.Grant{off, old, live}
		}},
		{name: "string_escaping", grants: func() []mcpaccess.Grant {
			return []mcpaccess.Grant{grant("g\"esc\\aped\n", 1, mcpaccess.Subject{Kind: mcpaccess.SubjectUser, Value: "a\"b\\c\td\x01e f"}, gh("tool*name\"x"), mcpaccess.EffectAllow)}
		}},
		{name: "hierarchy_order", grants: func() []mcpaccess.Grant {
			p := grant("g-project-level", 1, anySubj(), gh("create_issue"), mcpaccess.EffectAllow)
			p.HierarchyLevel = 2
			t := grant("g-team-level", 5, anySubj(), gh("create_issue"), mcpaccess.EffectAsk)
			t.HierarchyLevel = 1
			t.AuditClass = "strict"
			o := grant("g-org-level", 9, anySubj(), gh("delete_repo"), mcpaccess.EffectDeny)
			return []mcpaccess.Grant{p, t, o}
		}},
	}
}

// TestCedarExportGolden pins every grant shape's Cedar rendering, notes
// included (as a trailing comment block, so the golden file is itself a
// valid policy set), plus the shared schema.
func TestCedarExportGolden(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			spec := mcpaccess.Spec{Registry: registry(), Grants: tc.grants()}
			b, err := Export(spec, tc.now)
			if err != nil {
				t.Fatalf("Export: %v", err)
			}
			again, err := Export(spec, tc.now)
			if err != nil || again.Policies != b.Policies || strings.Join(again.Notes, "\n") != strings.Join(b.Notes, "\n") {
				t.Fatalf("Export is not deterministic (err %v)", err)
			}
			got := b.Policies
			if len(b.Notes) > 0 {
				got += "\n// --- Bundle.Notes (not part of the policy set) ---\n"
				for _, n := range b.Notes {
					got += "// " + strings.ReplaceAll(n, "\n", " ") + "\n"
				}
			}
			compareGolden(t, filepath.Join("testdata", tc.name+".cedar"), got)
			compareGolden(t, filepath.Join("testdata", "schema.cedarschema"), b.Schema)
		})
	}
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (run with -update): %v", path, err)
	}
	if string(want) != got {
		t.Fatalf("%s differs (run with -update to regenerate)\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}

// TestExportReturnsLintError: an error-severity lint finding is returned
// unchanged, never rendered.
func TestExportReturnsLintError(t *testing.T) {
	g := grant("g-bad", 1, anySubj(), gh("create_issue"), mcpaccess.EffectDeny)
	g.Conditions.RequiresCredAssurance = "node_enrolled" // a floor on a deny
	_, err := Export(mcpaccess.Spec{Registry: registry(), Grants: []mcpaccess.Grant{g}}, 0)
	var le *mcpaccess.LintError
	if !errors.As(err, &le) || !mcpaccess.Has(le.Problems, mcpaccess.CodeConditionOnDeny) {
		t.Fatalf("err = %v, want *LintError with condition_on_deny", err)
	}
}

// TestSchemaIsSpecIndependent: Schema() is what every bundle carries.
func TestSchemaIsSpecIndependent(t *testing.T) {
	b, err := Export(mcpaccess.Spec{Registry: registry()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if b.Schema != Schema() {
		t.Fatal("bundle schema differs from Schema()")
	}
	if !strings.Contains(b.Policies, `@id("sbo:require:audience:vs-db")`) {
		t.Fatalf("an empty grant set still renders the invariants:\n%s", b.Policies)
	}
}

// TestCedarString pins the literal escaping.
func TestCedarString(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", `"plain"`},
		{`a"b`, `"a\"b"`},
		{`a\b`, `"a\\b"`},
		{"l1\nl2\r\t", `"l1\nl2\r\t"`},
		{"nul\x00bel\x07del\x7f", `"nul\u{0}bel\u{7}del\u{7f}"`},
		{"sep ", `"sep\u{2028}"`},
		{"bad\xffutf8", `"bad\u{fffd}utf8"`},
		{"unicodé ✓", `"unicodé ✓"`},
		{"star*", `"star*"`},
	}
	for _, c := range cases {
		if got := cedarString(c.in); got != c.want {
			t.Errorf("cedarString(%q) = %s, want %s", c.in, got, c.want)
		}
	}
	if got, want := cedarPrefixPattern(`a*b"`), `"a\*b\"*"`; got != want {
		t.Errorf("cedarPrefixPattern = %s, want %s", got, want)
	}
}

// TestEverySubjectKindHasARow: each subject kind a grant may carry maps
// onto a Principal attribute the schema declares.
func TestEverySubjectKindHasARow(t *testing.T) {
	kinds := []mcpaccess.SubjectKind{
		mcpaccess.SubjectUser, mcpaccess.SubjectProduct, mcpaccess.SubjectAgentDef, mcpaccess.SubjectAgentKind,
		mcpaccess.SubjectEnv, mcpaccess.SubjectWorkspace, mcpaccess.SubjectGroup, mcpaccess.SubjectTeam, mcpaccess.SubjectProject,
	}
	for _, k := range kinds {
		row, ok := subjectFor(k)
		if !ok {
			t.Errorf("subject kind %s has no row", k)
			continue
		}
		decl := "    " + row.attr
		if row.optional {
			decl += "?"
		}
		if !strings.Contains(schemaText, decl+": ") {
			t.Errorf("schema does not declare %q for %s", decl, k)
		}
	}
}

// TestEveryGrantableActionHasARow: every action Lint lets through has a
// Cedar action the schema declares.
func TestEveryGrantableActionHasARow(t *testing.T) {
	for _, a := range mcpaccess.Actions {
		if mcpaccess.CELUngrantable(a) {
			continue
		}
		row, ok := actionFor(a)
		if !ok {
			t.Errorf("action %s has no Cedar row", a)
			continue
		}
		if !strings.Contains(schemaText, `"`+row.name+`"`) || !strings.Contains(schemaText, "entity "+row.entity+" ") {
			t.Errorf("schema lacks action %q or entity %s", row.name, row.entity)
		}
	}
}

// TestGatedGrantsNeverWiden: every non-deny grant with a gate renders a
// companion gate forbid; a plain allow renders none.
func TestGatedGrantsNeverWiden(t *testing.T) {
	b, err := Export(mcpaccess.Spec{Registry: registry(), Grants: []mcpaccess.Grant{
		grant("g-allow", 1, anySubj(), gh(""), mcpaccess.EffectAllow),
		grant("g-ask", 2, anySubj(), gh("merge_pr"), mcpaccess.EffectAsk),
	}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.Policies, `@id("g-allow:gate")`) {
		t.Fatal("a plain allow rendered a gate forbid")
	}
	if !strings.Contains(b.Policies, `@id("g-ask:gate")`) {
		t.Fatalf("the ask rendered no gate forbid:\n%s", b.Policies)
	}
}
