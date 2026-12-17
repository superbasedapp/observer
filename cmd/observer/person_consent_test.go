package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/components"
)

// personConsentCase is a row's test: args is a run the row refuses from an
// agent (after the row's path), preview a run it lets through (nil: the row
// refuses every run).
type personConsentCase struct {
	args    []string
	preview []string
}

// personConsentCases holds one case per personConsentVerbs row, keyed by
// its path (TestPersonConsentRows fails on a row without one).
var personConsentCases = map[string]personConsentCase{
	"security scan db accept":           {args: []string{"--yes"}},
	"security scan trivy-db accept":     {args: []string{"--yes"}},
	"security deps disclosure":          {args: []string{"--accept"}, preview: []string{}},
	"security lookup mode":              {args: []string{"remote", "--yes"}},
	"security lookup kinds":             {args: []string{"npm"}},
	"security lookup private":           {args: []string{"send", "--yes"}},
	"security lookup withdraw":          {args: []string{}},
	"security code install":             {args: []string{"--yes"}, preview: []string{"--plan"}},
	"security iac install":              {args: []string{"--yes"}, preview: []string{"--plan"}},
	"security scan install-osv-scanner": {args: []string{}, preview: []string{"--how"}},
	"security scan db import":           {args: []string{"/nonexistent/osv"}},
	"security scanners import":          {args: []string{"--file", "/nonexistent/scanner.toml"}},
	"security code rules import":        {args: []string{"/nonexistent/rules"}},
	"security dast accept":              {args: []string{"--yes"}},
	"security dast":                     {args: []string{"http://127.0.0.1:3000"}, preview: []string{}},
	"security dast run":                 {args: []string{"proj", "http://127.0.0.1:3000"}},
	"security triage accept":            {args: []string{"--yes"}},
	"security triage run":               {args: []string{"proj", "--yes"}},
	"security provenance consent":       {args: []string{"--notes=true", "--trailer=false"}},
	"security provenance rotate-key":    {args: []string{}},
	"guard approve":                     {args: []string{"R-001", "--ttl", "1h"}},
	"guard mcp approve":                 {args: []string{"some-server"}},
	"guard prompt allow":                {args: []string{"some-detector", "--global"}},
	"config proposals approve":          {args: []string{"7", "--yes"}},
	"config proposals reject":           {args: []string{"7"}},
	"telemetry consent":                 {args: []string{"off"}},
	"telemetry enable":                  {args: []string{}},
	"telemetry disable":                 {args: []string{}},
	"telemetry register":                {args: []string{"--code", "ABCD"}},
	"telemetry link join":               {args: []string{"ABCD-EFGH"}},
	"telemetry link new":                {args: []string{}},
	"telemetry link leave":              {args: []string{}},
	"telemetry link remove":             {args: []string{"install-1"}},
	"telemetry view-token create":       {args: []string{}},
	"telemetry view-token revoke":       {args: []string{"1"}},
	"cloud consent":                     {args: []string{"--session", "s-1", "--yes"}},
	"cloud consent grant":               {args: []string{"--purpose", "session_enrichment", "--yes"}},
	"cloud consent revoke":              {args: []string{"--purpose", "session_enrichment"}},
	"cloud enable":                      {args: []string{"--yes"}},
	"cloud relay enable":                {args: []string{"--consent", "ccp-relay-consent-v2"}},
	"cloud login":                       {args: []string{"--accept-terms"}, preview: []string{}},
}

// consentRun is one run of a row's verb under a stubbed caller.
type consentRun struct {
	ran    bool
	err    error
	stderr string
}

// runConsentVerb runs row's verb with args on a node whose guard is in
// mode, judged as caller. The verb's own work is replaced by a recorder
// (after the refusal's PreRunE, so only the refusal is under test); the
// row's command is resolved in a fresh tree. found is false when this
// build does not carry the verb: no command at the row's path, or only a
// group there whose one action is its help (guardCommandGroups marks it;
// the minimal edition has no `observer security dast <url>`, only the group
// the dashboard verb `security dast run` sits in).
func runConsentVerb(t *testing.T, row personConsentVerb, args []string, mode string, caller consentCaller) (consentRun, bool) {
	t.Helper()
	home := pinToolHomes(t)
	cfg := filepath.Join(home, ".observer", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[guard]\nenabled = true\nmode = \""+mode+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := thisProcessCaller
	thisProcessCaller = func(context.Context, string) consentCaller { return caller }
	t.Cleanup(func() { thisProcessCaller = prev })

	root := newRootCmd()
	cmd, ok := findExactCommand(root, row.path)
	if !ok || cmd.Annotations[annotationHelpOnlyGroup] == "true" {
		return consentRun{}, false
	}
	var res consentRun
	cmd.Run = nil
	cmd.RunE = func(*cobra.Command, []string) error { res.ran = true; return nil }
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(append(append([]string{}, row.path...), args...))
	res.err = root.Execute()
	res.stderr = errOut.String()
	return res, true
}

var (
	agentCaller  = consentCaller{agent: true, session: "sess-agent-1", rule: "I1-agent-ancestor"}
	personCaller = consentCaller{rule: "I5-cli"}
)

func TestPersonConsentRows(t *testing.T) {
	omits := len(components.Omitted()) > 0
	for _, row := range personConsentVerbs {
		key := strings.Join(row.path, " ")
		tc, ok := personConsentCases[key]
		if !ok {
			t.Errorf("row %q has no case in personConsentCases", key)
			continue
		}
		t.Run(key, func(t *testing.T) {
			for _, mode := range []string{"observe", "enforce"} {
				r, found := runConsentVerb(t, row, tc.args, mode, agentCaller)
				if !found {
					if omits {
						t.Skipf("%s is not in this build", key)
					}
					t.Fatalf("%s is not in the full build: the row names no command", key)
				}
				var code exitErr
				if r.ran || !errors.As(r.err, &code) || int(code) != personConsentExitCode {
					t.Fatalf("guard %s: an agent's run was not refused (ran=%v err=%v)", mode, r.ran, r.err)
				}
				want := "observer " + key
				for _, s := range []string{"Only a person does that", "sess-agent-1", "Type this yourself", want, row.what} {
					if !strings.Contains(r.stderr, s) {
						t.Errorf("guard %s: refusal lacks %q:\n%s", mode, s, r.stderr)
					}
				}
			}
			r, _ := runConsentVerb(t, row, tc.args, "observe", personCaller)
			if !r.ran || r.err != nil {
				t.Fatalf("a person's run did not reach the verb (ran=%v err=%v stderr=%s)", r.ran, r.err, r.stderr)
			}
			if tc.preview != nil {
				r, _ := runConsentVerb(t, row, tc.preview, "enforce", agentCaller)
				if !r.ran || r.err != nil {
					t.Fatalf("an agent's preview %v was refused (err=%v stderr=%s)", tc.preview, r.err, r.stderr)
				}
			}
		})
	}
	for key := range personConsentCases {
		found := false
		for _, row := range personConsentVerbs {
			if strings.Join(row.path, " ") == key {
				found = true
			}
		}
		if !found {
			t.Errorf("personConsentCases has %q, which is no row", key)
		}
	}
}

// TestPersonConsentCommandLine pins the handed command: the path, the flags
// set (a value quoted when it needs it, in the form its flag prints it) and
// the arguments.
func TestPersonConsentCommandLine(t *testing.T) {
	row := personConsentVerb{path: []string{"guard", "approve"}, what: "grant a guard exception"}
	r, found := runConsentVerb(t, row, []string{"R-001", "--ttl", "1h", "--session", "it's s1"}, "observe", agentCaller)
	if !found {
		t.Skip("guard is not in this build")
	}
	want := `observer guard approve --session 'it'\''s s1' --ttl 1h0m0s R-001`
	if !strings.Contains(r.stderr, "  "+want+"\n") {
		t.Fatalf("command line: want %q in\n%s", want, r.stderr)
	}
}

// TestPersonConsentHelpIsNotRefused: asking a verb for help is not the
// verb, so an agent still reads it.
func TestPersonConsentHelpIsNotRefused(t *testing.T) {
	row := personConsentVerbs[0]
	r, found := runConsentVerb(t, row, []string{"--help"}, "enforce", agentCaller)
	if !found {
		t.Skip("not in this build")
	}
	if r.err != nil || strings.Contains(r.stderr, "Only a person") {
		t.Fatalf("help was refused: err=%v stderr=%s", r.err, r.stderr)
	}
}

func TestEnvMarkerCaller(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c := envMarkerCallerOf(env(map[string]string{"CLAUDE_CODE_SESSION_ID": "s-9"})); !c.agent || c.session != "s-9" || c.rule != "I2-agent-env-marker" {
		t.Fatalf("marker: %+v", c)
	}
	if c := envMarkerCallerOf(env(nil)); c.agent || c.rule != "I5-cli" {
		t.Fatalf("no marker: %+v", c)
	}
}
