//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security_scan_opengrep

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/seciac"
	"github.com/marmutapp/superbased-observer/internal/secreach"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
)

// TestEveryCodeSecurityReasonHasAFix is the no-dead-ends rule for Code
// security (lead ruling 2026-12-15, docs/app-design-system.md "Every
// reason links to its fix"): every reason a Code security line can show
// has a row in the dashboard's one fix table (web/src/lib/codeSecurityFixes.ts),
// and a row the person or their organization can act on carries at least
// one action (a link, a button, a terminal command or a request). A new
// reason in any of these lists fails here until its row is written.
func TestEveryCodeSecurityReasonHasAFix(t *testing.T) {
	rows := readFixTable(t)
	want := map[string][]string{
		"engine":  append(secengine.Blocks(), codeBlockMirrorFetch, seciac.BlockNoVendorRelease),
		"deps":    depscan.Reasons(),
		"upgrade": secupgrade.ReadinessCodes(),
		"result":  secupgrade.ResultFixReasons(),
		"triage":  {"not_selected", "not_built", "no_model", "blocked"},
		"exploit": {"unavailable", "kev_unavailable", "epss_unavailable"},
		"module":  {"inactive", "unverified", "no_daemon"},
		"online":  {dashapi.SecurityScanOnlineNeedsSCALIBR, dashapi.SecurityScanOnlineUnavailable, "config_unreadable"},
		"component": {
			string(components.ReasonNotAvailable), string(components.ReasonNotEntitled), string(components.ReasonPolicyDenied),
			string(components.ReasonPolicyUnlisted), string(components.ReasonAboveCeiling), string(components.ReasonDenied),
			string(components.ReasonDeniedDependency), string(components.ReasonRequiresNotCompiled), string(components.ReasonNotCompiled),
		},
	}
	for _, r := range secreach.Reasons() {
		want["reach"] = append(want["reach"], string(r))
	}
	for _, g := range depsOnlineGate {
		want["online"] = append(want["online"], g.reason)
	}
	for family, codes := range want {
		for _, code := range codes {
			key := family + ":" + code
			row, ok := rows[key]
			if !ok {
				t.Errorf("%s has no row in the fix table: add one (who can fix it, the words, and its link or button)", key)
				continue
			}
			if row.who != "nobody" && !row.hasAction {
				t.Errorf("%s: who %q but no action: give it a link, button or request, or make it who \"nobody\" and say why", key, row.who)
			}
		}
	}
	// Words that tell the reader to do something carry the action that does
	// it, whoever the row says can fix it (lead review 2026-12-15): "scan
	// again" has the Scan button, "restart" the Restart control, "update
	// Observer" the updates page, and any other command (commit, install,
	// add, refresh) at least one action.
	for key, row := range rows {
		for _, verb := range imperativeVerbs(row.words) {
			need, ok := verbAction[verb]
			switch {
			case ok && !strings.Contains(row.body, need):
				t.Errorf("%s says %q but has no %s action: %q", key, verb, need, row.words)
			case !ok && !row.hasAction:
				t.Errorf("%s says %q but has no action: give it the link, button or terminal that does it, or reword it: %q", key, verb, row.words)
			}
		}
	}
	// Every tool Try this upgrade can need has its install page, so a
	// tool_missing line always links somewhere.
	install := readToolInstall(t)
	for _, tool := range secupgrade.Tools() {
		if !install[tool] {
			t.Errorf("upgrade tool %q has no TOOL_INSTALL row in the fix table: add its install page", tool)
		}
	}
}

// verbAction is the action a verb's line must carry (a substring of the
// row's source); a verb not listed needs any action.
var verbAction = map[string]string{
	"scan":    "SCAN_AGAIN",
	"restart": "RESTART",
	"update":  "UPDATES",
}

// imperativeRE finds a command: one of the verbs at the start of a
// sentence or a clause ("Scan again.", ", or update Observer", "then scan
// again"), never a noun ("one scan checks", "a rescan").
var imperativeRE = regexp.MustCompile(`(?i)(?:^|[.;:]\s+|\b(?:or|then|and)\s+)(scan|commit|update|restart|install|add|refresh)\b`)

func imperativeVerbs(words string) []string {
	var out []string
	for _, m := range imperativeRE.FindAllStringSubmatch(words, -1) {
		out = append(out, strings.ToLower(m[1]))
	}
	return out
}

// readToolInstall reads the keys of the fix table's TOOL_INSTALL map.
func readToolInstall(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "codeSecurityFixes.ts"))
	if err != nil {
		t.Fatalf("read the fix table: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "export const TOOL_INSTALL")
	if start < 0 {
		t.Fatal("TOOL_INSTALL not found")
	}
	end := strings.Index(src[start:], "\n};")
	if end < 0 {
		t.Fatal("TOOL_INSTALL has no end")
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*"?([a-z0-9_]+)"?:\s*\{`).FindAllStringSubmatch(src[start:start+end], -1) {
		out[m[1]] = true
	}
	return out
}

type fixRow struct {
	who       string
	words     string
	body      string
	hasAction bool
}

var (
	fixKeyRE   = regexp.MustCompile(`(?m)^\s*"([a-z_]+:[a-z_]+)":\s*\{`)
	fixWhoRE   = regexp.MustCompile(`who:\s*"([a-z]+)"`)
	fixWordsRE = regexp.MustCompile(`words:\s*"((?:[^"\\]|\\.)*)"`)
)

// readFixTable reads the rows between the BEGIN and END markers of the
// dashboard's fix table: each key, who can fix it and whether it lists any
// action.
func readFixTable(t *testing.T) map[string]fixRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "codeSecurityFixes.ts"))
	if err != nil {
		t.Fatalf("read the fix table: %v", err)
	}
	src := string(raw)
	begin := strings.Index(src, "// BEGIN CODE SECURITY FIXES")
	end := strings.Index(src, "// END CODE SECURITY FIXES")
	if begin < 0 || end < begin {
		t.Fatal("fix table markers not found")
	}
	block := src[begin:end]
	idx := fixKeyRE.FindAllStringSubmatchIndex(block, -1)
	out := make(map[string]fixRow, len(idx))
	for i, m := range idx {
		stop := len(block)
		if i+1 < len(idx) {
			stop = idx[i+1][0]
		}
		body := block[m[1]:stop]
		who := ""
		if w := fixWhoRE.FindStringSubmatch(body); w != nil {
			who = w[1]
		}
		words := ""
		if w := fixWordsRE.FindStringSubmatch(body); w != nil {
			words = w[1]
		}
		out[block[m[2]:m[3]]] = fixRow{who: who, words: words, body: body, hasAction: !regexp.MustCompile(`actions:\s*\[\s*\]`).MatchString(body)}
	}
	if len(out) == 0 {
		t.Fatal("no rows read from the fix table")
	}
	return out
}
