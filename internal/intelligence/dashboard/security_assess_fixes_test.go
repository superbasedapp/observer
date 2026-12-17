//go:build !sbo_omit_security

package dashboard

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// fixRowKey matches one row of the web table of fixes: two spaces, the key, then `: (`.
var fixRowKey = regexp.MustCompile(`(?m)^  ([a-z][a-z0-9_]*): \(`)

// webFixKeys reads the keys of the rows between the markers of the web table.
func webFixKeys(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", "lib", "secAssessFixes.ts"))
	if err != nil {
		t.Fatalf("read the web table of fixes: %v", err)
	}
	src := string(data)
	_, rest, ok := strings.Cut(src, "// BEGIN FIX_ROWS")
	if !ok {
		t.Fatal("secAssessFixes.ts has no BEGIN FIX_ROWS marker")
	}
	block, _, ok := strings.Cut(rest, "// END FIX_ROWS")
	if !ok {
		t.Fatal("secAssessFixes.ts has no END FIX_ROWS marker")
	}
	var keys []string
	for _, m := range fixRowKey.FindAllStringSubmatch(block, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// TestEveryAssessReasonHasAWebFix pins the operator rule "no dead ends": every
// reason code the assessment screens can show has a row in the web table of
// fixes (web/src/lib/secAssessFixes.ts), and every row names a code Go still
// has. A reason added in Go without a row fails here and names the code.
func TestEveryAssessReasonHasAWebFix(t *testing.T) {
	want := map[string]string{}
	add := func(key, what string) { want[key] = what }
	for _, r := range secassess.ReplayReasons {
		add("replay_"+r.Code, "secassess.ReplayReasons "+r.Code)
	}
	for _, c := range secassess.CloseReasonCodes() {
		add("close_"+c, "secassess.CloseReasonCodes "+c)
	}
	for _, c := range []string{codeCloseAgent, codeReopenAgent, codeReopenNotClosed, codeCallerRefused, codeCallerCheckOff, codeCallerCheckUnbuilt} {
		add("close_"+c, "the close and reopen routes' refusal "+c)
	}
	for _, c := range secrecord.Codes() {
		add(c, "secrecord.Codes "+c)
	}
	add("launch_"+codeRecordRefused, "the launch refusal "+codeRecordRefused)
	for _, c := range []string{secassess.CodeTargetsSingleOnly, secassess.CodeTargetsTooMany, secassess.CodeTargetsConflict, codeRetestSeveral} {
		add("launch_"+c, "the several-addresses refusal "+c)
	}
	for _, c := range []string{secassess.CodeSubAgentsNotOffered, secassess.CodeSubAgentsNeedHelper} {
		add("launch_"+c, "the sub-agents refusal "+c)
	}
	// The start refusals: every row of the eligibility table, except those the
	// several-addresses and sub-agents rows above already carry (they have their own
	// family); the refusals of a relaxation row; and the preflight notes that name an action.
	for _, c := range secassess.RefusalCodes() {
		if _, ok := want["launch_"+c]; !ok {
			add("start_"+c, "secassess.RefusalCodes "+c)
		}
	}
	for _, c := range secassess.ConsentCodes() {
		add("start_"+c, "secassess.ConsentCodes "+c)
	}
	for _, c := range secassess.ActionNotes() {
		add("start_"+c, "secassess.ActionNotes "+c)
	}
	for _, c := range secassess.DueReasonCodes() {
		add("due_"+c, "secassess.DueReasonCodes "+c)
	}
	add("due_"+codeDueConfirmRequired, "the Due reminder route's held answer "+codeDueConfirmRequired)
	for _, c := range secassessapi.RefusalCodes() {
		add("api_"+c, "secassessapi.RefusalCodes "+c)
	}
	for _, c := range secassessapi.WillReasonCodes() {
		add("api_"+c, "secassessapi.WillReasonCodes "+c)
	}
	for _, c := range []string{codeAPIUnavailable, codeAPIBadRequest, codeAPIFile, codeAPIAccount, codeAPIBusy} {
		add("api_"+c, "the API test routes' refusal "+c)
	}
	for _, c := range secassessapi.ResultReasonCodes() {
		add("apires_"+c, "secassessapi.ResultReasonCodes "+c)
	}
	for _, c := range secassessapi.StopReasonCodes() {
		add("apires_stop_"+c, "secassessapi.StopReasonCodes "+c)
	}

	// The dashboard writes the five file codes as words in its own file (the web
	// table of refusal words reads them there); the list above must match them.
	src, err := os.ReadFile("security_assess_apitest.go")
	if err != nil {
		t.Fatalf("read security_assess_apitest.go: %v", err)
	}
	for _, c := range []string{secassessapi.CodeSpecMissing, secassessapi.CodeSpecPath, secassessapi.CodeSpecAbsent, secassessapi.CodeSpecNotFile, secassessapi.CodeSpecUnreadable} {
		if !strings.Contains(string(src), `Code: "`+c+`"`) {
			t.Errorf("security_assess_apitest.go no longer sends the file code %q that secassessapi.RefusalCodes lists", c)
		}
	}

	have := map[string]bool{}
	for _, k := range webFixKeys(t) {
		have[k] = true
	}
	var missing, stale []string
	for k, what := range want {
		if !have[k] {
			missing = append(missing, k+" ("+what+")")
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok && !strings.HasPrefix(k, "ui_") {
			stale = append(stale, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("reasons with no row in web/src/lib/secAssessFixes.ts (every reason needs the action that fixes it, or a plain nobody-can-fix-this row): %s", strings.Join(missing, "; "))
	}
	if len(stale) > 0 {
		t.Errorf("rows in web/src/lib/secAssessFixes.ts for a reason Go does not have: %s", strings.Join(stale, "; "))
	}
	if !slices.Contains(webFixKeys(t), "ui_no_project") {
		t.Error("the table lost its ui_no_project row (no project known yet)")
	}
}
