//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secposture"
)

// keepAllSARIF is a findings file of n results, one per line of a.go.
func keepAllSARIF(n int) string {
	rs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		rs = append(rs, fmt.Sprintf(`{"ruleId":"python.rule-%d","level":"warning","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":%d}}}]}`, i, i+1))
	}
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[` + strings.Join(rs, ",") + `]}]}`
}

// keepAllServer is a server with one ended run of the kind and a findings file of n
// results in its run folder, the import selected, and the two seams recording which of
// them was called and with how many results.
type keepAllServer struct {
	s                      *Server
	run                    string
	capped, uncapped       int
	cappedGot, uncappedGot int
}

func newKeepAllServer(t *testing.T, kind secassess.ID, n int, withUncapped bool) *keepAllServer {
	t.Helper()
	good := assessProbe("proxy_only", "claude-code")
	s, _, root := assessTestServer(t, &good)
	k := &keepAllServer{s: s, run: secassesssvc.NewRunID()}
	if _, err := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Record(secassesssvc.Run{
		ID: k.run, Kind: string(kind), Tool: "claude-code", ProjectRootHash: secposture.ProjectRootHash(root), ProjectName: "app",
		EndedAt: time.Now().UTC(),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".observer", "assessments", k.run)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.sarif"), []byte(keepAllSARIF(n)), 0o644); err != nil {
		t.Fatal(err)
	}
	counted := func(calls, got *int) func(context.Context, string, string, []byte) (any, error) {
		return func(_ context.Context, _, _ string, data []byte) (any, error) {
			*calls++
			*got = strings.Count(string(data), `"ruleId"`)
			return map[string]any{"findings": *got, "new": *got}, nil
		}
	}
	seam := &dashapi.SARIFImport{
		Tools: []dashapi.SARIFImportTool{{ID: "other", Label: "Another tool"}}, MaxBytes: 1 << 20,
		Import: counted(&k.capped, &k.cappedGot),
	}
	if withUncapped {
		seam.ImportUncapped = counted(&k.uncapped, &k.uncappedGot)
	}
	s.opts.SARIFImport = seam
	s.opts.SecuritySelected = sarifRule("security.code", "security.scan.sarif-import")
	s.comps.svc = sarifSnapSvc{snap: componentstate.Snapshot{Configured: true}}
	return k
}

func (k *keepAllServer) doImport(t *testing.T) securityAssessRunJS {
	t.Helper()
	w := postAssess(t, k.s.handleSecurityAssessImport, "/api/security/assessments/import", map[string]any{"run": k.run}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	var out struct{ Run securityAssessRunJS }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Run
}

// TestSecurityAssessImportOfABoxRunUsesTheUncappedSeam: the dashboard hands a box run to
// the import that lifts the caps, with every one of its 1500 results, and never to the
// seam of the plain upload.
func TestSecurityAssessImportOfABoxRunUsesTheUncappedSeam(t *testing.T) {
	k := newKeepAllServer(t, secassess.BoxAssessment, 1500, true)
	run := k.doImport(t)
	if k.uncapped != 1 || k.uncappedGot != 1500 || k.capped != 0 {
		t.Fatalf("uncapped calls %d with %d results, capped calls %d; want 1 with 1500 and none capped", k.uncapped, k.uncappedGot, k.capped)
	}
	if run.State != "imported" || run.Import == nil || run.Import.Prepared != 1500 || run.Import.Findings != 1500 || run.Import.Truncated {
		t.Fatalf("run = %+v import = %+v", run, run.Import)
	}
}

// TestSecurityAssessImportOfABoxRunNeedsTheUncappedSeam: a build whose import has no
// uncapped form answers that the import is not in this build, and the capped seam is not
// used in its place.
func TestSecurityAssessImportOfABoxRunNeedsTheUncappedSeam(t *testing.T) {
	k := newKeepAllServer(t, secassess.BoxAssessment, 1500, false)
	run := k.doImport(t)
	if k.capped != 0 || k.uncapped != 0 {
		t.Fatalf("a seam was called: capped %d, uncapped %d", k.capped, k.uncapped)
	}
	if run.State != "import_unavailable" || run.Import == nil || run.Import.Reason != secassesssvc.ReasonSeamUnavailable {
		t.Fatalf("run = %+v import = %+v", run, run.Import)
	}
}

// TestSecurityAssessImportOfAnotherKindKeepsTheCappedSeam: every other kind goes through
// the plain seam as before, even when the uncapped one is wired, and keeps at most 1000.
func TestSecurityAssessImportOfAnotherKindKeepsTheCappedSeam(t *testing.T) {
	k := newKeepAllServer(t, secassess.CSPMReadonly, 1500, true)
	run := k.doImport(t)
	if k.uncapped != 0 || k.capped != 1 || k.cappedGot != secassess.MaxKeptResults {
		t.Fatalf("capped calls %d with %d results, uncapped calls %d; want 1 with %d and none uncapped", k.capped, k.cappedGot, k.uncapped, secassess.MaxKeptResults)
	}
	if run.Import == nil || run.Import.Prepared != secassess.MaxKeptResults || !run.Import.Truncated {
		t.Fatalf("import = %+v, want %d kept and truncated", run.Import, secassess.MaxKeptResults)
	}
}

// TestSecurityAssessSeamUncappedAdaptsLikeTheCappedOne: the uncapped adapter is the same
// adapter over the other function: nil for none, the input refusal mapped and a node
// error kept distinct.
func TestSecurityAssessSeamUncappedAdaptsLikeTheCappedOne(t *testing.T) {
	if securityAssessSeamUncapped(nil) != nil || securityAssessSeamUncapped(&dashapi.SARIFImport{Import: func(context.Context, string, string, []byte) (any, error) { return nil, nil }}) != nil {
		t.Error("a seam with no uncapped import must adapt to nil")
	}
	seam := securityAssessSeamUncapped(&dashapi.SARIFImport{ImportUncapped: func(context.Context, string, string, []byte) (any, error) {
		return nil, dashapi.ErrSARIFImportInput
	}})
	if _, err := seam(context.Background(), "/r", nil); !errors.Is(err, secassesssvc.ErrInputRefused) {
		t.Errorf("input refusal: %v", err)
	}
}
