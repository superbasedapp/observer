package mcprelay

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess/resultscan"
	"github.com/marmutapp/superbased-observer/internal/mcprelay/localpdp"
)

// TestResultScanStrayFrame: a frame that completes no pending call (it does
// not parse, or its id matches none) still crosses the strictest pending
// scan rule: a match under block withholds it and taints the pending
// call's session; with no pending scanned call it is relayed unchanged.
func TestResultScanStrayFrame(t *testing.T) {
	taints := resultscan.NewTaintStore(8, time.Hour)
	r := &Relay{o: Options{Taints: taints, Now: time.Now}}
	s := &session{r: r, pending: map[string]Verdict{}}
	stray := []byte(`not-json token ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2`)
	if out, ok := s.scanStray(context.Background(), stray); !ok || string(out) != string(stray) {
		t.Fatal("with no pending scanned call a stray frame is relayed unchanged")
	}
	s.pending["1"] = Verdict{CallID: "c1", local: localpdp.Decision{ResultScan: &mcpaccess.ResultScan{Action: mcpaccess.ResultTaint}, TaintKey: "run:a"}}
	s.pending["2"] = Verdict{CallID: "c2", local: localpdp.Decision{ResultScan: &mcpaccess.ResultScan{Action: mcpaccess.ResultBlock}, TaintKey: "run:b"}}
	if out, ok := s.scanStray(context.Background(), stray); ok || out != nil {
		t.Fatalf("the strictest pending rule (block) must withhold a matching stray frame: %s", out)
	}
	for _, key := range []string{"run:a", "run:b"} {
		if got := strings.Join(taints.Names(localpdp.TaintOrg, key), ","); !strings.Contains(got, "secrets.github_pat") {
			t.Fatalf("pending session %s taints %q", key, got)
		}
	}
	if out, ok := s.scanStray(context.Background(), []byte("nothing here")); !ok || string(out) != "nothing here" {
		t.Fatal("a clean stray frame is relayed")
	}
}
