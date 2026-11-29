package resultscan

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
)

const (
	cardResult   = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"card on file: 4532015112830366, thanks"}]}}`
	secretResult = `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"token ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2 here"}]}}`
	cleanResult  = `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"nothing to see"}]}}`
)

// TestResultScanCore is the per-action table over the pure scanner (the
// front and relay rows of TestResultScanActions run in their packages).
func TestResultScanCore(t *testing.T) {
	cases := []struct {
		name        string
		rule        *mcpaccess.ResultScan
		body        string
		wantBlocked bool
		wantTaints  []string
		wantBodyHas string
		wantNoText  string
	}{
		{"no rule releases unchanged", nil, cardResult, false, nil, "4532015112830366", ""},
		{"clean result releases", &mcpaccess.ResultScan{Action: mcpaccess.ResultBlock}, cleanResult, false, nil, "nothing to see", ""},
		{"taint releases and taints", &mcpaccess.ResultScan{Action: mcpaccess.ResultTaint}, cardResult, false, []string{"pii", "pii.card"}, "4532015112830366", ""},
		{"redact rewrites the span", &mcpaccess.ResultScan{Detectors: []string{"pii.card"}, Action: mcpaccess.ResultRedact}, cardResult, false, []string{"pii", "pii.card"}, "[REDACTED:pii.card]", "4532015112830366"},
		{"block withholds", &mcpaccess.ResultScan{Detectors: []string{"secrets"}, Action: mcpaccess.ResultBlock}, secretResult, true, []string{"secrets", "secrets.github_pat"}, "", ""},
		{"detector filter: secrets rule ignores a card", &mcpaccess.ResultScan{Detectors: []string{"secrets"}, Action: mcpaccess.ResultBlock}, cardResult, false, nil, "4532015112830366", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := Scan(context.Background(), c.rule, []byte(c.body), DefaultLimits)
			if out.Blocked != c.wantBlocked {
				t.Fatalf("Blocked = %v, want %v (%+v)", out.Blocked, c.wantBlocked, out)
			}
			if !reflect.DeepEqual(out.Taints, c.wantTaints) {
				t.Fatalf("Taints = %v, want %v", out.Taints, c.wantTaints)
			}
			if out.NotEnforced {
				t.Fatal("a completed scan is enforced")
			}
			if c.wantBlocked {
				if out.Body != nil {
					t.Fatal("a blocked result has a body")
				}
				return
			}
			if !strings.Contains(string(out.Body), c.wantBodyHas) {
				t.Fatalf("body %s lacks %q", out.Body, c.wantBodyHas)
			}
			if c.wantNoText != "" && strings.Contains(string(out.Body), c.wantNoText) {
				t.Fatalf("body %s still holds %q", out.Body, c.wantNoText)
			}
			if !json.Valid(out.Body) {
				t.Fatalf("released body is not JSON: %s", out.Body)
			}
		})
	}
}

// TestSkippedScanMarkedNotEnforced: an oversize or timed-out scan is never
// read as clean. taint / redact release the result marked NotEnforced and
// taint conservatively; block withholds.
func TestSkippedScanMarkedNotEnforced(t *testing.T) {
	big := `{"result":"` + strings.Repeat("a", 2048) + `"}`
	small := Limits{MaxBytes: 1024, Timeout: time.Second}
	for _, a := range mcpaccess.ResultActions {
		rule := &mcpaccess.ResultScan{Detectors: []string{"pii.card"}, Action: a}
		out := Scan(context.Background(), rule, []byte(big), small)
		if out.SkipReason != SkipOversize {
			t.Fatalf("%s: SkipReason = %q", a, out.SkipReason)
		}
		if want := []string{"pii", "pii.card"}; !reflect.DeepEqual(out.Taints, want) {
			t.Fatalf("%s: conservative taints = %v, want %v", a, out.Taints, want)
		}
		switch a {
		case mcpaccess.ResultBlock:
			if !out.Blocked || out.Body != nil {
				t.Fatalf("block: a skipped scan must withhold: %+v", out)
			}
		default:
			if out.Blocked || !out.NotEnforced || string(out.Body) != big {
				t.Fatalf("%s: a skipped scan releases marked not-enforced: %+v", a, out.NotEnforced)
			}
		}
	}
	// A cancelled context reads as a timeout.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := Scan(ctx, &mcpaccess.ResultScan{Action: mcpaccess.ResultTaint}, []byte(cardResult), DefaultLimits)
	if out.SkipReason != SkipTimeout && out.SkipReason != "" {
		t.Fatalf("cancelled: SkipReason = %q", out.SkipReason)
	}
	if out.SkipReason == SkipTimeout && (!out.NotEnforced || !reflect.DeepEqual(out.Taints, []string{"pii", "secrets"})) {
		t.Fatalf("cancelled scan: %+v", out)
	}
}
