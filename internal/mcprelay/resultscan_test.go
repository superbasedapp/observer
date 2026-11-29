//go:build !windows

package mcprelay_test

import (
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess/resultscan"
	"github.com/marmutapp/superbased-observer/internal/mcprelay"
	"github.com/marmutapp/superbased-observer/internal/mcprelay/localpdp"
	"github.com/marmutapp/superbased-observer/internal/mcprelay/record"
	famcp "github.com/marmutapp/superbased-observer/internal/policyfam/mcpaccess"
)

const (
	relayCard   = "4532015112830366"
	relayGitHub = "ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"
)

// scanEngine compiles a real node table: read_doc is allowed with the given
// result-scan rule; post_issue is allowed unless the session carries a pii
// or secrets taint.
func scanEngine(t *testing.T, rule *mcpaccess.ResultScan) (*localpdp.Engine, *localpdp.Table) {
	t.Helper()
	spec := mcpaccess.Spec{
		Registry: mcpaccess.Registry{
			Issuer: "https://auth", Org: "acme", GatewayBaseURI: "https://gw", PolicyGen: 1,
			VServers: []mcpaccess.VServer{{ID: "local-gh", Slug: "local-gh", SenderConstraint: "bearer", Servers: []mcpaccess.Server{{ID: "srv_local", Target: "srv_local", CredentialMode: "service"}}}},
		},
		Grants: []mcpaccess.Grant{
			{
				ID: "g-read", Ord: 1, Subject: mcpaccess.Subject{Kind: mcpaccess.SubjectAny}, Resource: mcpaccess.Resource{VServer: "local-gh", Name: "read_doc"},
				Action: mcpaccess.ActionCall, Effect: mcpaccess.EffectAllow, Enabled: true,
				Conditions: mcpaccess.Conditions{PDPConditions: &mcpaccess.PDPConditions{ResultScan: rule}},
			},
			{
				ID: "g-post", Ord: 2, Subject: mcpaccess.Subject{Kind: mcpaccess.SubjectAny}, Resource: mcpaccess.Resource{VServer: "local-gh", Name: "post_issue"},
				Action: mcpaccess.ActionCall, Effect: mcpaccess.EffectAllow, Enabled: true,
				Conditions: mcpaccess.Conditions{PDPConditions: &mcpaccess.PDPConditions{Taints: []string{"pii", "secrets"}}},
			},
		},
	}
	tbl, err := localpdp.Compile(famcp.PolicySpec{Mode: famcp.ModeEnforce, Spec: spec}, localpdp.Meta{Version: 1, BodyHash: "h", EnforceAllowed: true}, 0)
	mustNoErr(t, err)
	h := &localpdp.Holder{}
	h.Swap(tbl)
	return &localpdp.Engine{Tables: h, Taints: resultscan.NewTaintStore(16, time.Hour)}, tbl
}

func scanWrapper(t *testing.T, rule *mcpaccess.ResultScan, capture string, lim resultscan.Limits) (*wrapperEnv, *localpdp.Engine) {
	t.Helper()
	eng, tbl := scanEngine(t, rule)
	e := newWrapperEnvOpts(t, nil, wrapperEnvOpts{
		local: eng,
		principal: func(vserver string, tr localpdp.Transport) (localpdp.Principal, bool) {
			return tbl.NodePrincipal(localpdp.NodeIdentity{Subject: "usr"}, vserver, tr)
		},
		mut: func(o *mcprelay.Options) { o.CaptureLevel, o.ResultScanLimits = capture, lim },
	})
	return e, eng
}

func readDoc(id int, secret string) []byte {
	return rpc(id, "tools/call", map[string]any{"name": "read_doc", "arguments": map[string]any{"q": "fetch " + secret}})
}

// completions returns the completion rows, in append order.
func completions(s *memStore) []record.Record {
	var out []record.Record
	for _, r := range s.snapshot() {
		if r.Kind == record.KindCompletion {
			out = append(out, r)
		}
	}
	return out
}

// TestResultScanActions: on a node-local server, taint relays the original
// result and taints the session, redact relays the rewritten copy, block
// answers a forbidden error naming the detectors; the completion record
// carries the marker; a following call by a grant naming the taint is
// refused by the local PDP.
func TestResultScanActions(t *testing.T) {
	cases := []struct {
		name       string
		action     mcpaccess.ResultAction
		secret     string
		taint      string
		redacted   string
		wantStatus string
	}{
		{"taint card", mcpaccess.ResultTaint, relayCard, "pii.card", "", "ok"},
		{"taint github", mcpaccess.ResultTaint, relayGitHub, "secrets.github_pat", "", "ok"},
		{"redact card", mcpaccess.ResultRedact, relayCard, "pii.card", "[REDACTED:pii.card]", "result_scan:redacted:1"},
		{"redact github", mcpaccess.ResultRedact, relayGitHub, "secrets.github_pat", "[REDACTED:secrets.github_pat]", "result_scan:redacted:1"},
		{"block card", mcpaccess.ResultBlock, relayCard, "pii.card", "", "result_scan:blocked"},
		{"block github", mcpaccess.ResultBlock, relayGitHub, "secrets.github_pat", "", "result_scan:blocked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, eng := scanWrapper(t, &mcpaccess.ResultScan{Action: c.action}, "L2", resultscan.Limits{})
			e.send(readDoc(1, c.secret))
			m := e.recv()
			res := string(m.Result)
			switch c.action {
			case mcpaccess.ResultBlock:
				if m.Error == nil || m.Error.Code != mcprelay.CodeForbidden || !strings.Contains(m.Error.Message, "result withheld by policy") || strings.Contains(m.Error.Message, c.secret) {
					t.Fatalf("block must answer a forbidden error: %+v %s", m.Error, res)
				}
			case mcpaccess.ResultRedact:
				if m.Error != nil || strings.Contains(res, c.secret) || !strings.Contains(res, c.redacted) {
					t.Fatalf("redact must relay the rewritten copy: %s", res)
				}
			default:
				if m.Error != nil || !strings.Contains(res, c.secret) {
					t.Fatalf("taint must relay the original: %s", res)
				}
			}
			if names := eng.Taints.Names(localpdp.TaintOrg, "session:sess_w"); !hasTaint(names, c.taint) {
				t.Fatalf("session taints %v lack %s", names, c.taint)
			}
			e.send(toolCall(2, "post_issue"))
			if m2 := e.recv(); m2.Error == nil || m2.Error.Code != mcprelay.CodeForbidden || !strings.Contains(m2.Error.Message, "taint") {
				t.Fatalf("a grant naming the taint must refuse the next call: %+v", m2)
			}
			mustNoErr(t, e.finish())
			comps := completions(e.store)
			if len(comps) != 2 || comps[0].ResultStatus != c.wantStatus {
				t.Fatalf("completion status %+v, want %q", comps, c.wantStatus)
			}
			if c.action != mcpaccess.ResultTaint && strings.Contains(comps[0].ResultFull+comps[0].ErrorFull, c.secret) {
				t.Fatal("the completion record holds a withheld / redacted text")
			}
		})
	}
}

// TestSkippedScanMarkedNotEnforced: an oversize result is never read as
// clean on the relay either: taint / redact relay it marked not enforced
// (the L0 record carries the marker and no content), block withholds it;
// the skip taints the session conservatively.
func TestSkippedScanMarkedNotEnforced(t *testing.T) {
	for _, a := range mcpaccess.ResultActions {
		t.Run(string(a), func(t *testing.T) {
			e, eng := scanWrapper(t, &mcpaccess.ResultScan{Detectors: []string{"pii.card"}, Action: a}, "L0", resultscan.Limits{MaxBytes: 64, Timeout: time.Second})
			e.send(readDoc(1, relayCard))
			m := e.recv()
			if a == mcpaccess.ResultBlock {
				if m.Error == nil || m.Error.Code != mcprelay.CodeForbidden || !strings.Contains(m.Error.Message, "scan not completed: oversize") {
					t.Fatalf("a skipped block scan must withhold: %+v", m)
				}
			} else if m.Error != nil || !strings.Contains(string(m.Result), relayCard) {
				t.Fatalf("a skipped %s scan relays the result: %s", a, m.Result)
			}
			if names := eng.Taints.Names(localpdp.TaintOrg, "session:sess_w"); !hasTaint(names, "pii.card") {
				t.Fatalf("conservative taints %v", names)
			}
			mustNoErr(t, e.finish())
			comps := completions(e.store)
			if len(comps) != 1 {
				t.Fatalf("completions %+v", comps)
			}
			want := "result_scan:not_enforced:oversize"
			if a == mcpaccess.ResultBlock {
				want = "result_scan:blocked"
			}
			got := comps[0]
			if got.ResultStatus != want || got.ResultFull != "" || got.ErrorFull != "" || got.CaptureLevel != record.CaptureL0 {
				t.Fatalf("completion %+v, want status %q and no content", got, want)
			}
		})
	}
}

func hasTaint(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
