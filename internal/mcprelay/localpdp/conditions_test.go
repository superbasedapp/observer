package localpdp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess/resultscan"
	famcp "github.com/marmutapp/superbased-observer/internal/policyfam/mcpaccess"
)

// conditionSpec is productSpec with create_issue's grant opened to any
// subject and carrying the given PDP conditions / effect.
func conditionSpec(effect mcpaccess.Effect, pc *mcpaccess.PDPConditions) mcpaccess.Spec {
	s := productSpec()
	s.Grants = append([]mcpaccess.Grant(nil), s.Grants...)
	s.Grants[0].Subject = mcpaccess.Subject{Kind: mcpaccess.SubjectAny}
	s.Grants[0].Effect = effect
	s.Grants[0].Conditions.PDPConditions = pc
	return s
}

func conditionReq(t *testing.T, eng *Engine, args, taintKey string) Request {
	t.Helper()
	req := nodeReq(t, eng.Tables.Current(), TransportStdioWrapper, "", "create_issue")
	if args != "" {
		req.Params = json.RawMessage(`{"name":"create_issue","arguments":` + args + `}`)
	}
	req.TaintKey = taintKey
	return req
}

// TestNodeGrantConditions: the node PDP applies the same PDP-owned grant
// conditions as the org PDP - args predicates, named session taints (no
// store / no session identity / a tainted session deny), the judge effect
// denied fail closed - and stamps the result-scan rule on a passing call.
func TestNodeGrantConditions(t *testing.T) {
	if len(conditionTable) != 2 || conditionTable[0].Name != "args" || conditionTable[1].Name != "taint" {
		t.Fatalf("condition table rows = %+v", conditionTable)
	}
	now := time.Unix(1_800_000_000, 0)
	tainted := resultscan.NewTaintStore(8, time.Hour)
	tainted.Record(TaintOrg, "session:s1", []string{"secrets", "secrets.github_pat"}, now)
	prefix := []mcpaccess.ArgPredicate{{Path: "repo", Op: mcpaccess.ArgPrefix, Prefix: "acme/"}}
	scan := &mcpaccess.ResultScan{Detectors: []string{"pii"}, Action: mcpaccess.ResultRedact}
	cases := []struct {
		name     string
		effect   mcpaccess.Effect
		pc       *mcpaccess.PDPConditions
		store    *resultscan.TaintStore
		args     string
		key      string
		wantPass bool
		reason   string
		wantScan bool
	}{
		{"args hold", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Args: prefix}, nil, `{"repo":"acme/web"}`, "", true, "", false},
		{"args fail", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Args: prefix}, nil, `{"repo":"evil/web"}`, "", false, "args predicate: args:", false},
		{"args missing", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Args: prefix}, nil, ``, "", false, "argument absent", false},
		{"taint without store", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Taints: []string{"secrets"}}, nil, ``, "session:s1", false, "taint state is not available", false},
		{"taint without session", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Taints: []string{"secrets"}}, tainted, ``, "", false, "no session identity", false},
		{"tainted session", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Taints: []string{"secrets"}}, tainted, ``, "session:s1", false, "session carries taint secrets", false},
		{"clean session", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{Taints: []string{"secrets"}}, tainted, ``, "session:s2", true, "", false},
		{"judge denies", mcpaccess.EffectJudge, nil, nil, ``, "", false, JudgeNotConfigured, false},
		{"result scan stamped", mcpaccess.EffectAllow, &mcpaccess.PDPConditions{ResultScan: scan}, nil, ``, "session:s3", true, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tbl, err := Compile(famcp.PolicySpec{Mode: famcp.ModeEnforce, Spec: conditionSpec(c.effect, c.pc)}, Meta{Version: 3, BodyHash: "h", EnforceAllowed: true}, 0)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			h := &Holder{}
			h.Swap(tbl)
			eng := &Engine{Tables: h, Taints: c.store, Now: func() time.Time { return now }}
			d := eng.CheckRequest(context.Background(), conditionReq(t, eng, c.args, c.key))
			if (d.Verdict == VerdictPass) != c.wantPass {
				t.Fatalf("verdict %s, want pass=%v (%s)", d.Verdict, c.wantPass, d.Reason)
			}
			if !c.wantPass && (!strings.Contains(d.Reason, c.reason) || d.Error == nil || d.Error.Code != CodeForbidden) {
				t.Fatalf("deny reason %q (want %q), error %+v", d.Reason, c.reason, d.Error)
			}
			if got := d.ResultScan != nil; got != c.wantScan {
				t.Fatalf("result scan stamped = %v, want %v", got, c.wantScan)
			}
			if c.wantScan && (d.TaintKey != c.key || d.ResultScan.Action != mcpaccess.ResultRedact) {
				t.Fatalf("stamp %+v / %q", d.ResultScan, d.TaintKey)
			}
		})
	}
}
