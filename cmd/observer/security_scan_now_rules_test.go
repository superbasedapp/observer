//go:build !sbo_omit_security

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// prHeadWorkflow is the lane's sample: pull_request_target checking out
// the pull request's head, which S-771 reports as high.
const prHeadWorkflow = "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" +
	"      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n"

// TestObserverRulesFirstManualScan: the first manual pass over an existing
// repository (no agent write, no commit) reports S-771 as high and the
// Dockerfile rules, skips node_modules, and once the workflow is fixed the
// next pass closes S-771.
func TestObserverRulesFirstManualScan(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	root := t.TempDir()
	writeRulesWorkflow(t, root, "pr.yml", prHeadWorkflow)
	for rel, body := range map[string]string{
		"Dockerfile":                      "FROM node:18\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
		"node_modules/pkg/Dockerfile":     "FROM node:18\n",
		"services/api/Dockerfile.release": "FROM node:18\nUSER node\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, _, err := runObserverRules(ctx, st, root, root, policy.FindingScopeManual)
	if err != nil || res.Coverage.Outcome != secscan.OutcomeFindings || res.Coverage.FilesScanned != 3 {
		t.Fatalf("%v %+v", err, res.Coverage)
	}
	open := func() map[string]policy.FindingSeverity {
		fs, err := st.ListSecFindings(ctx, store.SecFindingFilter{Status: policy.FindingStatusOpen})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]policy.FindingSeverity{}
		for _, f := range fs {
			m[f.Rule.ID+"@"+f.Location.RelPath] = f.Severity
		}
		return m
	}
	got := open()
	if got["ci.s-771@.github/workflows/pr.yml"] != policy.FindingSeverityHigh {
		t.Fatalf("no high S-771 on the first manual pass: %v", got)
	}
	for k := range got {
		if strings.Contains(k, "node_modules") {
			t.Fatalf("read inside node_modules: %v", got)
		}
	}
	writeRulesWorkflow(t, root, "pr.yml", "on: pull_request\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n")
	if _, _, err := runObserverRules(ctx, st, root, root, policy.FindingScopeManual); err != nil {
		t.Fatal(err)
	}
	if _, still := open()["ci.s-771@.github/workflows/pr.yml"]; still {
		t.Fatalf("S-771 stayed open after the fix: %v", open())
	}
}

// writeRulesWorkflow writes one workflow under root (its own helper, so the
// test builds without the actionlint files).
func writeRulesWorkflow(t *testing.T, root, name, body string) {
	t.Helper()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
