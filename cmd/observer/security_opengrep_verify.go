//go:build !sbo_omit_security && !sbo_omit_security_scan_opengrep

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/secrulepack"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/opengrep"

	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
)

// security_opengrep_verify.go registers verify's Opengrep run
// (lane S2a): the node's driver over the rule pack this binary was built
// with, the downloaded binary checked against the compiled pins (Managed),
// every result kept, the taint pass on, and state held in memory.
func init() {
	verifyOpengrepScanner = verifyRunOpengrep
	verifyOpengrepReads = func(rel string) bool { return opengrep.ReadsExtension(rel, verifyOpengrepExts()) }
}

// verifyOpengrepExts are the extensions of the built-in pack's languages,
// read once (and only when verify runs the engines).
var verifyOpengrepExts = sync.OnceValue(func() map[string]bool {
	pack, err := secrulepack.Floor()
	if err != nil {
		return map[string]bool{}
	}
	return opengrep.PackExtensions(pack)
})

func verifyRunOpengrep(ctx context.Context, bin, work string, noNetwork bool, t secscan.Target) verifyEngineOutput {
	failedRes := secscan.Result{Engine: secscan.EngineIdentity{Name: opengrep.DriverID}, Coverage: secscan.Coverage{Outcome: secscan.OutcomeFailed}}
	failed := func(reason string) verifyEngineOutput {
		failedRes.Coverage.Reason = reason
		return verifyEngineOutput{res: failedRes}
	}
	pack, err := secrulepack.Floor()
	if err != nil {
		return failed("the built-in rule pack could not be read")
	}
	cache, out := filepath.Join(work, "engine"), filepath.Join(work, "out")
	for _, d := range []string{cache, out} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return failed("the run directory could not be made")
		}
	}
	packDir, err := materializePack(work, pack)
	if err != nil {
		return failed("the rule pack could not be written")
	}
	env := opengrep.Env{
		Runner: extrunhost.NewRunner(extrunhost.Options{}),
		Pack:   pack, PackDir: packDir, CacheDir: cache, OutDir: out,
		Managed: true, State: &verifyOpengrepState{}, ListTree: listEngineTree,
		ReadFile: readCappedFile, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Installed: bin,
		Taint: opengrep.TaintConfig{Mode: opengrep.TaintModeAuto}, Stat: codeLstat,
		KeepAllResults: true,
	}
	env.Isolate, env.IsolatedRunner = verifyIsolation(noNetwork)
	res, scanned, err := opengrep.New(env).ScanFiles(ctx, t)
	if err != nil {
		return failed("the run failed")
	}
	if why := verifyTaintGap(res.Coverage); why != "" {
		res.Coverage.Skipped = append(res.Coverage.Skipped, secscan.Skip{Reason: why})
	}
	// The files the core pass read: a file it was given and did not read
	// (over its own size limit, or left out) is a gap, never a pass.
	return verifyEngineOutput{res: res, read: append([]string{}, scanned.Read...), readLimit: opengrep.CoreMaxTargetBytes()}
}

// verifyTaintGap is a taint pass that did not read every target it should
// have: the run is then partial ("" when it is not).
func verifyTaintGap(c secscan.Coverage) string {
	p, ok := opengrep.TaintPassOf(c)
	if !ok {
		return ""
	}
	switch {
	case p.Status == opengrep.TaintTimedOut || p.Status == opengrep.TaintFailed:
		return "the taint pass " + opengrep.TaintStatusWords(p)
	case p.Status == opengrep.TaintSkipped && (p.Reason == opengrep.TaintSkipCoreIncomplete || p.Reason == opengrep.TaintSkipNoFileAccess):
		return "the taint pass " + opengrep.TaintStatusWords(p)
	case p.Partial > 0:
		return "the taint pass did not read every file in full"
	}
	return ""
}

// verifyOpengrepState is the driver's state for one verify run, in memory.
type verifyOpengrepState struct{ s opengrep.State }

func (m *verifyOpengrepState) Load() (opengrep.State, error) { return m.s, nil }
func (m *verifyOpengrepState) Save(s opengrep.State) error   { m.s = s; return nil }
