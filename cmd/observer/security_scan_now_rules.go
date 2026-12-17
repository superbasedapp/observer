//go:build !sbo_omit_security

package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/scanroot"
	"github.com/marmutapp/superbased-observer/internal/secciwf"
	"github.com/marmutapp/superbased-observer/internal/secdockerfile"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secquickscan"
	"github.com/marmutapp/superbased-observer/internal/secrules"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_scan_now_rules.go runs Observer's own workflow rules (S-771 to
// S-776, internal/secciwf) and Dockerfile rules (S-750 to S-755,
// internal/secdockerfile) over a whole checkout, so a person who scans an
// existing repository from the Scan dialog, or the daily schedule, sees
// them, not only an agent's write or a commit. The findings are the same
// ones the write and commit paths record (same keys), so a finding is one
// row whichever path saw it first.

// rulesDriver is the run driver of a whole-checkout pass: "native", the
// findings' own driver, since a run closes only findings of its driver.
// It is the only native run with the scheduled scope, which is how the
// schedule finds its last pass.
const rulesDriver = "native"

// rulesScanEvery is how often the schedule passes over an active project.
const rulesScanEvery = 24 * time.Hour

// rulesSchedulePerTick caps the projects one schedule tick passes over.
const rulesSchedulePerTick = 2

// rulesMaxFiles caps the workflow and Dockerfile files one pass reads, and
// rulesMaxEntries the directory entries its walk visits.
const (
	rulesMaxFiles   = 400
	rulesMaxEntries = 200_000
)

// rulesSkipDirs are directories the walk never enters: version control,
// installed dependencies and virtual environments hold no project
// Dockerfile or workflow of the project's own.
var rulesSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".terraform": true, ".tox": true,
}

func init() {
	registerScanNowStep(scanNowStep{
		id: "rules", label: "Workflows and Dockerfiles, Observer's rules", rank: 5,
		ready: func(_ context.Context, configPath string, database *sql.DB) (bool, string) {
			if database == nil {
				return false, "no database in this process"
			}
			if !securitySelected(componentSnapshotFor(configPath), "security.code") {
				return false, "not selected (security.code)"
			}
			return true, ""
		},
		run: func(ctx context.Context, _ string, database *sql.DB, root string, _ dashapi.SecurityScanOptions) dashapi.SecurityScanResult {
			res, created, err := runObserverRules(ctx, store.New(database), root, scanNowCheckout(root), policy.FindingScopeManual)
			if err != nil {
				return scanNowFailed(err)
			}
			return scanNowFromRun(res, created)
		},
	})
}

// rulesFile is one workflow or Dockerfile the walk found.
type rulesFile struct {
	rel       string
	workflow  bool
	content   []byte
	unreadErr string
}

// findRulesFiles walks checkout through os.Root (no symlink is followed out
// of it) for workflow files (.github/workflows/*.y*ml) and Dockerfiles,
// reading each whole up to its rule set's cap. truncated: a cap stopped the
// walk, so files past it were not seen.
func findRulesFiles(checkout string, skip ...string) (files []rulesFile, truncated bool, err error) {
	r, err := os.OpenRoot(checkout)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = r.Close() }()
	entries := 0
	stop := errors.New("cap")
	err = fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if d != nil && d.IsDir() && p != "." {
				return fs.SkipDir
			}
			return nil
		}
		if entries++; entries > rulesMaxEntries {
			truncated = true
			return stop
		}
		if d.IsDir() {
			if p != "." && rulesSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			if _, other := scanroot.InOtherCheckout(p, skip); other {
				return fs.SkipDir
			}
			return nil
		}
		workflow := secciwf.IsWorkflowPath(p)
		if !workflow && !secdockerfile.IsDockerfilePath(p) {
			return nil
		}
		if len(files) >= rulesMaxFiles {
			truncated = true
			return stop
		}
		f := rulesFile{rel: path.Clean(p), workflow: workflow}
		limit := secdockerfile.MaxDockerfileBytes
		if workflow {
			limit = secciwf.MaxWorkflowBytes
		}
		switch {
		case !d.Type().IsRegular():
			f.unreadErr = "not_a_regular_file"
		default:
			b, rerr := readCapped(r, p, limit)
			if rerr != nil {
				f.unreadErr = rerr.Error()
			}
			f.content = b
		}
		files = append(files, f)
		return nil
	})
	if errors.Is(err, stop) {
		err = nil
	}
	return files, truncated, err
}

// runObserverRules runs the workflow and Dockerfile rules over every such
// file in root's checkout and records one run under scope. A file read and
// checked whole speaks for its rule family there: a finding no longer
// reported closes. A file that was not checked whole is listed as not
// checked and closes nothing, and a run that missed one is never clean. A
// linked worktree closes nothing (P-041).
func runObserverRules(ctx context.Context, st *store.Store, root, checkout string, scope policy.FindingScope) (secscan.Result, int, error) {
	if checkout == "" {
		checkout = root
	}
	started := time.Now()
	others := securityOtherCheckouts(checkout)
	found, truncated, err := findRulesFiles(checkout, others...)
	if err != nil {
		return secscan.Result{}, 0, err
	}
	hash := secposture.ProjectRootHash(root)
	var fs []secfinding.Finding
	var ciWhole, dockerWhole []string
	cov := secscan.Coverage{Truncated: truncated}
	for _, f := range found {
		if f.unreadErr != "" {
			cov.Skipped = append(cov.Skipped, secscan.Skip{Path: f.rel, Reason: f.unreadErr})
			continue
		}
		if f.workflow {
			rep := secciwf.Check(f.content)
			if !rep.Complete() {
				cov.Skipped = append(cov.Skipped, secscan.Skip{Path: f.rel, Reason: "not_checked_whole"})
				continue
			}
			for _, h := range rep.Findings {
				x := securityCIFinding(hash, "", secquickscan.CIFinding{Path: f.rel, RuleID: h.RuleID, Line: h.Line, Severity: h.Severity, FlagOnly: h.FlagOnly})
				x.Scope = scope
				fs = append(fs, x)
			}
			ciWhole = append(ciWhole, f.rel)
		} else {
			rep := secdockerfile.Check(f.content)
			if !rep.Complete() {
				cov.Skipped = append(cov.Skipped, secscan.Skip{Path: f.rel, Reason: "not_checked_whole"})
				continue
			}
			for _, h := range rep.Findings {
				x := securityContainerFinding(hash, "", secquickscan.ContainerFinding{Path: f.rel, RuleID: h.RuleID, Line: h.Line, Severity: h.Severity, FlagOnly: h.FlagOnly, Message: h.Message, Detail: h.Detail})
				x.Scope = scope
				fs = append(fs, x)
			}
			if rep.TruncatedRuns > 0 {
				// A RUN script read only up to the shell classifier's cap:
				// its hits stand, but the file closes nothing.
				cov.Skipped = append(cov.Skipped, secscan.Skip{Path: f.rel, Reason: "partially_checked"})
				continue
			}
			dockerWhole = append(dockerWhole, f.rel)
		}
		cov.FilesScanned++
	}
	cov.Scanned = append(append([]string(nil), ciWhole...), dockerWhole...)
	switch {
	case len(fs) > 0:
		cov.Outcome = secscan.OutcomeFindings
	case truncated || len(cov.Skipped) > 0:
		cov.Outcome = secscan.OutcomeUnknown
	default:
		cov.Outcome = secscan.OutcomeClean
	}
	switch {
	case truncated:
		cov.Reason = "walk_cap"
	case len(cov.Skipped) > 0:
		cov.Reason = "some_files_not_checked"
	case len(found) == 0:
		cov.Reason = "no_workflows_or_dockerfiles"
	}
	gone := secsvc.Gone{
		Pack: securityCodePack, Paths: ciWhole, RulePrefixes: []string{securityCIRulePrefix},
		Also: []secsvc.Gone{{Pack: securityCodePack, Paths: dockerWhole, RulePrefixes: []string{securityContainerRulePrefix}}},
	}
	if filepath.Clean(checkout) != filepath.Clean(root) {
		gone = secsvc.Gone{}
	} else if !truncated {
		// A walk that reached every file speaks for the workflow and
		// Dockerfile findings of files no checkout of the repository holds, and of
		// other checkouts it left out (security_gone_files.go).
		gone = withGone(gone, fullRunGone(ctx, st, root, rulesDriver, others,
			store.SecRescanClass{Pack: securityCodePack, RulePrefixes: []string{securityCIRulePrefix}},
			store.SecRescanClass{Pack: securityCodePack, RulePrefixes: []string{securityContainerRulePrefix}})...)
	}
	res := secscan.Result{Findings: fs, Coverage: cov, Engine: secscan.EngineIdentity{Name: rulesDriver, RulePackVersion: secrules.PackVersion}}
	created, err := secsvc.RecordRun(ctx, st, secscan.Target{ProjectRoot: root, CheckoutRoot: checkout, Scope: scope, SkipDirs: others}, res, started, time.Since(started), gone, securityRT.notify)
	return res, created, err
}

// runRulesSchedule passes the rules over the active projects not passed in
// rulesScanEvery, at most rulesSchedulePerTick a tick; the last pass comes
// from the store, so the schedule survives a restart.
func runRulesSchedule(ctx context.Context, st *store.Store, now time.Time, logger *slog.Logger) {
	roots, err := st.SecActiveProjectRoots(ctx, now.Add(-secsvc.DefaultActiveWithin))
	if err != nil {
		return
	}
	n := 0
	for _, root := range roots {
		if ctx.Err() != nil || n >= rulesSchedulePerTick {
			return
		}
		if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
			continue
		}
		last, err := st.SecLastDriverRun(ctx, secposture.ProjectRootHash(root), rulesDriver, policy.FindingScopeScheduled)
		if err != nil || (!last.IsZero() && now.Sub(last) < rulesScanEvery) {
			continue
		}
		n++
		if _, _, err := runObserverRules(ctx, st, root, scanNowCheckout(root), policy.FindingScopeScheduled); err != nil {
			logger.Warn("security: workflow and Dockerfile rules scheduled pass failed", "err", err)
		}
	}
}

// readCapped reads one file under r whole, or names why not (shared with
// the actionlint run).
func readCapped(r *os.Root, rel string, limit int) ([]byte, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, errors.New("unreadable")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	switch {
	case err != nil:
		return nil, errors.New("unreadable")
	case len(b) > limit:
		return nil, errors.New("too_large")
	}
	return b, nil
}
