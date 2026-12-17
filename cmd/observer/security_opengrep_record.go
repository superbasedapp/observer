//go:build !sbo_omit_security && !sbo_omit_security_scan_opengrep

package main

import (
	"context"
	"path/filepath"
	"sort"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secrulepack"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/opengrep"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_opengrep_record.go records one Opengrep run through the one
// findings writer (secsvc.RecordRun) and says what the run proved gone.

// codeScanGone is what a full run proves absent: this driver's open
// findings of the observer-code pack (open: their distinct paths), in files
// the run read in full, that it did not report again (RecordRun keeps what
// it reported). Only files that hold such a finding are named, in chunks
// the store accepts. A diff scope hands no files (opengrep.ScanFiles), so
// it closes nothing; a file it did not read stays open (a file that no
// longer exists closes by fullRunGone's rule instead).
func codeScanGone(open []string, scanned []string) secsvc.Gone {
	read := map[string]bool{}
	for _, f := range scanned {
		read[f] = true
	}
	var list []string
	for _, p := range open {
		if read[p] {
			list = append(list, p)
		}
	}
	sort.Strings(list)
	var gone secsvc.Gone
	for len(list) > 0 {
		n := min(len(list), maxGonePaths)
		g := secsvc.Gone{Pack: secrulepack.PackID, Paths: list[:n]}
		if gone.Pack == "" {
			gone = g
		} else {
			gone.Also = append(gone.Also, g)
		}
		list = list[n:]
	}
	return gone
}

// codeScanGoneFor is codeScanGone over a full run's files with the taint
// pass's hold (opengrep.Scanned.TaintHold): a held file closes only the
// findings of TaintHoldRules (the rules that are not taint rules), and
// nothing when that list is empty. Every other read file closes every rule
// of the pack, as before.
func codeScanGoneFor(open []string, scanned opengrep.Scanned) secsvc.Gone {
	held := map[string]bool{}
	for _, f := range scanned.TaintHold {
		held[f] = true
	}
	var free, kept []string
	for _, f := range scanned.Files {
		if held[f] {
			kept = append(kept, f)
		} else {
			free = append(free, f)
		}
	}
	parts := goneChunks(codeScanGone(open, free))
	if len(kept) > 0 && len(scanned.TaintHoldRules) > 0 {
		for _, g := range goneChunks(codeScanGone(open, kept)) {
			g.RulePrefixes = scanned.TaintHoldRules
			parts = append(parts, g)
		}
	}
	var gone secsvc.Gone
	for i, g := range parts {
		if i == 0 {
			gone = g
			continue
		}
		gone.Also = append(gone.Also, g)
	}
	return gone
}

// goneChunks flattens a Gone and its Also into one list (empty for none).
func goneChunks(g secsvc.Gone) []secsvc.Gone {
	if g.Pack == "" {
		return nil
	}
	also := g.Also
	g.Also = nil
	return append([]secsvc.Gone{g}, also...)
}

// recordCodeScan writes the run's findings and scan-run row and closes
// what a complete full run of the main checkout proved gone: the findings
// of files it read and no longer reported, and (fullRunGone) those of files
// no checkout of the repository holds or in another checkout the scan leaves
// out. Every open finding is read, in pages.
func recordCodeScan(ctx context.Context, st *store.Store, t secscan.Target, res secscan.Result, scanned opengrep.Scanned, started time.Time, notify func()) (int, error) {
	var gone secsvc.Gone
	if codeFullMainRun(t) {
		class := store.SecRescanClass{Pack: secrulepack.PackID}
		if len(scanned.Files) > 0 {
			open, err := openSightingPaths(ctx, st, secposture.ProjectRootHash(t.ProjectRoot), opengrep.DriverID, class)
			if err == nil {
				gone = codeScanGoneFor(open, scanned)
			}
		}
		gone = withGone(gone, fullRunGone(ctx, st, t.ProjectRoot, opengrep.DriverID, t.SkipDirs, class)...)
	}
	if res.Engine.Name == "" {
		res.Engine.Name = opengrep.DriverID
	}
	if !opengrep.EngineRan(res.Coverage) {
		// SEC-POLISH's rule (lane SEC-G2 audit finding 4): a run that never
		// executed is recorded with the one not-run reason, so the last-scan
		// time, the card's last run and the org posture's freshness and
		// outcome counts leave it out (store secScanRanSQL); the schedule
		// still reads its time. The driver's own reason stays, as the one
		// skipped part.
		res.Coverage.Skipped = append([]secscan.Skip{{Path: ".", Reason: res.Coverage.Reason}}, res.Coverage.Skipped...)
		res.Coverage.Reason = store.SecRunReasonNotRun
	}
	return secsvc.RecordRun(ctx, st, t, res, started, time.Since(started), gone, notify)
}

// codeFullMainRun reports a full run of the project's main checkout: not a
// diff or a file list, not a linked worktree's checkout.
func codeFullMainRun(t secscan.Target) bool {
	mode, why := opengrep.ModeFor(t)
	return why == "" && mode == opengrep.ModeFull && (t.CheckoutRoot == "" || filepath.Clean(t.CheckoutRoot) == filepath.Clean(t.ProjectRoot))
}
