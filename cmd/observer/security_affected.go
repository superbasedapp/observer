//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secaffectedsvc"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secreach"
	"github.com/marmutapp/superbased-observer/internal/secreachsvc"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// security_affected.go is the cmd seam of the affected-functions matcher
// (security gap closure S6, wave 3): after each dependency scan of a
// project, every open npm and PyPI finding whose advisory has a record in
// the signed affected-functions list (content kind
// security.affected_functions, fetched beside the exploit data by
// refreshExploit: the same signed content fetch and, on a managed node, the
// same org mirror; no new network lane) is answered from the app's own
// source files: "your app calls this" with the file, line and function,
// "imported, no call found", or "not checked" with the reason. The answers
// are stored as reach runs (secreachsvc.ReplaceSymbolRuns, source
// secreach.SourceAffectedFunctions) and every view reads them through
// secsignal, which only ever raises a finding's order. Nothing here closes,
// hides or lowers a finding, and nothing runs, installs or imports a
// package.

// loadAffectedFeed is the installed list, only while its manifest
// verifies and is inside its validity; nil otherwise.
func (e *depsScanEnv) loadAffectedFeed() *secaffected.Feed {
	st := depsContentStore(depsConfigPath(e.configPath))
	l, err := st.Load(content.AffectedFunctions, depsTrust(), 0)
	if err != nil || l.Freshness != content.Fresh {
		return nil
	}
	b, err := l.ReadArtifact(secaffected.Artifact)
	if err != nil {
		return nil
	}
	f, err := secaffected.Decode(b)
	if err != nil {
		return nil
	}
	return &f
}

// affectedPage is how many open findings one read lists; the run reads
// every page (findings are never capped).
const affectedPage = 1000

// runAffectedAfterScan answers the project's open findings and stores the
// answers. It returns the run for a summary; ok false when no valid list is
// installed (an earlier list's answers are dropped then).
func (e *depsScanEnv) runAffectedAfterScan(ctx context.Context, root string) (secaffectedsvc.Result, bool) {
	hash := secposture.ProjectRootHash(root)
	feed := e.loadAffectedFeed()
	if feed == nil {
		// Without a valid list nothing renews the answers of an earlier
		// scan, whose files and lines this scan may have moved: drop them.
		e.dropAffectedAnswers(hash)
		return secaffectedsvc.Result{}, false
	}
	record := osvdb.DetailLookup(e.db.Dir())
	var findings []secaffectedsvc.Finding
	for off := 0; ; off += affectedPage {
		page, err := e.st.ListSecFindings(ctx, store.SecFindingFilter{
			ProjectRootHash: hash, Status: policy.FindingStatusOpen,
			Categories: []string{string(policy.FindingVulnerableDependency)}, Limit: affectedPage, Offset: off,
		})
		if err != nil {
			return secaffectedsvc.Result{}, false
		}
		for _, f := range page {
			ev, _, ok, err := e.st.SecFindingEvidence(ctx, f.ID)
			if err != nil || !ok {
				continue
			}
			ids := secdepdetail.AdvisoryIDs(f.Rule.ID, f.Message)
			pkg, recs, ok := secdepdetail.LookupAffectedImports(secdepdetail.Input{
				Category: string(f.Category), Evidence: ev, RuleID: f.Rule.ID, Message: f.Message, LookupRecord: record,
			})
			if !ok {
				continue
			}
			for _, r := range recs {
				ids = append(ids, r.ID)
				ids = append(ids, r.Aliases...)
			}
			paths := []string{}
			if f.Location.RelPath != "" {
				paths = append(paths, f.Location.RelPath)
			}
			if seen, err := e.st.SecFindingSightings(ctx, f.ID); err == nil {
				for _, p := range seen {
					if p != "" && p != f.Location.RelPath {
						paths = append(paths, p)
					}
				}
			}
			findings = append(findings, secaffectedsvc.Finding{Ecosystem: pkg.Ecosystem, Package: pkg.Name, Version: pkg.Version, IDs: ids, Paths: paths})
		}
		if len(page) < affectedPage {
			break
		}
	}
	parser, noParser := affectedParse()
	res := secaffectedsvc.Run(ctx, secaffectedsvc.Input{
		Root: root, Findings: findings, Feed: feed, Parser: parser, NoParser: noParser,
		LocalModified: func(eco, id string) (time.Time, bool) { return advisoryModified(record, eco, id) },
	})
	if err := secreachsvc.ReplaceSymbolRuns(e.dir, hash, secreach.SourceAffectedFunctions, nil, res.Runs, time.Now()); err != nil && e.logger != nil {
		e.logger.Warn("security: the affected-functions answers could not be stored", "err", err)
	}
	return res, true
}

// dropAffectedAnswers removes the project's stored function-list answers,
// if it has any.
func (e *depsScanEnv) dropAffectedAnswers(hash string) {
	for _, r := range secreachsvc.LoadSymbolRuns(e.dir, hash) {
		if r.Source != secreach.SourceAffectedFunctions {
			continue
		}
		if err := secreachsvc.ReplaceSymbolRuns(e.dir, hash, secreach.SourceAffectedFunctions, nil, nil, time.Now()); err != nil && e.logger != nil {
			e.logger.Warn("security: old affected-functions answers could not be removed", "err", err)
		}
		return
	}
}

// advisoryModified reads the advisory record on this machine's "modified".
func advisoryModified(record func(eco, id string) ([]byte, error), eco, id string) (time.Time, bool) {
	b, err := record(eco, id)
	if err != nil {
		return time.Time{}, false
	}
	var r struct {
		Modified string `json:"modified"`
	}
	if json.Unmarshal(b, &r) != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, r.Modified)
	return t, err == nil
}

// writeAffectedSummary prints the matcher's answers after a CLI scan.
func writeAffectedSummary(w io.Writer, res secaffectedsvc.Result, ran bool) {
	if !ran {
		return
	}
	if len(res.Answers) == 0 {
		fmt.Fprintln(w, "Function list: no open npm or PyPI finding has an advisory with a function list.")
		return
	}
	fmt.Fprintln(w, "Function list (affected-functions; it only raises a finding, \"no call found\" is not \"not affected\"):")
	credits := map[string]bool{}
	for _, a := range res.Answers {
		r := a.Record
		head := fmt.Sprintf("  %s@%s %s (%s): ", a.Package, a.Version, a.Advisory, a.Path)
		switch r.Verdict {
		case secreach.VerdictCalled:
			who := "your app calls this"
			if r.TestsOnly {
				who = "only tests call this"
			}
			in := ""
			if r.In != "" {
				in = ", in " + r.In
			}
			fmt.Fprintf(w, "%s%s: %s at %s%s\n", head, who, r.Symbol, r.At, in)
		case secreach.VerdictNoCallFound:
			fmt.Fprintf(w, "%simported, no call found\n", head)
		default:
			fmt.Fprintf(w, "%snot checked (%s)\n", head, r.Reason.Text())
		}
		if r.Credit != "" {
			credits[r.Credit] = true
		}
	}
	for c := range credits {
		fmt.Fprintf(w, "  The function lists are derived from %s.\n", c)
	}
}

// affectedImportPresent reports whether an import directory carries the
// list (<dir>/security.affected_functions/).
func affectedImportPresent(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, string(content.AffectedFunctions))) //nolint:gosec // G703: false positive; the person's own import directory argument, only stat'd to check the list folder is there
	return err == nil && fi.IsDir()
}

// importAffectedSet is the list's half of `observer security scan db
// import <dir>` (an individual node only): verified exactly as the signed
// fetch is (contentchan.Store.FetchInstall: the content-feed key,
// high-water mark, rollback, epoch, expiry, size and digest). A list that
// does not verify installs nothing and the installed one stays.
func (e *depsScanEnv) importAffectedSet(ctx context.Context, w io.Writer, dir string) {
	st := depsContentStore(depsConfigPath(e.configPath))
	if _, err := st.FetchInstall(ctx, content.AffectedFunctions, depsTrust(), osvDirSource{dir: dir}, ""); err != nil {
		fmt.Fprintf(w, "%s: not installed (%s); the installed list, if any, stays\n", content.AffectedFunctions, feedFetchWords(err))
		return
	}
	if f := e.loadAffectedFeed(); f != nil {
		fmt.Fprintf(w, "%s: installed (%d advisories)\n", content.AffectedFunctions, len(f.Records))
		return
	}
	fmt.Fprintf(w, "%s: installed, but past its validity, so it is not used\n", content.AffectedFunctions)
}
