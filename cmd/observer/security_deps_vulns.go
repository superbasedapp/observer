//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/secfeed"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan/depdriver"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/secscan/scalibrfacade"
)

// security_deps_vulns.go lists the known vulnerabilities of the exact
// version a dry-run install names (lane sec-install-gate item 5): display
// only, no guard rule. The packages are matched by the scan child (kind
// sbom: the same matcher, canaries and outcome rules as a project scan, out
// of process) against the LOCAL OSV database; the first fixed version comes
// from the record (secdepdetail). Nothing is recorded and nothing is sent:
// no network path. A version that could not be matched says why, with the
// step that fixes it, never "none".

// The vulnerability list's states (depsVulns.Status).
const (
	vulnsListed       = "listed"
	vulnsNone         = "none"
	vulnsNoVersion    = "no_version"
	vulnsNoDatabase   = "no_database"
	vulnsNotAvailable = "not_available"
	vulnsFailed       = "failed"
)

// depsVulnSummaryMax caps one advisory's summary (third-party prose, shown
// at view time only).
const depsVulnSummaryMax = 200

// depsVuln is one advisory of a version: its id, severity label, summary
// and the first fixed version above it ("" when the record names none).
type depsVuln struct {
	ID       string `json:"id"`
	Severity string `json:"severity,omitempty"`
	Summary  string `json:"summary,omitempty"`
	FixedIn  string `json:"fixed_in,omitempty"`
}

// depsVulns is a version's list and the one sentence about it. Next is the
// step that completes an incomplete list ("scanner_setup": the Scanners
// card's database).
type depsVulns struct {
	Status string     `json:"status"`
	Text   string     `json:"text"`
	Next   string     `json:"next,omitempty"`
	List   []depsVuln `json:"list,omitempty"`
}

// depsVulnsNextSetup is the next step of a list the database could not
// answer: the Scanners card, where the OSV database is accepted.
const depsVulnsNextSetup = "scanner_setup"

// depsVulnsMatch runs the scan child over pkgs (a seam for tests).
var depsVulnsMatch = func(ctx context.Context, dbDir string, epochs map[string]string, pkgs []depscan.Package) (depscan.ChildResponse, error) {
	exe, err := depsSelfExecutable()
	if err != nil {
		return depscan.ChildResponse{}, err
	}
	req, err := depdriver.ScalibrRequest(exe, os.TempDir(), depscan.ChildRequest{
		Version: depscan.ProtocolVersion, Kind: depscan.KindSBOM, Root: os.TempDir(), DBDir: dbDir,
		Epochs: epochs, GOOS: runtime.GOOS, Packages: pkgs,
	})
	if err != nil {
		return depscan.ChildResponse{}, err
	}
	var run extrun.Result = extrunhost.NewRunner(extrunhost.Options{}).Run(ctx, req)
	return depdriver.ParseChild(run)
}

// depsAddVulns fills rows[i].Vulns for every row that names a registry
// package.
func depsAddVulns(ctx context.Context, resolved string, rows []depsCheckRow) {
	db := osvdb.Open(filepath.Join(secposture.LayoutFor(resolved).Dir, "osv"))
	installed, _ := db.Installed()
	type want struct {
		row int
		eco string
	}
	var pkgs []depscan.Package
	var wants []want
	epochs := map[string]string{}
	for i := range rows {
		r := &rows[i]
		if r.Reason == secfeed.ReasonInvalidLocation {
			continue
		}
		spec, ok := secfeed.EcosystemOf(secfeed.Ecosystem(r.Ecosystem))
		switch {
		case r.Version == "":
			r.Vulns = &depsVulns{Status: vulnsNoVersion, Text: "Known vulnerabilities are listed only for an exact version, and this install names none."}
			continue
		case !scalibrfacade.Compiled:
			r.Vulns = &depsVulns{Status: vulnsNotAvailable, Text: "Known vulnerabilities are not listed: this build has no vulnerability matcher."}
			continue
		case !ok || installed[spec.OSV] == "":
			name := r.Ecosystem
			if ok {
				name = spec.OSV
			}
			r.Vulns = &depsVulns{Status: vulnsNoDatabase, Text: "Known vulnerabilities are not listed: the " + name + " vulnerability database is not installed.", Next: depsVulnsNextSetup}
			continue
		}
		epochs[spec.OSV] = installed[spec.OSV]
		wants = append(wants, want{row: i, eco: spec.OSV})
		pkgs = append(pkgs, depscan.Package{Ecosystem: spec.OSV, Name: r.Name, Version: r.Version, Path: "install command", Extractor: "observer/install-check"})
	}
	if len(pkgs) == 0 {
		return
	}
	resp, err := depsVulnsMatch(ctx, db.Dir(), epochs, pkgs)
	failed := func(w want) {
		rows[w.row].Vulns = &depsVulns{Status: vulnsFailed, Text: "Known vulnerabilities could not be listed: the vulnerability check did not complete.", Next: depsVulnsNextSetup}
	}
	if err != nil || resp.Kind != depscan.KindSBOM {
		for _, w := range wants {
			failed(w)
		}
		return
	}
	scanned := map[string]bool{}
	byPkg := map[int][]depscan.Advisory{}
	for _, e := range resp.Ecosystems {
		if e.Outcome == depscan.EcoScanned {
			scanned[e.Ecosystem] = true
		}
		for _, a := range e.Advisories {
			byPkg[a.Index] = append(byPkg[a.Index], a)
		}
	}
	record := osvdb.DetailLookup(db.Dir())
	for i, w := range wants {
		if !scanned[w.eco] {
			failed(w)
			continue
		}
		r := &rows[w.row]
		advs := byPkg[i]
		if i >= len(resp.Packages) || resp.Packages[i].Name != r.Name {
			// The child answered rows the request did not hold in this
			// order: nothing can be said about this version.
			failed(w)
			continue
		}
		v := &depsVulns{Status: vulnsNone, Text: "No known vulnerabilities for this version in the local database."}
		pkg := secdepdetail.Package{Ecosystem: w.eco, Name: r.Name, Version: r.Version}
		for _, a := range advs {
			dv := depsVuln{ID: a.ID, Severity: a.Severity}
			if raw, err := record(w.eco, a.ID); err == nil {
				if adv, err := secdepdetail.ParseAdvisory(raw, pkg); err == nil {
					dv.Summary = clipVulnText(adv.Summary, depsVulnSummaryMax)
					dv.FixedIn = secdepdetail.SuggestFix(w.eco, r.Version, []secdepdetail.Advisory{adv}).Suggested
				}
			}
			v.List = append(v.List, dv)
		}
		// The whole list (findings are never capped), strongest first,
		// then by id.
		sort.SliceStable(v.List, func(a, b int) bool {
			ra, rb := depscan.SeverityLabelRank(v.List[a].Severity), depscan.SeverityLabelRank(v.List[b].Severity)
			if ra != rb {
				return ra > rb
			}
			return v.List[a].ID < v.List[b].ID
		})
		if n := len(v.List); n > 0 {
			v.Status = vulnsListed
			v.Text = pluralVulns(n, "known vulnerability", "known vulnerabilities") + " in this version (local database)."
		}
		r.Vulns = v
	}
}

// clipVulnText cuts s to at most n bytes on a rune boundary, with an ellipsis.
func clipVulnText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return strings.TrimSpace(s[:cut]) + "..."
}

func pluralVulns(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
