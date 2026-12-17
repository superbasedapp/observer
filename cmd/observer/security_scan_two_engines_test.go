//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depdriver"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvscanner"
)

// twoEngineRecord is one OSV advisory record of the test project: its id,
// the CVE it aliases, its own label (GHSA's) and its CVSS v3 vector.
type twoEngineRecord struct{ id, cve, label, vector string }

// twoEnginePackage is one dependency of the test project as osv-scalibr
// reports it (the name as the project writes it, with its line) and as
// osv-scanner reports it (the index's spelling, no line), with its records
// and osv-scanner's max_severity per CVE (a CVSS score).
type twoEnginePackage struct {
	eco, name, indexName, version, path string
	line                                int
	records                             []twoEngineRecord
	maxSeverity                         map[string]string
}

var twoEngineProject = []twoEnginePackage{
	{
		eco: "PyPI", name: "PyYAML", indexName: "pyyaml", version: "5.3", path: "requirements.txt", line: 1,
		records: []twoEngineRecord{
			{"GHSA-8q59-q68h-6hv4", "CVE-2020-14343", "CRITICAL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			{"PYSEC-2021-142", "CVE-2020-14343", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			// No label anywhere: rated by its CVSS score, 9.8, critical.
			{"PYSEC-2020-96", "CVE-2020-1747", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		}, maxSeverity: map[string]string{"CVE-2020-14343": "9.8", "CVE-2020-1747": "9.8"},
	},
	{
		eco: "PyPI", name: "requests", indexName: "requests", version: "2.19.0", path: "requirements.txt", line: 2,
		records: []twoEngineRecord{
			{"GHSA-x84v-xcm2-53pg", "CVE-2018-18074", "HIGH", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			{"PYSEC-2018-28", "CVE-2018-18074", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			{"GHSA-j8r2-6x86-q33q", "CVE-2023-32681", "MODERATE", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:C/C:H/I:N/A:N"},
		}, maxSeverity: map[string]string{"CVE-2018-18074": "7.5", "CVE-2023-32681": "6.1"},
	},
	{
		eco: "PyPI", name: "Jinja2", indexName: "jinja2", version: "2.10", path: "requirements.txt", line: 3,
		records: []twoEngineRecord{
			// GHSA labels it MODERATE; its CVSS score is 7.8, which
			// osv-scanner's max_severity reports (high).
			{"GHSA-q2x7-8rv6-6q7h", "CVE-2024-56326", "MODERATE", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
			{"GHSA-462w-v97r-4m45", "CVE-2019-10906", "HIGH", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
		}, maxSeverity: map[string]string{"CVE-2024-56326": "7.8", "CVE-2019-10906": "8.6"},
	},
	{
		eco: "npm", name: "lodash", indexName: "lodash", version: "4.17.20", path: "package-lock.json", line: 5,
		records: []twoEngineRecord{
			{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "HIGH", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
		}, maxSeverity: map[string]string{"CVE-2021-23337": "7.2"},
	},
}

var twoEngineEpochs = map[string]string{"PyPI": "e-pypi", "npm": "e-npm"}

// scalibrTwin reports the project as the linked driver does: one advisory
// per record with the record's own severity under the one rule.
type scalibrTwin struct{}

func (scalibrTwin) Row() secscan.DriverRow              { return depscan.ScalibrRow(nil) }
func (scalibrTwin) Probe(context.Context) secscan.Probe { return secscan.Probe{} }
func (scalibrTwin) Scan(_ context.Context, t secscan.Target) (secscan.Result, error) {
	resp := depscan.ChildResponse{Version: depscan.ProtocolVersion, Compiled: true}
	advs := map[string][]depscan.Advisory{}
	for i, p := range twoEngineProject {
		resp.Packages = append(resp.Packages, depscan.Package{Ecosystem: p.eco, Name: p.name, Version: p.version, Path: p.path, Line: p.line, Extractor: "test"})
		for _, r := range p.records {
			sev, scored := depscan.RecordSeverity(r.label, []depscan.SeverityScore{{Type: "CVSS_V3", Score: r.vector}})
			advs[p.eco] = append(advs[p.eco], depscan.Advisory{
				ID: r.id, Aliases: []string{r.cve}, Index: i,
				Severity: sev, SeverityScored: scored,
			})
		}
	}
	for _, eco := range []string{"PyPI", "npm"} {
		n := 0
		for _, p := range twoEngineProject {
			if p.eco == eco {
				n++
			}
		}
		resp.Ecosystems = append(resp.Ecosystems, depscan.EcoResult{Ecosystem: eco, Outcome: depscan.EcoScanned, Epoch: twoEngineEpochs[eco], Packages: n, Advisories: advs[eco]})
	}
	return depdriver.Result(depdriver.Input{DriverID: depscan.ScalibrID, Target: t, Engine: secscan.EngineIdentity{Name: depscan.ScalibrID, Version: "0.5.3"}, Response: resp}), nil
}

// osvScannerTwin reports the project as osv-scanner 2.6.0 does, through
// the real parser: the index's spelling, no line, grouped records with a
// CVSS max_severity, and the canary project's hits.
type osvScannerTwin struct{ canary string }

func (osvScannerTwin) Row() secscan.DriverRow              { return depscan.OSVRow() }
func (osvScannerTwin) Probe(context.Context) secscan.Probe { return secscan.Probe{} }
func (o osvScannerTwin) Scan(_ context.Context, t secscan.Target) (secscan.Result, error) {
	type pkgOut struct {
		Package         map[string]string `json:"package"`
		Groups          []map[string]any  `json:"groups"`
		Vulnerabilities []map[string]any  `json:"vulnerabilities"`
	}
	type resultOut struct {
		Source   map[string]string `json:"source"`
		Packages []pkgOut          `json:"packages"`
	}
	byFile := map[string]*resultOut{}
	var order []string
	for _, p := range twoEngineProject {
		src := filepath.Join(t.ProjectRoot, p.path)
		if byFile[src] == nil {
			byFile[src] = &resultOut{Source: map[string]string{"path": src}}
			order = append(order, src)
		}
		po := pkgOut{Package: map[string]string{"name": p.indexName, "version": p.version, "ecosystem": p.eco}}
		groups := map[string][]string{}
		var cves []string
		for _, r := range p.records {
			if groups[r.cve] == nil {
				cves = append(cves, r.cve)
			}
			groups[r.cve] = append(groups[r.cve], r.id)
			v := map[string]any{
				"id": r.id, "aliases": []string{r.cve},
				"severity": []map[string]string{{"type": "CVSS_V3", "score": r.vector}},
				"affected": []map[string]any{{
					"package": map[string]string{"name": p.indexName, "ecosystem": p.eco},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "99"}}}},
				}},
			}
			if r.label != "" {
				v["database_specific"] = map[string]string{"severity": r.label}
			}
			po.Vulnerabilities = append(po.Vulnerabilities, v)
		}
		for _, c := range cves {
			po.Groups = append(po.Groups, map[string]any{"ids": append([]string{c}, groups[c]...), "aliases": []string{}, "max_severity": p.maxSeverity[c]})
		}
		byFile[src].Packages = append(byFile[src].Packages, po)
	}
	out := struct {
		Results []resultOut `json:"results"`
	}{}
	for _, f := range order {
		out.Results = append(out.Results, *byFile[f])
	}
	for _, eco := range []string{"PyPI", "npm"} {
		c, _ := depscan.CanaryFor(eco)
		out.Results = append(out.Results, resultOut{
			Source: map[string]string{"path": filepath.Join(o.canary, eco+".lock")},
			Packages: []pkgOut{{
				Package: map[string]string{"name": c.Name, "version": c.Version, "ecosystem": eco},
				Groups:  []map[string]any{{"ids": []string{c.Advisory}}},
			}},
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return secscan.Result{}, err
	}
	resp, err := osvscanner.Parse(b, t.ProjectRoot, o.canary, twoEngineEpochs)
	if err != nil {
		return secscan.Result{}, err
	}
	return depdriver.Result(depdriver.Input{DriverID: depscan.OSVID, Target: t, Engine: secscan.EngineIdentity{Name: depscan.OSVID, Version: "2.6.0"}, Response: resp}), nil
}

// openTwoEngineFindings is the project's open findings as rule|path ->
// severity@line.
func openTwoEngineFindings(t *testing.T, e *depsScanEnv, root string) map[string]string {
	t.Helper()
	open, err := e.openDepFindings(context.Background(), secposture.ProjectRootHash(root))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range open {
		k := f.Rule.ID + "|" + f.Location.RelPath + "|" + strings.ToLower(f.EvidenceRedacted)
		if _, dup := out[k]; dup {
			k += "|second row"
		}
		out[k] = string(f.Severity) + "@" + strconv.Itoa(f.Location.StartLine)
	}
	return out
}

// TestTwoEnginesKeepFindingsAsTheyWere: on a project with PyYAML==5.3,
// requests==2.19.0 and Jinja2==2.10 in requirements.txt and lodash in an
// npm lock file, adding osv-scanner to osv-scalibr leaves the open
// findings, their severities and their lines exactly as they were; the
// scan counts distinct findings and nothing new; and the engines run
// together or one after the other, or osv-scanner first, give the same.
func TestTwoEnginesKeepFindingsAsTheyWere(t *testing.T) {
	useRemote(t)
	for _, mode := range []string{"off", "0"} {
		t.Run("parallel="+mode, func(t *testing.T) {
			t.Setenv(depsParallelEnv, mode)
			cfgPath, _ := scanConsentConfig(t)
			ctx := context.Background()
			e, err := openDepsScanEnv(ctx, cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(e.cleanup)
			e.managed = true // the test's seam past the accept: no database here
			root := t.TempDir()
			osv := osvScannerTwin{canary: t.TempDir()}
			scope := secscan.Target{Scope: policy.FindingScopeManual}

			one := []depsRun{{Driver: scalibrTwin{}}}
			if err := e.scanDrivers(ctx, one, root, scope, false, nil); err != nil || one[0].Err != nil {
				t.Fatal(err, one[0].Err)
			}
			before := openTwoEngineFindings(t, e, root)
			if len(before) != 7 || one[0].New != 7 {
				t.Fatalf("scalibr alone: %d open, %d new: %v", len(before), one[0].New, before)
			}
			// A label wins over a score (GHSA's MODERATE over 7.8); a record
			// with no label is rated by its score.
			for rule, want := range map[string]string{"CVE-2024-56326": "medium@3", "CVE-2020-1747": "critical@1"} {
				if got := twoEngineSeverity(before, rule); got != want {
					t.Fatalf("%s: %q, want %q (%v)", rule, got, want, sorted(before))
				}
			}

			both := []depsRun{{Driver: scalibrTwin{}}, {Driver: osv}}
			if err := e.scanDrivers(ctx, both, root, scope, false, nil); err != nil || both[0].Err != nil || both[1].Err != nil {
				t.Fatal(err, both[0].Err, both[1].Err)
			}
			after := openTwoEngineFindings(t, e, root)
			if !sameMap(before, after) {
				t.Fatalf("adding osv-scanner changed the findings:\nbefore %v\nafter  %v", sorted(before), sorted(after))
			}
			if n := depsDistinctFindings(both); n != 7 || both[0].New+both[1].New != 0 {
				t.Fatalf("counted %d distinct, %d new; want 7 and none", n, both[0].New+both[1].New)
			}

			// osv-scanner first, on a fresh store: the same findings once
			// osv-scalibr has seen them too.
			cfg2, _ := scanConsentConfig(t)
			e2, err := openDepsScanEnv(ctx, cfg2)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(e2.cleanup)
			e2.managed = true
			for _, d := range []secscan.Driver{osv, scalibrTwin{}} {
				r := []depsRun{{Driver: d}}
				if err := e2.scanDrivers(ctx, r, root, scope, false, nil); err != nil || r[0].Err != nil {
					t.Fatal(err, r[0].Err)
				}
			}
			if got := openTwoEngineFindings(t, e2, root); !sameMap(before, got) {
				t.Fatalf("osv-scanner first:\nwant %v\ngot  %v", sorted(before), sorted(got))
			}
		})
	}
}

// twoEngineSeverity is the severity@line of the finding of the group that
// holds id (its rule is the group's primary id, or the record id itself).
func twoEngineSeverity(open map[string]string, id string) string {
	for k, v := range open {
		if rule, _, _ := strings.Cut(k, "|"); rule == id {
			return v
		}
	}
	for _, p := range twoEngineProject {
		for _, r := range p.records {
			if r.cve == id && r.id != id {
				if v := twoEngineSeverity(open, r.id); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func sorted(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}
