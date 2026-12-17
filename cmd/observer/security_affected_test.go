//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/contentchan"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secreachsvc"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secsignal"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// TestAffectedFunctionsOnANode is the node path end to end, short of the
// scanner (a dependency finding is recorded as a scan records it): a signed
// list imported with `observer security scan db import`, four small apps
// (npm and Python; one calls the listed function, one only imports the
// package), the matcher after the scan, the CLI's lines, and the label the
// Code security page and get_security_findings show (secsignal). Every
// finding stays open.
func TestAffectedFunctionsOnANode(t *testing.T) {
	priv := feedTrust(t, true)
	e := exploitTestEnv(t, false, "db_source = \"import\"\n")
	ctx := context.Background()

	// Two records of the launch check, as the list carries them.
	recs := []secaffected.Record{
		{
			ID: "GHSA-9wmg-23wv-h297", Aliases: []string{"CVE-2026-140010"}, Ecosystem: "npm", Package: "html-minifier-next",
			Outcome: secaffected.OutcomeList, Imports: []secaffected.Import{{Attribute: "minify", Modules: []string{"html-minifier-next"}}},
			Vulnerable: []string{"src/htmlminifier.js:minifyHTML.charsCollapse"}, Method: secaffected.MethodFixCommit,
			FixCommits:   []string{"https://github.com/j9t/html-minifier-next@28417322a9b0291de8b0d1c0694e09855d925545"},
			LastAffected: "9.1.1", FirstFixed: "9.1.2", Reviews: 2, AdvisoryModified: "2026-12-01T18:00:04.926598680Z", Sources: []string{"ghsa"},
		},
		{
			ID: "GHSA-88pj-cgpg-492r", Ecosystem: "PyPI", Package: "bracex",
			Outcome: secaffected.OutcomeList, Imports: []secaffected.Import{{Attribute: "expand", Modules: []string{"bracex"}}, {Attribute: "iexpand", Modules: []string{"bracex"}}},
			Vulnerable: []string{"bracex/__init__.py:ExpandBrace.get_literals"}, Method: secaffected.MethodFixCommit,
			FixCommits:   []string{"https://github.com/facelessuser/bracex@71f8f6f7e97f4bd032c7a0a3fced8fa3edf54c89"},
			LastAffected: "2.6", FirstFixed: "2.7", Reviews: 2, AdvisoryModified: "2026-12-11T00:45:33.660386787Z", Sources: []string{"ghsa"},
		},
	}
	data, err := secaffected.Encode(time.Now().UTC().Format(time.RFC3339), recs)
	if err != nil {
		t.Fatal(err)
	}
	env, err := content.SignFeed(exploitManifest(content.AffectedFunctions, secaffected.Artifact, data, 1, time.Now().Add(-time.Hour)), priv)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := content.EncodeEnvelope(env)
	dir := writeImportDir(t, map[string][]byte{
		string(content.AffectedFunctions) + "/" + contentchan.ManifestFile: manifest,
		string(content.AffectedFunctions) + "/" + secaffected.Artifact:     data,
	})
	var out bytes.Buffer
	if err := runDBImport(ctx, &out, e, dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "security.affected_functions: installed (2 advisories)") {
		t.Fatalf("import output:\n%s", out.String())
	}

	apps := []struct {
		name, eco, pkg, version, id, lock string
		files                             map[string]string
		cli, label                        string
	}{
		{
			"npm-calls", "npm", "html-minifier-next", "9.1.1", "GHSA-9wmg-23wv-h297", "package-lock.json",
			map[string]string{"src/render.js": "import { minify } from 'html-minifier-next';\n\nexport async function renderPage(html) {\n  const out = await minify(html, { collapseWhitespace: true });\n  return out;\n}\n"},
			"your app calls this: html-minifier-next.minify at src/render.js:4, in renderPage",
			"your app calls this: html-minifier-next.minify at src/render.js:4, in renderPage (affected-functions, package-lock.json)",
		},
		{
			"npm-imports", "npm", "html-minifier-next", "9.1.1", "GHSA-9wmg-23wv-h297", "package-lock.json",
			map[string]string{"src/render.js": "import { minify } from 'html-minifier-next';\n\nexport function minifierAvailable() {\n  return typeof minify === 'function';\n}\n"},
			"imported, no call found", "imported, no call found (affected-functions, package-lock.json); looked for minify",
		},
		{
			"py-calls", "PyPI", "bracex", "2.6", "GHSA-88pj-cgpg-492r", "requirements.txt",
			map[string]string{"app.py": "import bracex\n\n\ndef expand_patterns(pattern):\n    return bracex.expand(pattern)\n"},
			"your app calls this: bracex.expand at app.py:5, in expand_patterns",
			"your app calls this: bracex.expand at app.py:5, in expand_patterns (affected-functions, requirements.txt)",
		},
		{
			"py-imports", "PyPI", "bracex", "2.6", "GHSA-88pj-cgpg-492r", "requirements.txt",
			map[string]string{"app.py": "import bracex\n\n\ndef bracex_version():\n    return bracex.__version__\n"},
			"imported, no call found", "imported, no call found (affected-functions, requirements.txt); looked for expand, iexpand",
		},
	}
	for _, a := range apps {
		root := filepath.Join(t.TempDir(), a.name)
		for rel, src := range a.files {
			p := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f := secfinding.Finding{
			LocalKey: "dep-" + a.pkg, Rule: secfinding.Rule{ID: a.id}, Engine: secfinding.Engine{Driver: depscan.ScalibrID},
			Category: policy.FindingVulnerableDependency, Severity: policy.FindingSeverityHigh, Confidence: policy.FindingConfidenceHigh,
			Location:         secfinding.Location{RelPath: a.lock, StartLine: 1},
			EvidenceRedacted: a.eco + " " + a.pkg + "@" + a.version,
			Message:          "Known vulnerability in a package (" + a.id + ").",
		}
		res := secscan.Result{Findings: []secfinding.Finding{f}, Coverage: secscan.Coverage{Outcome: secscan.OutcomeFindings, Scanned: []string{a.eco}}}
		if _, err := secsvc.RecordRun(ctx, e.st, secscan.Target{ProjectRoot: root}, res, time.Now(), time.Second, secsvc.Gone{}, nil); err != nil {
			t.Fatal(err)
		}

		run, ok := e.runAffectedAfterScan(ctx, root)
		if !ok {
			t.Fatalf("%s: the installed list was not loaded", a.name)
		}
		out.Reset()
		writeAffectedSummary(&out, run, ok)
		t.Logf("%s, CLI:\n%s", a.name, out.String())
		if !strings.Contains(out.String(), a.cli) || !strings.Contains(out.String(), "GitHub Advisory Database, CC-BY-4.0") {
			t.Errorf("%s: CLI output\n%s\nwant %q and the list's credit", a.name, out.String(), a.cli)
		}

		hash := secposture.ProjectRootHash(root)
		open, err := e.st.ListSecFindings(ctx, store.SecFindingFilter{ProjectRootHash: hash, Status: policy.FindingStatusOpen})
		if err != nil || len(open) != 1 {
			t.Fatalf("%s: open findings %d %v: a match must never close one", a.name, len(open), err)
		}
		ev := map[string]string{open[0].ID: f.EvidenceRedacted}
		sig := secsignal.Compute(ctx, secsignal.Inputs{
			Root: root, Findings: open, Evidence: ev, Symbol: secreachsvc.LoadSymbolRuns(e.dir, hash), Sightings: e.st.SecFindingSightings,
		})[open[0].ID]
		label := sig.Reach.Label()
		t.Logf("%s, page label: %s", a.name, label)
		if !strings.HasPrefix(label, a.label) || !strings.Contains(label, "list from GitHub Advisory Database, CC-BY-4.0") {
			t.Errorf("%s: label %q, want it to start %q and carry the credit", a.name, label, a.label)
		}
	}
}
