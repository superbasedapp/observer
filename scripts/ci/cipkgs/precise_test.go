package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestClassifyPrecise has a row per preciseRules row, and the cases the
// rule exists for: a test-file edit and a rebuilt dashboard bundle stay in
// their package, a web source or a doc selects its path readers, and
// everything the push rule sends to ALL for a reason other than "a test
// may read it" still goes to ALL.
func TestClassifyPrecise(t *testing.T) {
	pkgs := map[string]bool{
		"internal/store": true, "cmd/observer": true, "tests/invariant": true,
		"internal/intelligence/dashboard": true, "internal/intelligence/dashboard/webapp": true,
		"web/taxgen": true, "tools/testrunner": true, "sdk/contract/gen": true,
	}
	cases := []struct {
		name     string
		changed  []string
		wantAll  bool
		wantDirs []string
		wantLeaf []string
		wantRead []string
	}{
		{"shared input falls back", []string{"go.sum", "cmd/observer/a_test.go"}, true, nil, nil, nil},
		{"scripts/ci falls back", []string{"scripts/ci/gate-commands.tsv"}, true, nil, nil, nil},
		{"unread doc is ignored", []string{"docs/handovers/x.md"}, false, nil, nil, nil},
		{"test file stays in its package", []string{"internal/store/x_test.go"}, false, nil, []string{"internal/store"}, nil},
		{"test file and source file of one package: the package reaches its importers", []string{"internal/store/x_test.go", "internal/store/x.go"}, false, []string{"internal/store"}, []string{"internal/store"}, nil},
		{"embedded bundle stays in its package and is read by path", []string{"internal/intelligence/dashboard/webapp/dist/assets/index-abc.js"}, false, nil, []string{"internal/intelligence/dashboard/webapp"}, []string{"internal/intelligence/dashboard/webapp/dist/assets/index-abc.js"}},
		{"package testdata reaches the importers, as on a push", []string{"internal/store/testdata/a.json"}, false, []string{"internal/store"}, nil, nil},
		{"package README reaches the importers, as on a push", []string{"tools/testrunner/README.md"}, false, []string{"tools/testrunner"}, nil, nil},
		{"shared web source selects its readers", []string{"shared/components/guard/CustomRuleEditor.tsx"}, false, nil, nil, []string{"shared/components/guard/CustomRuleEditor.tsx"}},
		{"web source selects its readers", []string{"web/src/pages/x.tsx", "web2/src/y.test.tsx", "webcloud/package.json"}, false, nil, nil, []string{"web/src/pages/x.tsx", "web2/src/y.test.tsx", "webcloud/package.json"}},
		{"a Go package under web/ is a package", []string{"web/taxgen/main.go"}, false, []string{"web/taxgen"}, nil, nil},
		{"read doc selects its readers", []string{"docs/guard.md", "docs/plans/managed-saas/06.md"}, false, nil, nil, []string{"docs/guard.md", "docs/plans/managed-saas/06.md"}},
		{"an SDK file selects its readers", []string{"sdk/contract/prompt-fetch-response.json", "sdk/python/superbased_sdk/_aigateway.py", "sdk/go/aigateway.go"}, false, nil, nil, []string{"sdk/contract/prompt-fetch-response.json", "sdk/python/superbased_sdk/_aigateway.py", "sdk/go/aigateway.go"}},
		{"an SDK file and a Go package", []string{"sdk/typescript/src/aigateway.ts", "internal/store/x.go"}, false, []string{"internal/store"}, nil, []string{"sdk/typescript/src/aigateway.ts"}},
		{"a main-module Go package under sdk/ is a package", []string{"sdk/contract/gen/gen.go"}, false, []string{"sdk/contract/gen"}, nil, nil},
		{"top-level testdata falls back", []string{"testdata/hermes/a.db"}, true, nil, nil, nil},
		{"a script outside every package falls back", []string{"scripts/release.sh"}, true, nil, nil, nil},
		{"a root file outside every package falls back", []string{".golangci.yml"}, true, nil, nil, nil},
	}
	for _, c := range cases {
		cs, all, why := classifyPrecise(c.changed, pkgs, false)
		if all != c.wantAll {
			t.Errorf("%s: all = %v (%s), want %v", c.name, all, why, c.wantAll)
			continue
		}
		if all {
			continue
		}
		if got := strings.Join(keys(cs.dirs), " "); got != strings.Join(c.wantDirs, " ") {
			t.Errorf("%s: dirs = %q, want %q", c.name, got, c.wantDirs)
		}
		if got := strings.Join(keys(cs.leaf), " "); got != strings.Join(c.wantLeaf, " ") {
			t.Errorf("%s: leaf = %q, want %q", c.name, got, c.wantLeaf)
		}
		if got := strings.Join(cs.read, " "); got != strings.Join(c.wantRead, " ") {
			t.Errorf("%s: read = %q, want %q", c.name, got, c.wantRead)
		}
	}
}

// TestPreciseNeverWidensOrNarrowsThePushFallbacks: every path the push rule
// sends to ALL through fallbackRules, and every path it ignores through
// unreadRules, is decided the same way by --precise.
func TestPreciseNeverWidensOrNarrowsThePushFallbacks(t *testing.T) {
	pkgs := map[string]bool{"cmd/observer": true}
	for _, c := range []string{"go.mod", "go.sum", ".github/workflows/ci.yml", ".github/actions/x/action.yml", "scripts/ci/x.sh", "scripts/omit-tag-check.sh", "testdata/a/b", "Makefile", "Makefile.private"} {
		if _, all, _ := classifyPrecise([]string{c}, pkgs, false); !all {
			t.Errorf("%s: precise did not fall back to everything", c)
		}
		if _, all, _ := classify([]string{c}, pkgs); !all {
			t.Errorf("%s: the push rule no longer falls back (update this test's list)", c)
		}
	}
	for _, c := range []string{"docs/handovers/x.md", "docs/plans/x.md", "CHANGELOG.md", "website/index.html", "PROGRESS.md", ".github/workflows/npm-release.yml"} {
		cs, all, _ := classifyPrecise([]string{c}, pkgs, false)
		if all || len(cs.dirs)+len(cs.leaf)+len(cs.read) != 0 {
			t.Errorf("%s: precise selects something for an unread path: all=%v %+v", c, all, cs)
		}
	}
}

// TestClassifyCarry is carryRules' table (`affected --carry`, review round 1
// finding 3): a web, web2, webcloud or shared file selects its readers
// (a nameOnly carryStampRules row), an embedded bundle seeds
// the package that embeds it, and every classified file has its path
// readers selected; the push fallbacks and the unread list hold as in
// --precise.
func TestClassifyCarry(t *testing.T) {
	pkgs := map[string]bool{
		"internal/store": true, "cmd/observer": true, "tests/invariant": true,
		"internal/intelligence/dashboard": true, "internal/intelligence/dashboard/webapp": true,
		"web/taxgen": true, "tools/testrunner": true, "sdk/contract/gen": true,
	}
	cases := []struct {
		name     string
		changed  []string
		wantAll  bool
		wantDirs []string
		wantLeaf []string
		wantRead []string
	}{
		{"shared input falls back", []string{"go.sum"}, true, nil, nil, nil},
		{"an unread file that is no release stamp is ignored", []string{".github/dependabot.yml"}, false, nil, nil, nil},
		{"test file stays in its package, its readers selected", []string{"internal/store/x_test.go"}, false, nil, []string{"internal/store"}, []string{"internal/store/x_test.go"}},
		{"a Go file: its package and its readers", []string{"internal/store/x.go"}, false, []string{"internal/store"}, nil, []string{"internal/store/x.go"}},
		{"embedded bundle seeds the package that embeds it", []string{"internal/intelligence/dashboard/webapp/dist/assets/index-abc.js"}, false, []string{"internal/intelligence/dashboard/webapp"}, nil, []string{"internal/intelligence/dashboard/webapp/dist/assets/index-abc.js"}},
		{"package data file: importers and its path readers", []string{"internal/store/testdata/a.json"}, false, []string{"internal/store"}, nil, []string{"internal/store/testdata/a.json"}},
		{"a web source selects its readers (a nameOnly stamp row), not a full gate", []string{"web/src/pages/x.tsx"}, false, nil, nil, nil},
		{"web2: its readers", []string{"web2/src/y.test.tsx"}, false, nil, nil, nil},
		{"shared: its readers", []string{"shared/lib/a.ts"}, false, nil, nil, nil},
		{"webcloud: its readers", []string{"webcloud/package.json"}, false, nil, nil, nil},
		{"a read doc is a release-stamp or doc file now: its readers, not a full gate", []string{"docs/guard.md"}, false, nil, nil, nil},
		{"a Go package under web/ stays a package: it, its importers and its readers", []string{"web/taxgen/main.go"}, false, []string{"web/taxgen"}, nil, []string{"web/taxgen/main.go"}},
		{"a script outside every package falls back", []string{"scripts/release.sh"}, true, nil, nil, nil},
		// L-460: the sdk tree is the scanned reader tree, not a full gate.
		{"an SDK-only change selects its path readers, not a full gate", []string{"sdk/contract/prompt-fetch-response.json", "sdk/python/superbased_sdk/_aigateway.py", "sdk/widget/src/widget.ts", "sdk/java/pom.xml"}, false, nil, nil, []string{"sdk/contract/prompt-fetch-response.json", "sdk/python/superbased_sdk/_aigateway.py", "sdk/widget/src/widget.ts", "sdk/java/pom.xml"}},
		{"the SDK's own Go module is not a package of this module: its readers", []string{"sdk/go/aigateway.go", "sdk/go/aigateway_test.go"}, false, nil, nil, []string{"sdk/go/aigateway.go", "sdk/go/aigateway_test.go"}},
		{"an SDK file and a Go package: the package, its importers and both files' readers", []string{"sdk/typescript/src/aigateway.ts", "internal/store/x.go"}, false, []string{"internal/store"}, nil, []string{"sdk/typescript/src/aigateway.ts", "internal/store/x.go"}},
		{"an SDK file and a test file", []string{"internal/store/x_test.go", "sdk/contract/ai-gateway-cases.json"}, false, nil, []string{"internal/store"}, []string{"internal/store/x_test.go", "sdk/contract/ai-gateway-cases.json"}},
		{"a main-module Go package under sdk/ stays a package", []string{"sdk/contract/gen/gen.go"}, false, []string{"sdk/contract/gen"}, nil, []string{"sdk/contract/gen/gen.go"}},
		{"an SDK file with a web source: the SDK file's path readers, the web file's stamp readers", []string{"sdk/python/a.py", "web/src/pages/x.tsx"}, false, nil, nil, []string{"sdk/python/a.py"}},
		{"an SDK file with a read doc selects both files' readers", []string{"sdk/python/a.py", "docs/sdk/README.md"}, false, nil, nil, []string{"sdk/python/a.py"}},
		{"a tree whose name only starts with sdk is not the sdk tree", []string{"sdkx/a.json"}, true, nil, nil, nil},
	}
	for _, c := range cases {
		cs, all, why := classifyPrecise(c.changed, pkgs, true)
		if all != c.wantAll {
			t.Errorf("%s: all = %v (%s), want %v", c.name, all, why, c.wantAll)
			continue
		}
		if all {
			continue
		}
		if got := strings.Join(keys(cs.dirs), " "); got != strings.Join(c.wantDirs, " ") {
			t.Errorf("%s: dirs = %q, want %q", c.name, got, c.wantDirs)
		}
		if got := strings.Join(keys(cs.leaf), " "); got != strings.Join(c.wantLeaf, " ") {
			t.Errorf("%s: leaf = %q, want %q", c.name, got, c.wantLeaf)
		}
		if got := strings.Join(cs.read, " "); got != strings.Join(c.wantRead, " ") {
			t.Errorf("%s: read = %q, want %q", c.name, got, c.wantRead)
		}
	}
}

// TestCarryNeverNarrowsPrecise: for any change, --carry selects at least
// what --precise does: ALL when precise says ALL, and otherwise every
// package precise seeds (as a seed), every leaf package (as a seed or a
// leaf), and every file whose readers precise looks up.
func TestCarryNeverNarrowsPrecise(t *testing.T) {
	pkgs := map[string]bool{
		"internal/store": true, "cmd/observer": true,
		"internal/intelligence/dashboard": true, "internal/intelligence/dashboard/webapp": true, "web/taxgen": true,
	}
	for _, c := range []string{
		"go.mod", "scripts/ci/x.sh", "docs/handovers/x.md", "PROGRESS.md", "internal/store/x_test.go", "internal/store/x.go",
		"internal/store/testdata/a.json", "internal/intelligence/dashboard/webapp/dist/i.js", "web/src/a.tsx",
		"web/taxgen/main.go", "docs/guard.md", "shared/lib/a.ts", "scripts/release.sh", "deploy/x.sh",
		"sdk/contract/a.json", "sdk/go/a.go", "sdk/python/a.py", "sdk/go/go.mod",
	} {
		p, pAll, _ := classifyPrecise([]string{c}, pkgs, false)
		k, kAll, _ := classifyPrecise([]string{c}, pkgs, true)
		if kAll {
			continue
		}
		if pAll {
			t.Errorf("%s: precise answers ALL, carry does not", c)
			continue
		}
		for d := range p.dirs {
			if !k.dirs[d] {
				t.Errorf("%s: precise seeds %s, carry does not", c, d)
			}
		}
		for d := range p.leaf {
			if !k.dirs[d] && !k.leaf[d] {
				t.Errorf("%s: precise selects %s, carry does not", c, d)
			}
		}
		// A stamp file's wider scan (cs.stamp: every Go file, and the
		// walk readers) covers the test-file scan precise does.
		read := map[string]bool{}
		for _, f := range append(append([]string{}, k.read...), k.stamp...) {
			read[f] = true
		}
		for _, f := range p.read {
			if !read[f] {
				t.Errorf("%s: precise looks up the readers of %s, carry does not", c, f)
			}
		}
	}
}

func TestReadsFile(t *testing.T) {
	cases := []struct {
		name, src, pkg, file string
		want                 bool
	}{
		{"the file by a climbing join", `func f() { _ = filepath.Join("..", "..", "web", "src", "components", "A.tsx") }`, "cmd/observer", "web/src/components/A.tsx", true},
		{"another file of the directory is not the file", `func f() { _ = filepath.Join("..", "..", "web", "src", "components", "A.tsx") }`, "cmd/observer", "web/src/components/B.tsx", false},
		{"a directory above the file, then a variable", `func f(n string) { _ = filepath.Join("..", "..", "web", "src", "components", n) }`, "cmd/observer", "web/src/components/B.tsx", true},
		{"a root variable then one literal", `func f(root, n string) { _ = filepath.Join(root, "shared", n) }`, "internal/x", "shared/lib/a.ts", true},
		{"a module-relative literal", `var p = "docs/guard.md"`, "internal/guard", "docs/guard.md", true},
		{"a module-relative directory literal", `var p = "web/src"`, "tests/x", "web/src/pages/a.tsx", true},
		{"a glob under the directory", `var g = "../../shared/lib/*.ts"`, "internal/x", "shared/lib/a.ts", true},
		{"a bare word outside a join is not a path", `var surface = "web"`, "internal/x", "web/src/a.tsx", false},
		{"a bare word in a list is not a path", `var s = []string{"shared", "docs"}`, "internal/x", "shared/lib/a.ts", false},
		{"a sibling tree is not the tree", `var p = "web2/src"`, "internal/x", "web/src/a.tsx", false},
		{"a path of the package's own tree is not the file", `var p = "testdata/web/a.tsx"`, "internal/x", "web/a.tsx", false},
		{"a climb to the module root names every file", `func f() { _ = filepath.Join("..", "..") }`, "tests/x", "shared/lib/a.ts", true},
		{"a dot from the package is the package, not the module", `func f() { _ = filepath.Join(".", "x") }`, "internal/x", "shared/lib/a.ts", false},
		{"an absolute path is not a tree path", `var p = "/web/src"`, "internal/x", "web/src/a.tsx", false},
		{"the embedded bundle by a climbing literal", `var d = "../webapp/dist"`, "internal/intelligence/dashboard/x", "internal/intelligence/dashboard/webapp/dist/assets/i.js", true},
	}
	for _, c := range cases {
		f, err := parser.ParseFile(token.NewFileSet(), "x_test.go", "package p\n"+c.src, 0)
		if err != nil {
			t.Fatalf("%s: parse: %v", c.name, err)
		}
		lits := fileTreeLiterals(f)
		if got := readsFile(c.pkg, lits, []string{c.file}); got != c.want {
			t.Errorf("%s: reads %s = %v, want %v (literals %q)", c.name, c.file, got, c.want, lits)
		}
	}
}

// TestFileReadersFindTheKnownReaders scans real test files that read a web
// source by path, one row each, so a reader the scan stops seeing fails
// here instead of silently dropping out of a web-only rerun.
func TestFileReadersFindTheKnownReaders(t *testing.T) {
	rows := []struct{ reader, file string }{
		{"cmd/observer", "web/src/components/SandboxSettingsCard.tsx"},
		{"cmd/observer", "web2/src/components/SandboxManagedSection.tsx"},
		{"internal/config", "web/src/pages/settings/CloudIntelligenceSection.tsx"},
		// L-460: the Go tests that read an SDK contract fixture by path, so
		// an SDK-only carried gate still runs them.
		{"tests/sdkcontract", "sdk/contract/org-admit-response.json"},
		{"tests/sdkcontract", "sdk/contract/verdict-cases.json"},
		{"tests/sdkcontract", "sdk/contract/collector-cases.json"},
		{"tests/sdkcontract", "sdk/contract/span-content-cases.json"},
		{"internal/promptreg", "sdk/contract/prompt-compile-cases.json"},
		{"internal/promptreg", "sdk/contract/prompt-rollout-cases.json"},
		{"internal/sdkcredsvc", "sdk/contract/credential-file-cases.json"},
		{"internal/orgcontract", "sdk/contract/policy-verify-cases.json"},
		{"internal/obs", "sdk/contract/fixtures/instrument/anthropic.json"},
		{"internal/obs/httpapi", "sdk/contract/prompt-fetch-rollout-response.json"},
		{"internal/aigateway/runscope", "sdk/contract/ai-gateway-cases.json"},
		{"internal/orgserver/sdkapi", "sdk/contract/fixtures/setup/key-revoke.json"},
		{"internal/orgserver/sdkcred", "sdk/contract/fixtures/setup/grant-redeem.json"},
		{"internal/orgserver/promptstore", "sdk/contract/prompt-rollout-cases.json"},
		{"internal/cloudserver/api", "sdk/contract/fixtures/setup/connect-create.json"},
	}
	root := filepath.Join("..", "..", "..")
	public := publictree.In(root)
	for _, r := range rows {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(r.file))); err != nil {
			// The public tree leaves some web sources out; the private
			// tree holds every row.
			continue
		}
		dir := filepath.Join(root, filepath.FromSlash(r.reader))
		if _, err := os.Stat(dir); err != nil && public {
			// A private-only reader (internal/obs, the org and cloud
			// servers) is not in the public tree.
			continue
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("%s: %v", r.reader, err)
		}
		var files []string
		for _, e := range ents {
			files = append(files, e.Name())
		}
		lits, err := treePathLiterals(dir, files, false)
		if err != nil {
			t.Fatalf("%s: %v", r.reader, err)
		}
		if !readsFile(r.reader, lits, []string{r.file}) {
			t.Errorf("%s: the scan no longer sees it read %s by path", r.reader, r.file)
		}
	}
}

// TestScannedCarryTreesAreReaderTrees: a tree a carried gate trusts to the
// path-literal scan (scannedCarryTreeRules) is a reader tree, so --precise
// and --carry decide its files the same way (its path readers), docs/ is
// decided by its stamp row (carryStampRules, v1.48.2), and every other reader
// tree is still a full gate in carry mode.
func TestScannedCarryTreesAreReaderTrees(t *testing.T) {
	for _, r := range scannedCarryTreeRules {
		found := false
		for _, rt := range readerTreeRules {
			found = found || rt == r
		}
		if !found {
			t.Errorf("%s is on scannedCarryTreeRules but not on readerTreeRules", r)
		}
	}
	for _, rt := range readerTreeRules {
		f := strings.TrimSuffix(rt, "**") + "x/a.txt"
		_, all, _ := classifyPrecise([]string{f}, map[string]bool{}, true)
		if scanned := anyRule(scannedCarryTreeRules, f) || isStamp(f); all == scanned {
			t.Errorf("%s: carry answers ALL = %v, want %v (scanned or stamp = %v)", f, all, !scanned, scanned)
		}
	}
}

// TestSharedInputsStillAnswerAllWithAnSDKChange: an SDK file never narrows
// a diff that also touches a shared input (the toolchain and dependencies,
// the CI scripts, the Makefiles, top-level testdata), in either rule.
func TestSharedInputsStillAnswerAllWithAnSDKChange(t *testing.T) {
	pkgs := map[string]bool{"internal/store": true}
	for _, shared := range []string{
		"go.mod", "go.sum", "scripts/ci/gate-commands.tsv", "scripts/ci/cipkgs/precise.go",
		"Makefile", "Makefile.private", "testdata/hermes/a.db", ".github/workflows/ci.yml",
	} {
		for _, carry := range []bool{false, true} {
			if _, all, _ := classifyPrecise([]string{"sdk/contract/a.json", shared}, pkgs, carry); !all {
				t.Errorf("sdk file + %s (carry=%v): did not answer ALL", shared, carry)
			}
			if _, all, _ := classifyPrecise([]string{shared, "sdk/python/a.py"}, pkgs, carry); !all {
				t.Errorf("%s + sdk file (carry=%v): did not answer ALL", shared, carry)
			}
		}
	}
	// The push rule (ci.yml) is unchanged: an SDK file is a file in no
	// package there, so it answers ALL.
	if _, all, _ := classify([]string{"sdk/contract/a.json"}, pkgs); !all {
		t.Error("the push rule no longer answers ALL for an SDK file (update precise.go's comment and this test)")
	}
}

// TestClassifyCarryStamps has a row per carryStampRules row (v1.48.2): a
// release-stamp or documentation file outside every package selects its
// readers (cs.stamp: path literals in every Go file, and the walk
// readers), never ALL; the files of the same trees that are no stamp
// (sources, build files) still answer ALL; a stamp file a package embeds
// stays a package file; and the shared inputs around them still answer ALL.
func TestClassifyCarryStamps(t *testing.T) {
	pkgs := map[string]bool{
		"internal/store": true, "tests/invariant": true, "docs": true, "charts/observer-org": true,
		"website/track-gen": true, "plugins/plugingen": true,
	}
	notEmbedded := map[string]bool{
		"docs/security.md": true, "docs/plans/x/y.md": true, "tests/invariant/testdata/shipped-migrations.json": true,
	}
	cases := []struct {
		name      string
		changed   []string
		wantAll   bool
		wantDirs  []string
		wantStamp []string
	}{
		{"the changelog", []string{"CHANGELOG.md"}, false, nil, []string{"CHANGELOG.md"}},
		{"the progress log", []string{"PROGRESS.md"}, false, nil, []string{"PROGRESS.md"}},
		{"a doc the docs package does not embed", []string{"docs/security.md"}, false, nil, []string{"docs/security.md"}},
		{"a nested doc, plans included", []string{"docs/plans/x/y.md"}, false, nil, []string{"docs/plans/x/y.md"}},
		{"an unread doc is scanned too, not ignored", []string{"docs/handovers/x.md"}, false, nil, []string{"docs/handovers/x.md"}},
		{"a doc the docs package embeds is a package file", []string{"docs/teams-operations.md"}, false, []string{"docs"}, []string{"docs/teams-operations.md"}},
		{"a website page and its source", []string{"website/index.html", "website/pages-src/index.html", "website/docs-src/changelog.md"}, false, nil, []string{"website/index.html", "website/pages-src/index.html", "website/docs-src/changelog.md"}},
		{"the website's Go package stays a package", []string{"website/track-gen/main.go"}, false, []string{"website/track-gen"}, []string{"website/track-gen/main.go"}},
		{"the npm manifests", []string{"npm/observer/package.json", "npm/observer-linux-x64/package.json", "npm/superbased/package.json"}, false, nil, []string{"npm/observer/package.json", "npm/observer-linux-x64/package.json", "npm/superbased/package.json"}},
		{"the PyPI package", []string{"pypi/observer/pyproject.toml"}, false, nil, []string{"pypi/observer/pyproject.toml"}},
		{"the plugin manifests", []string{"plugins/claude-code/superbased/.claude-plugin/plugin.json", "plugins/opencode/package.json", "plugins/claude-code/superbased/cloud/pin.env"}, false, nil, []string{"plugins/claude-code/superbased/.claude-plugin/plugin.json", "plugins/opencode/package.json", "plugins/claude-code/superbased/cloud/pin.env"}},
		{"the plugin generator stays a package", []string{"plugins/plugingen/main.go"}, false, []string{"plugins/plugingen"}, []string{"plugins/plugingen/main.go"}},
		{"the VS Code manifest", []string{"vscode/package.json"}, false, nil, []string{"vscode/package.json"}},
		{"the VS Code sources are no stamp", []string{"vscode/src/extension.ts"}, true, nil, nil},
		{"the browser extension manifest", []string{"browser-extension/manifest.json"}, false, nil, []string{"browser-extension/manifest.json"}},
		{"the browser extension sources are no stamp", []string{"browser-extension/src/service-worker.js"}, true, nil, nil},
		{"the chart: embedded files are package files", []string{"charts/observer-org/Chart.yaml"}, false, []string{"charts/observer-org"}, []string{"charts/observer-org/Chart.yaml"}},
		{"the harness-gateway manifests", []string{"harness-gateway/package.json", "harness-gateway/package-lock.json"}, false, nil, []string{"harness-gateway/package.json", "harness-gateway/package-lock.json"}},
		{"the harness-gateway sources are no stamp", []string{"harness-gateway/src/server.js"}, true, nil, nil},
		{"a recorded wire-compat envelope, under the testdata fallback", []string{"testdata/wirecompat/v1.48.1/meta.json"}, false, nil, []string{"testdata/wirecompat/v1.48.1/meta.json"}},
		{"the rest of top-level testdata is still a shared input", []string{"testdata/wirecompat/v1.48.1/meta.json", "testdata/hermes/a.db"}, true, nil, nil},
		{"the shipped-migrations ledger the invariant package does not embed", []string{"tests/invariant/testdata/shipped-migrations.json"}, false, nil, []string{"tests/invariant/testdata/shipped-migrations.json"}},
		{"a stamp with a web source: both are stamp files", []string{"npm/observer/package.json", "web/src/a.tsx"}, false, nil, []string{"npm/observer/package.json", "web/src/a.tsx"}},
		{"a stamp with the gate's own tooling is still a full gate", []string{"CHANGELOG.md", "scripts/ci/cipkgs/precise.go"}, true, nil, nil},
		{"a stamp with go.mod is still a full gate", []string{"vscode/package.json", "go.mod"}, true, nil, nil},
		{"a stamp with a file in no package and on no list is still a full gate", []string{"docs/security.md", "deploy/x.sh"}, true, nil, nil},
		{"a tree whose name only starts with npm is not the npm tree", []string{"npmx/a.json"}, true, nil, nil},
		// D2-15: a markdown file at the root selects its readers.
		{"a root policy doc: its readers, not a full gate", []string{"PRIVACY.md"}, false, nil, []string{"PRIVACY.md"}},
		{"root docs together", []string{"README.md", "SECURITY.md", "SUPPORT.md"}, false, nil, []string{"README.md", "SECURITY.md", "SUPPORT.md"}},
		{"a root doc with the changelog", []string{"CHANGELOG.md", "PRIVACY.md"}, false, nil, []string{"CHANGELOG.md", "PRIVACY.md"}},
		{"an unread root doc stays unread", []string{"CLAUDE.md", "AGENTS.md", "superbased-final-spec-v2.md"}, false, nil, nil},
		{"a root file of another kind still answers ALL", []string{"LICENSE"}, true, nil, nil},
		{"a root Dockerfile still answers ALL", []string{"PRIVACY.md", "Dockerfile.observer-org"}, true, nil, nil},
		{"a markdown file below the root in no package and on no list still answers ALL", []string{"deploy/x.md"}, true, nil, nil},
	}
	for _, c := range cases {
		cs, all, why := classifyCarry(c.changed, pkgs, notEmbedded)
		if all != c.wantAll {
			t.Errorf("%s: all = %v (%s), want %v", c.name, all, why, c.wantAll)
			continue
		}
		if all {
			continue
		}
		if got := strings.Join(keys(cs.dirs), " "); got != strings.Join(c.wantDirs, " ") {
			t.Errorf("%s: dirs = %q, want %q", c.name, got, c.wantDirs)
		}
		if got := strings.Join(cs.stamp, " "); got != strings.Join(c.wantStamp, " ") {
			t.Errorf("%s: stamp = %q, want %q", c.name, got, c.wantStamp)
		}
	}
	// The precise and push rules are unchanged: a recorded envelope is a
	// shared input there.
	if _, all, _ := classifyPrecise([]string{"testdata/wirecompat/v1.48.1/meta.json"}, pkgs, false); !all {
		t.Error("--precise no longer answers ALL for testdata/wirecompat")
	}
}

// v1481Diff is `git diff --name-only --no-renames bb7d437437 5c263ebff9`,
// the v1.48.1 release (an org-server fix and the release commits): the
// diff the old carry rule answered ALL for (browser-extension/manifest.json).
var v1481Diff = strings.Fields(`CHANGELOG.md browser-extension/manifest.json charts/observer-org/Chart.yaml
docs/plans/managed-saas/07-lead-decisions-log.md docs/security.md harness-gateway/package-lock.json
harness-gateway/package.json internal/orgserver/api/handlers.go internal/orgserver/appadmit/decide.go
internal/orgserver/appadmit/gate.go internal/orgserver/appadmit/judgefailure.go
internal/orgserver/appadmit/judgefailure_test.go internal/orgserver/inimage_planea_gateway_test.go
internal/orgserver/otelroutes/routes.go internal/orgserver/role_gaps_test.go internal/orgserver/sdkapi/admit.go
internal/orgserver/sdkapi/sdkapi.go internal/orgserver/server_gateway.go internal/orgserver/server_runtime.go
npm/observer-darwin-arm64/package.json npm/observer-darwin-x64/package.json npm/observer-linux-arm64/package.json
npm/observer-linux-x64/package.json npm/observer-win32-x64/package.json npm/observer/package.json
npm/superbased/package.json plugins/claude-code/.claude-plugin/marketplace.json
plugins/claude-code/superbased/.claude-plugin/plugin.json plugins/claude-code/superbased/cloud/pin.env
plugins/codex/plugins/superbased/.codex-plugin/plugin.json plugins/cowork/superbased/manifest.json
plugins/devin/superbased/.devin-plugin/plugin.json plugins/droid/factory/superbased/.factory-plugin/plugin.json
plugins/gemini/gemini-extension.json plugins/kimi-code/superbased/kimi.plugin.json
plugins/openclaw/superbased/openclaw.plugin.json plugins/opencode/package.json
plugins/qoder/superbased/.qoder-plugin/plugin.json testdata/wirecompat/v1.48.1/full-content.push-01.json
testdata/wirecompat/v1.48.1/meta.json testdata/wirecompat/v1.48.1/metadata-only.push-01.json
tests/invariant/testdata/shipped-migrations.json tests/isolation/role_gaps_test.go vscode/package.json
website/about.html website/arcade.html website/docs-src/changelog.md
website/docs-src/compare/superbased-observer-vs-helicone.md website/docs-src/getting-started/install.md
website/docs/changelog.html website/docs/compare/superbased-observer-vs-helicone.html
website/docs/getting-started/install.html website/docs/search-index.json website/download-latest.json
website/download.html website/feed.xml website/index.html website/legal/eula.html website/llms.txt
website/pages-src/about.html website/pages-src/download.releases.json website/pages-src/index.html
website/sitemap-pages.xml`)

// TestCarryV1481IsNotAll: the v1.48.1 release diff carries. Its Go changes
// seed their packages, its test files stay leaves, the embedded chart
// manifest seeds the chart package, and every release-stamp and doc file
// goes to the reader scan instead of answering ALL (`cipkgs affected
// --carry bb7d437437 5c263ebff9` lists the packages).
func TestCarryV1481IsNotAll(t *testing.T) {
	pkgs := map[string]bool{
		"internal/orgserver": true, "internal/orgserver/api": true, "internal/orgserver/appadmit": true,
		"internal/orgserver/otelroutes": true, "internal/orgserver/sdkapi": true, "tests/isolation": true,
		"tests/invariant": true, "docs": true, "charts/observer-org": true,
	}
	infos := []pkgInfo{
		{rel: "docs", embeds: []string{"docs/teams-operations.md", "docs/enterprise-updates.md"}},
		{rel: "charts/observer-org", embeds: []string{"charts/observer-org/Chart.yaml", "charts/observer-org/values.yaml"}},
		{rel: "tests/invariant"},
	}
	cs, all, why := classifyCarry(v1481Diff, pkgs, stampNonInputs(v1481Diff, infos, pkgs))
	if all {
		t.Fatalf("v1.48.1 answers ALL: %s", why)
	}
	if got, want := strings.Join(keys(cs.dirs), " "), "charts/observer-org internal/orgserver internal/orgserver/api internal/orgserver/appadmit internal/orgserver/otelroutes internal/orgserver/sdkapi"; got != want {
		t.Errorf("dirs = %q, want %q", got, want)
	}
	if got, want := strings.Join(keys(cs.leaf), " "), "internal/orgserver internal/orgserver/appadmit tests/isolation"; got != want {
		t.Errorf("leaf = %q, want %q", got, want)
	}
	stamp := map[string]bool{}
	for _, f := range cs.stamp {
		stamp[f] = true
	}
	for _, f := range v1481Diff {
		if isStamp(f) != stamp[f] {
			t.Errorf("%s: in the stamp scan = %v, want %v", f, stamp[f], isStamp(f))
		}
	}
}

// TestStampNonInputs: a stamp file in a package directory is a package
// file only when the package embeds it (or a build-tag variant may), and a
// non-stamp file or Go file there always is.
func TestStampNonInputs(t *testing.T) {
	pkgDirs := map[string]bool{"docs": true, "charts/observer-org": true, "internal/x": true}
	infos := []pkgInfo{
		{rel: "docs", embeds: []string{"docs/teams-operations.md"}},
		{rel: "charts/observer-org", embeds: []string{"charts/observer-org/Chart.yaml"}},
		{rel: "internal/x", embedsAll: true},
	}
	changed := []string{
		"docs/security.md", "docs/teams-operations.md", "docs/embed.go", "docs/plans/a.md",
		"charts/observer-org/Chart.yaml", "charts/observer-org/notes.txt", "internal/x/testdata/a.json", "CHANGELOG.md",
	}
	got := keys(stampNonInputs(changed, infos, pkgDirs))
	if want := "charts/observer-org/notes.txt docs/plans/a.md docs/security.md"; strings.Join(got, " ") != want {
		t.Errorf("non-inputs = %q, want %q", got, want)
	}
}

// TestWalkFacts: a package walks a stamp root by its bare name when one of
// its Go files calls a directory walk or glob and one holds the name whole.
func TestWalkFacts(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"a table of root names walked under a computed root (copylint's shape)", map[string]string{
			"a.go": `package p
import ("io/fs"; "path/filepath")
var dirs = []string{"charts", "harness-gateway"}
func f(root string) { for _, d := range dirs { _ = filepath.WalkDir(filepath.Join(root, d), func(string, fs.DirEntry, error) error { return nil }) } }`,
		}, true},
		{"the walk and the name in different files of the package", map[string]string{
			"a.go":      `package p` + "\n" + `var dirs = []string{"npm"}`,
			"b_test.go": `package p` + "\n" + `import "os"` + "\n" + `func g(d string) { _, _ = os.ReadDir(d) }`,
		}, true},
		{"a glob counts as a walk", map[string]string{
			"a.go": `package p` + "\n" + `import "path/filepath"` + "\n" + `func f(r string) { _, _ = filepath.Glob(r + "/*"); _ = "wirecompat" }`,
		}, true},
		{"a DirFS counts as a walk", map[string]string{
			"a.go": `package p` + "\n" + `import "os"` + "\n" + `var f = os.DirFS("plugins")`,
		}, true},
		{"a name with no walk is no walk reader", map[string]string{
			"a.go": `package p` + "\n" + `var channel = "npm"`,
		}, false},
		{"a walk with no name is no walk reader", map[string]string{
			"a.go": `package p` + "\n" + `import "os"` + "\n" + `func f(d string) { _, _ = os.ReadDir(d) }`,
		}, false},
		{"a name inside a longer literal is not the name", map[string]string{
			"a.go": `package p` + "\n" + `import "os"` + "\n" + `func f() { _, _ = os.ReadDir("npm-cache") }`,
		}, false},
	}
	words := map[string]bool{"charts": true, "npm": true, "wirecompat": true, "plugins": true}
	for _, c := range cases {
		dir := t.TempDir()
		var names []string
		for n, src := range c.files {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			names = append(names, n)
		}
		walks, named, err := walkFacts(dir, names, words)
		if err != nil {
			t.Fatal(err)
		}
		if got := walks && len(named) > 0; got != c.want {
			t.Errorf("%s: walk reader = %v (walks %v, named %v), want %v", c.name, got, walks, named, c.want)
		}
	}
}

// TestStampReadersFindTheKnownReaders scans the real packages that read a
// release-stamp or documentation file (v1.48.2), one row each, by the way
// the carry scan finds them: a path literal in a test file, a path literal
// in the package's own code (a generator its tests drive over the real
// tree), or a directory walk of the root by its bare name. A reader the
// scan stops seeing fails here instead of silently dropping out of a
// carried gate.
func TestStampReadersFindTheKnownReaders(t *testing.T) {
	const (
		testLit = "test literal"
		srcLit  = "code literal"
		walk    = "walk"
		name    = "name literal" // a nameOnly word, no walk needed
	)
	// privateFile names, for a reader package that ships on the public tree,
	// the one file of it that does the reading when scripts/release.sh drops
	// that file from the public tree (PRIVATE_ONLY_PATHS); there the row has
	// no reader left to find.
	rows := []struct{ reader, file, how, privateFile string }{
		{"plugins/plugingen", "npm/observer/package.json", testLit, ""},                     // version file of the generator
		{"plugins/plugingen", "plugins/opencode/package.json", walk, ""},                    // walks plugins/ against the generator
		{"internal/orgserver/ingest", "testdata/wirecompat/v1.48.1/meta.json", testLit, ""}, // wire-compat replay
		{"tools/gatedriver", "testdata/wirecompat/v1.48.1/meta.json", testLit, ""},          // wire-window over the envelopes
		{"tools/wirecompat", "testdata/wirecompat/v1.48.1/meta.json", walk, ""},             // the recorder
		{"internal/migcheck", "tests/invariant/testdata/shipped-migrations.json", testLit, ""},
		{"tools/migcheck", "tests/invariant/testdata/shipped-migrations.json", testLit, ""},
		{"internal/migplan/shipped", "tests/invariant/testdata/shipped-migrations.json", srcLit, ""},
		{"internal/orgserver/deploybundle", "charts/observer-org/values.yaml", testLit, ""},
		{"deploy/catalog/render", "harness-gateway/package.json", walk, ""},
		{"tools/testrunner/units", "harness-gateway/package.json", testLit, ""},
		{"internal/browserhost", "browser-extension/manifest.json", walk, ""},
		{"tools/testrunner/srcarchive", "browser-extension/manifest.json", walk, ""},
		{"tools/docsindexgen", "docs/plans/managed-saas/07-lead-decisions-log.md", testLit, ""},
		{"tools/adapterparitygen", "docs/adapter-parity.md", testLit, ""},
		{"tools/toolcountgen", "website/tools/tool-count-manifest.json", testLit, ""},
		{"website/track-gen", "website/docs-src/nav.toml", srcLit, ""},
		{"tests/invariant", "CHANGELOG.md", walk, "release_preflight_test.go"},
		{"tests/invariant", "vscode/package.json", walk, ""},
		{"tests/invariant", "pypi/observer/README.md", walk, ""},
		{"tests/invariant", "PRIVACY.md", name, ""}, // privacy_claims_test.go's table of root docs
		{"tests/invariant", "SECURITY.md", name, ""},
	}
	root := filepath.Join("..", "..", "..")
	public := publictree.In(root)
	for _, r := range rows {
		dir := filepath.Join(root, filepath.FromSlash(r.reader))
		if _, err := os.Stat(dir); err != nil && public {
			continue // a private-only reader
		}
		if r.privateFile != "" && public {
			if _, err := os.Stat(filepath.Join(dir, r.privateFile)); err != nil {
				continue // the reading file is private-only
			}
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("%s: %v", r.reader, err)
		}
		var files []string
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".go") {
				files = append(files, e.Name())
			}
		}
		var found bool
		switch r.how {
		case testLit, srcLit:
			lits, err := treePathLiterals(dir, files, r.how == srcLit)
			if err != nil {
				t.Fatalf("%s: %v", r.reader, err)
			}
			found = readsFile(r.reader, lits, []string{r.file})
		case walk:
			words := map[string]bool{}
			for _, w := range stampWords(r.file) {
				words[w] = true
			}
			walks, named, err := walkFacts(dir, files, words)
			if err != nil {
				t.Fatalf("%s: %v", r.reader, err)
			}
			found = walks && len(named) > 0
		case name:
			words := map[string]bool{}
			for _, w := range nameOnlyWords(r.file) {
				words[w] = true
			}
			_, named, err := walkFacts(dir, files, words)
			if err != nil {
				t.Fatalf("%s: %v", r.reader, err)
			}
			found = len(named) > 0
		}
		if !found {
			t.Errorf("%s: the carry scan (%s) no longer sees it read %s", r.reader, r.how, r.file)
		}
	}
}

// TestStampRulesAreCarryOnly: every carryStampRules pattern is either a
// reader tree, on the unread list, or a file outside every package the
// push rule answers ALL for, never a shared input other than the one
// testdata subtree; the gate's own tooling and the module-wide inputs are
// never on it and answer ALL (carryFrozenRules), alone or beside a stamp.
func TestStampRulesAreCarryOnly(t *testing.T) {
	for _, r := range carryStampRules {
		f := strings.TrimSuffix(r.pattern, "**") + "x"
		if !strings.HasSuffix(r.pattern, "**") {
			f = r.pattern
		}
		if anyRule(fallbackRules, f) && !strings.HasPrefix(f, "testdata/wirecompat/") {
			t.Errorf("%s is a shared input (fallbackRules) other than testdata/wirecompat", r.pattern)
		}
		if len(r.words) == 0 && !r.self {
			t.Errorf("%s has no walk words", r.pattern)
		}
		if r.self && (len(r.words) != 0 || !r.nameOnly) {
			t.Errorf("%s: a self row takes its word from the file and selects by name alone", r.pattern)
		}
	}
	pkgs := map[string]bool{"tools/testrunner": true, "tools/gatedriver": true, "tools/testrunner/carry": true}
	for _, shared := range []string{
		"go.mod", "go.sum", "go.work", "go.work.sum", ".golangci.yml", "tools/testrunner/gate.go",
		"tools/testrunner/carry/carry_test.go", "tools/testrunner/README.md", "tools/gatedriver/main.go",
		"scripts/ci/gate-shard.sh", "scripts/ci/cipkgs/precise.go", "Makefile",
	} {
		if isStamp(shared) {
			t.Errorf("%s is on carryStampRules", shared)
		}
		// Alone and beside a stamp file: a full gate.
		for _, changed := range [][]string{{shared}, {"CHANGELOG.md", shared}} {
			if _, all, _ := classifyPrecise(changed, pkgs, true); !all {
				t.Errorf("%v: carry does not answer ALL", changed)
			}
		}
	}
}

// TestWalkReadersNameOnly: a changed web, web2, webcloud or shared file
// selects every package that names the tree as a whole string literal,
// walk or not; another stamp row's word still needs a walk beside it.
func TestWalkReadersNameOnly(t *testing.T) {
	root := t.TempDir()
	pkgs := []pkgInfo{}
	for rel, src := range map[string]string{
		"a": "package a\nvar d = \"web2\"\n",
		"b": "package b\nvar d = \"npm\"\n",
		"c": "package c\nimport \"os\"\nvar d = \"npm\"\nvar _, _ = os.ReadDir(d)\n",
		"e": "package e\nvar d = \"web2x\"\n",
	} {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel, "x.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, pkgInfo{rel: rel, files: []string{"x.go"}})
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].rel < pkgs[j].rel })
	cases := []struct {
		files []string
		want  []string
	}{
		{[]string{"web2/src/a.tsx"}, []string{"a"}},
		{[]string{"npm/observer/package.json"}, []string{"c"}},
		{[]string{"web2/src/a.tsx", "npm/x/package.json"}, []string{"a", "c"}},
	}
	for _, c := range cases {
		got, err := walkReaders(root, pkgs, c.files)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v %v, want %v", c.files, got, err, c.want)
		}
	}
}

// TestStampWordsRootDocs (D2-15): a root markdown file no other row names
// is its own nameOnly word; a file another row names keeps that row's
// words; an unread root file and a markdown file below the root get none.
func TestStampWordsRootDocs(t *testing.T) {
	cases := []struct {
		file           string
		words, nameOnl []string
	}{
		{"PRIVACY.md", []string{"PRIVACY.md"}, []string{"PRIVACY.md"}},
		{"README.md", []string{"README.md"}, []string{"README.md"}},
		{"CHANGELOG.md", []string{"CHANGELOG.md"}, nil},
		{"PROGRESS.md", []string{"PROGRESS.md"}, nil},
		{"CLAUDE.md", nil, nil},
		{"kickstart-prompt.md", nil, nil},
		{"docs/x.md", []string{"docs"}, nil},
		{"deploy/x.md", nil, nil},
		{"LICENSE", nil, nil},
		{"web/README.md", []string{"web"}, []string{"web"}},
	}
	for _, c := range cases {
		if got := stampWords(c.file); !reflect.DeepEqual(got, c.words) {
			t.Errorf("stampWords(%s) = %v, want %v", c.file, got, c.words)
		}
		if got := nameOnlyWords(c.file); !reflect.DeepEqual(got, c.nameOnl) {
			t.Errorf("nameOnlyWords(%s) = %v, want %v", c.file, got, c.nameOnl)
		}
	}
}
