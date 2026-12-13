package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// precise.go is `cipkgs affected --precise`: the affected set for a local
// gate rerun (tools/testrunner), narrower than the push rule in two places
// where the push rule is deliberately coarse. ci.yml never passes
// --precise, so what CI tests is unchanged.
//
//  1. A change that cannot leave its package. A _test.go file is compiled
//     into its own package's test binary only (no package can import
//     another's test files), and an embedded dashboard bundle
//     (webapp/dist) is data of the package that embeds it. The push rule
//     treats both like any package file and adds every package that
//     imports the package (a cmd/observer test edit is harmless there, an
//     internal/store test edit selects several hundred packages). Here
//     such a file selects its own package, plus the packages whose test
//     files name the file or a directory above it by path (fileReaders).
//  2. A file outside every package in a tree Go tests read only by path
//     (readerTreeRules: the web sources, docs and the SDKs). The push rule answers
//     ALL because a test may read it. Here the readers are found the way
//     pathReaders finds the readers of a migrations directory: the
//     packages whose test files hold a path literal naming the file or a
//     directory above it. tests/invariant, which walks the tree, is always
//     selected (alwaysRun).
//
// What the scan cannot see is a test that reaches a file with no literal
// naming it or a directory above it (a walk from a computed root).
// tests/invariant is the package that does that by design and always runs;
// the full gate (--full, and every push in CI) remains the backstop.
//
// A carried gate record (`affected --carry`, review round 1 finding 3) has
// no such backstop: the units its selection leaves out are believed from
// the base's full gate. So the carry rule (carryRules) is the precise rule
// with every doubt resolved toward more testing:
//
//   - a shared input (fallbackRules, carryFrozenRules: go.mod, go.sum,
//     go.work, .golangci.yml, scripts/ci, tools/testrunner,
//     tools/gatedriver) answers ALL, and so does any file outside every
//     package that no row classifies. A file of the web, web2, webcloud or
//     shared tree answered ALL until 2026-12-04; it is now a nameOnly
//     carryStampRules row (below): its readers, plus every package naming
//     the tree as a bare literal, walk or not;
//   - a release-stamp or documentation file outside every package
//     (carryStampRules, v1.48.2: CHANGELOG.md, PROGRESS.md, docs/**,
//     website/**, npm/**, pypi/**, plugins/**, charts/**,
//     vscode/package.json, browser-extension/manifest.json,
//     harness-gateway's package files, testdata/wirecompat/**, the
//     shipped-migrations record) selects its readers, never ALL: every
//     release commit stamps such files, and ALL made every release a full
//     gate. Its readers are found in every Go file of a package, tests or
//     not (a tool's main reads its docs by path), and, to fail safe for a
//     reader that walks a directory or globs from a computed root, every
//     package that both calls a walk (walkCalls: filepath.Walk/WalkDir/
//     Glob, os.ReadDir, os.DirFS, ...) and names the row's walk word in a
//     whole string literal (walkReaders). A stamp file that lies in a
//     package directory but is no input of it (charts/observer-org's
//     values.yaml is embedded and stays a package file; a README beside
//     it is not, stampNonInputs) is treated as outside every package.
//     The command rows that read these trees by path have them in their
//     when lists (gate-commands.tsv: copylint, drift, drift:plugins, the
//     docs and website rows). The unread list (unreadRules) still
//     affects nothing, unless the file is also a stamp file, which is
//     scanned rather than ignored;
//   - a file of a scanned reader tree
//     (scannedCarryTreeRules: sdk, L-460) outside every main-module
//     package: it selects only its path readers, as in --precise, and
//     nothing when no test names it. Its Go readers are test files that
//     name an sdk/ path in a literal (TestFileReadersFindTheKnownReaders
//     pins them), and every gate command row that reads sdk/ (the sdk:*
//     rows of gate-commands.tsv) has it in its when list, so the SDK's own
//     suites still run on an SDK-only change. sdk/go is its own Go module,
//     not a package of this one: the sdk:go row tests it;
//   - an embedded dashboard bundle (webapp/dist) is an ordinary package
//     file: it seeds the package that embeds it and everything importing
//     that package, not a leaf;
//   - every changed file, Go or not, has its path readers selected
//     (fileReaders), not only a migrations directory (pathReaders): a test
//     of another package may read a data file of this one by path.
//
// tools/testrunner applies the same fail-safe to the leaf rule (narrow.go
// changedPackages). The gate's command rows are matched by their declared
// reads, go:<pattern> entries resolved (gate-commands.tsv, goreads), which
// replaced the blanket "any Go change runs every row" rule in carry mode.

// leafRules: changed files inside a package whose effect stays in that
// package (see 1 above). Patterns as fallbackRules.
var leafRules = []string{
	"**/*_test.go",
	"**/webapp/dist/**",
}

// leafReaderRules: the leafRules files other packages' tests may read from
// disk, so their path readers are selected too. A _test.go file is not on
// it: tests that read test sources walk the tree (tests/invariant,
// tools/testrunner/srcarchive) and assert on the tree's shape, not on one
// test's body.
var leafReaderRules = []string{
	"**/webapp/dist/**",
}

// readerTreeRules: trees outside every package that Go tests read only by
// path (see 2 above). A changed file under one selects its path readers
// instead of everything.
var readerTreeRules = []string{
	"shared/**",
	"web/**",
	"web2/**",
	"webcloud/**",
	"docs/**",
	"sdk/**",
}

// scannedCarryTreeRules: the reader trees whose files a carried gate trusts
// to the path-literal scan instead of answering ALL (L-460, 2026-12-03):
// sdk/, the SDK packages (TypeScript, Python, Java, the widget, the Go
// module sdk/go and the shared contract fixtures in sdk/contract). A file of
// a main-module package under one is still a package file (the carry rules
// decide packages first). Every entry must also be on readerTreeRules.
var scannedCarryTreeRules = []string{
	"sdk/**",
}

// changeSet is what classifyPrecise makes of a diff.
type changeSet struct {
	// dirs: packages whose change reaches the packages that import them.
	dirs map[string]bool
	// leaf: packages whose change stays in the package.
	leaf map[string]bool
	// read: changed files whose path readers are selected.
	read []string
	// stamp: changed release-stamp and documentation files outside every
	// package (carryStampRules) whose readers in any Go file of a package,
	// and whose walk readers, are selected (carry only).
	stamp []string
}

// preciseRule is one row of preciseRules: the first row whose match
// accepts a changed file decides it.
type preciseRule struct {
	name  string
	match func(c, pkg string) bool
	apply func(cs *changeSet, c, pkg string) (all bool)
}

// preciseRules classify one changed file, in order. pkg is the package
// directory holding the file ("" when it is in none).
var preciseRules = []preciseRule{
	{
		"a shared input: test everything",
		func(c, _ string) bool { return anyRule(fallbackRules, c) },
		func(*changeSet, string, string) bool { return true },
	},
	{
		"a path no Go test reads: nothing",
		func(c, _ string) bool { return anyRule(unreadRules, c) },
		func(*changeSet, string, string) bool { return false },
	},
	{
		"a file that cannot leave its package: the package, and its path readers when tests may read it from disk",
		func(c, pkg string) bool { return pkg != "" && anyRule(leafRules, c) },
		func(cs *changeSet, c, pkg string) bool {
			cs.leaf[pkg] = true
			if anyRule(leafReaderRules, c) {
				cs.read = append(cs.read, c)
			}
			return false
		},
	},
	{
		"any other file of a package: the package and everything that imports it",
		func(_, pkg string) bool { return pkg != "" },
		func(cs *changeSet, _, pkg string) bool {
			cs.dirs[pkg] = true
			return false
		},
	},
	{
		"a file of a tree tests read only by path: its path readers",
		func(c, _ string) bool { return anyRule(readerTreeRules, c) },
		func(cs *changeSet, c, _ string) bool {
			cs.read = append(cs.read, c)
			return false
		},
	},
	{
		"a file outside every package that a test may read: test everything",
		func(string, string) bool { return true },
		func(*changeSet, string, string) bool { return true },
	},
}

// owningPkg returns the package directory holding the file c ("" when no
// directory above it is a package).
func owningPkg(c string, pkgDirs map[string]bool) string {
	d := path.Dir(c)
	for {
		if pkgDirs[d] {
			return d
		}
		if d == "." || d == "/" {
			return ""
		}
		d = path.Dir(d)
	}
}

// carryStampRules: the files outside every package a release commit stamps
// or a documentation edit touches (v1.48.2, 2026-12-03): the changelog and
// progress log, docs, the website, the npm, PyPI, plugin, VS Code, browser
// extension and harness-gateway manifests, the Helm charts, the recorded
// wire-compat envelopes and the shipped-migrations ledger. Tests read them
// only by path, so a carried gate trusts them to the reader scan instead of
// answering ALL: such a file selects the packages whose Go files (tests and
// the code they drive) name it or a directory above it (fileReaders with
// src), plus every package that walks its root by a bare name
// (walkReaders: a directory walk or glob next to a literal of one of
// words). Before this table every release commit answered ALL (v1.48.1:
// browser-extension/manifest.json), so no release could carry.
//
// testdata/wirecompat is the one row under a fallbackRules pattern
// (testdata/**): carryRules exempts it from that row. The rest of testdata/
// stays a shared input.
var carryStampRules = []stampRule{
	{"CHANGELOG.md", []string{"CHANGELOG.md"}, false, false},
	{"PROGRESS.md", []string{"PROGRESS.md"}, false, false},
	{"docs/**", []string{"docs"}, false, false},
	{"website/**", []string{"website"}, false, false},
	{"npm/**", []string{"npm"}, false, false},
	{"pypi/**", []string{"pypi"}, false, false},
	{"plugins/**", []string{"plugins"}, false, false},
	{"vscode/package.json", []string{"vscode"}, false, false},
	{"browser-extension/manifest.json", []string{"browser-extension"}, false, false},
	{"charts/**", []string{"charts"}, false, false},
	{"harness-gateway/package.json", []string{"harness-gateway"}, false, false},
	{"harness-gateway/package-lock.json", []string{"harness-gateway"}, false, false},
	{"testdata/wirecompat/**", []string{"wirecompat"}, false, false},
	{"tests/invariant/testdata/shipped-migrations.json", []string{"shipped-migrations.json"}, false, false},
	// The web, web2, webcloud and shared trees (v1.49 gate speed,
	// 2026-12-04): a carried gate answered ALL for them, so every change
	// that touched a dashboard source was a full gate. Their readers are
	// the packages naming a file of them (or a directory above one) in any
	// Go file, and, with nameOnly, every package holding the bare tree
	// name as a whole string literal, with or without a walk: wider than
	// the other rows, since a dashboard tree is the input most often
	// reached from a computed root. The trees' own suites are the web:*
	// command rows, which declare them (gate-commands.tsv), and an
	// embedded bundle (webapp/dist) stays a package file. It narrows the
	// package count much more than the time: the slowest packages name
	// these words and walk, so the walk rule selects them anyway (v1.49.0
	// round 3 measured 30 to 40 packages by the word, of 1,297). A
	// path-shaped-literal-only rule was declined as unsound: a bare tree
	// word in a table can be a directory joined to a root later.
	{"web/**", []string{"web"}, true, false},
	{"web2/**", []string{"web2"}, true, false},
	{"webcloud/**", []string{"webcloud"}, true, false},
	{"shared/**", []string{"shared"}, true, false},
	// A markdown file at the repository root (v1.49.2, D2-15): PRIVACY.md,
	// SECURITY.md, README.md and the like answered ALL, so a one-line
	// policy edit was a full gate. Their readers name them by their own
	// name: tests/invariant's privacy-claims check lists "PRIVACY.md" and
	// "SECURITY.md" in a table joined to the root later, which a path
	// literal cannot see. So the word is the file's own base name (self)
	// and naming it selects a package with no walk (nameOnly); "*.md"
	// matches the root only (matchRule splits on "/"). It covers only a
	// file no other row names (CHANGELOG.md and PROGRESS.md keep their
	// rows) and that unreadRules does not list (CLAUDE.md, AGENTS.md and
	// the spec stay unread: nothing). A root file of another kind
	// (LICENSE, a Dockerfile, package.json) still answers ALL.
	{"*.md", nil, true, true},
}

// stampRule is one row of carryStampRules: the files it covers, the bare
// literals that name its root to a directory walk (walkReaders), whether
// naming one selects a package without a walk (nameOnly), and whether the
// word is instead the changed file's own base name (self: a row for files
// no other row names and unreadRules does not list).
type stampRule struct {
	pattern  string
	words    []string
	nameOnly bool
	self     bool
}

// stampMatches returns the carryStampRules rows matching c, a self row's
// words resolved to c's base name. A self row applies only when no other
// row matches c and unreadRules does not list it.
func stampMatches(c string) []stampRule {
	var res, self []stampRule
	for _, r := range carryStampRules {
		if !matchRule(r.pattern, c) {
			continue
		}
		if r.self {
			self = append(self, stampRule{r.pattern, []string{path.Base(c)}, r.nameOnly, true})
			continue
		}
		res = append(res, r)
	}
	if len(res) == 0 && !anyRule(unreadRules, c) {
		res = self
	}
	return res
}

// stampWords returns the walk words of the carryStampRules rows matching c
// (nil when none does).
func stampWords(c string) []string {
	var res []string
	for _, r := range stampMatches(c) {
		res = append(res, r.words...)
	}
	return res
}

// nameOnlyWords returns the words of the nameOnly carryStampRules rows
// matching c: naming one selects a package with no walk.
func nameOnlyWords(c string) []string {
	var res []string
	for _, r := range stampMatches(c) {
		if r.nameOnly {
			res = append(res, r.words...)
		}
	}
	return res
}

func isStamp(c string) bool { return stampWords(c) != nil }

// carryRules classify one changed file for `affected --carry`, in order:
// preciseRules made fail-safe (see the comment at the top). Every file a
// row does not send to ALL or to nothing also has its path readers
// selected (classifyPrecise); a release-stamp or documentation file
// (carryStampRules) outside every package also has its readers among the
// packages' non-test files and its walk readers selected.
var carryRules = []preciseRule{
	{
		"a shared input: test everything",
		func(c, _ string) bool { return anyRule(fallbackRules, c) && !isStamp(c) },
		func(*changeSet, string, string) bool { return true },
	},
	{
		"carry: the gate's own tooling or a module-wide input (carryFrozenRules): test everything",
		func(c, _ string) bool { return anyRule(carryFrozenRules, c) },
		func(*changeSet, string, string) bool { return true },
	},
	{
		"carry: a release-stamp or documentation file outside every package (carryStampRules), the unread list's included: its path and walk readers",
		func(c, pkg string) bool { return pkg == "" && isStamp(c) },
		func(*changeSet, string, string) bool { return false },
	},
	preciseRules[1], // a path no Go test reads: nothing
	{
		"carry: a file of a tree tests read only by path (web, web2, webcloud, shared): a full gate",
		func(c, _ string) bool {
			return anyRule(readerTreeRules, c) && !anyRule(scannedCarryTreeRules, c) && !isStamp(c)
		},
		func(*changeSet, string, string) bool { return true },
	},
	{
		"carry: a test file: its package (and its path readers)",
		func(c, pkg string) bool { return pkg != "" && strings.HasSuffix(c, "_test.go") },
		func(cs *changeSet, _, pkg string) bool {
			cs.leaf[pkg] = true
			return false
		},
	},
	{
		"carry: any other file of a package, an embedded bundle included: the package and everything that imports it (and its path readers)",
		func(_, pkg string) bool { return pkg != "" },
		func(cs *changeSet, _, pkg string) bool {
			cs.dirs[pkg] = true
			return false
		},
	},
	{
		"carry: a file of a scanned reader tree (sdk) outside every package: its path readers",
		func(c, _ string) bool { return anyRule(scannedCarryTreeRules, c) },
		func(*changeSet, string, string) bool { return false },
	},
	{
		"carry: a file outside every package that a test may read: test everything",
		func(string, string) bool { return true },
		func(*changeSet, string, string) bool { return true },
	},
}

// carryFrozenRules: inputs a carried gate never narrows, beside
// fallbackRules (which already holds go.mod, go.sum and scripts/ci): the
// workspace file, the lint configuration every lint shard reads, and the
// gate's own runner and driver, which decide what a carried gate runs and
// how its ledger is read. A change to one is a full gate however small.
var carryFrozenRules = []string{
	"go.work",
	"go.work.sum",
	".golangci.yml",
	"tools/testrunner/**",
	"tools/gatedriver/**",
}

// carryReadRow reports whether the changed file a carryRules row decided
// has its path readers selected (cs.read): every row but ALL, the stamp
// row and the unread row. A stamp file (carryStampRules), in a package or
// not, goes to cs.stamp instead, the wider scan (classifyPrecise).
func carryReadRow(i int) bool { return i > 3 }

// classifyPrecise is classify for --precise (preciseRules) and, with carry,
// for --carry (carryRules, which also hands every changed file it does not
// send to ALL or to nothing to fileReaders): the rules over every changed
// file. all is true when the run must test everything.
func classifyPrecise(changed []string, pkgDirs map[string]bool, carry bool) (cs changeSet, all bool, why string) {
	if carry {
		return classifyCarry(changed, pkgDirs, nil)
	}
	return classifyRules(changed, pkgDirs, nil, false)
}

// classifyCarry is classifyPrecise for --carry, given the changed files that
// sit in a package directory without being an input of the package
// (stampNonInputs): those are classified as files outside every package.
func classifyCarry(changed []string, pkgDirs, nonInputs map[string]bool) (changeSet, bool, string) {
	return classifyRules(changed, pkgDirs, nonInputs, true)
}

// stampNonInputs returns the changed release-stamp and documentation files
// (carryStampRules) that lie in a package directory but are not an input of
// that package: not a Go file and not embedded by the package or its tests
// (pkgInfo.embeds). docs/ is a Go package that embeds eight runbooks; an
// edit to any other doc there is no change of the package (nothing compiles
// it in), only of what its path readers read. A file the package embeds
// (docs/teams-operations.md, charts/observer-org/Chart.yaml) stays a
// package file: its importers are affected.
func stampNonInputs(changed []string, pkgs []pkgInfo, pkgDirs map[string]bool) map[string]bool {
	byRel := map[string]pkgInfo{}
	for _, p := range pkgs {
		byRel[p.rel] = p
	}
	res := map[string]bool{}
	for _, c := range changed {
		pkg := owningPkg(c, pkgDirs)
		p, ok := byRel[pkg]
		if pkg == "" || !ok || !isStamp(c) || p.embedsAll || strings.HasSuffix(c, ".go") {
			continue
		}
		embedded := false
		for _, e := range p.embeds {
			if e == c {
				embedded = true
				break
			}
		}
		if !embedded {
			res[c] = true
		}
	}
	return res
}

// classifyRules walks the rules (carryRules with carry, else preciseRules)
// over every changed file; a file in nonInputs is classified as outside
// every package.
func classifyRules(changed []string, pkgDirs, nonInputs map[string]bool, carry bool) (cs changeSet, all bool, why string) {
	cs = changeSet{dirs: map[string]bool{}, leaf: map[string]bool{}}
	rules := preciseRules
	if carry {
		rules = carryRules
	}
	for _, c := range changed {
		pkg := owningPkg(c, pkgDirs)
		if nonInputs[c] {
			pkg = ""
		}
		for i, r := range rules {
			if !r.match(c, pkg) {
				continue
			}
			if r.apply(&cs, c, pkg) {
				return changeSet{}, true, r.name + ": " + c
			}
			if carry && carryReadRow(i) {
				cs.read = append(cs.read, c)
			}
			if carry && isStamp(c) {
				cs.stamp = append(cs.stamp, c)
			}
			break
		}
	}
	return cs, false, ""
}

// fileReaders returns the module-relative directories of the packages
// whose _test.go files (and, with src, whose other Go files too: a
// generator whose tests drive it over the real tree names its inputs in its
// own code) name one of the changed files, or a directory above one, in a
// path literal (treePathLiterals, readsFile). It parses nothing when files
// is empty.
func fileReaders(root string, pkgs []pkgInfo, files []string, src bool) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	var res []string
	for _, p := range pkgs {
		lits, err := treePathLiterals(filepath.Join(root, filepath.FromSlash(p.rel)), p.files, src)
		if err != nil {
			return nil, err
		}
		if readsFile(p.rel, lits, files) {
			res = append(res, p.rel)
		}
	}
	sort.Strings(res)
	if len(res) > 0 {
		what := "test files"
		if src {
			what = "Go files"
		}
		fmt.Fprintf(os.Stderr, "cipkgs: %d package(s) whose %s name a changed file by path: %s\n", len(res), what, strings.Join(res, " "))
	}
	return res, nil
}

// walkReaders returns the module-relative directories of the packages that
// may reach one of the changed release-stamp or documentation files
// (carryStampRules) by walking its root from a computed directory: one of
// the package's Go files calls a directory walk or glob (walkCalls) and one
// of its Go files holds a string literal equal to one of the file's walk
// words, whole ("npm", "plugins", "wirecompat"). A literal inside a Join
// call or with a slash is fileReaders' already; this catches a table of
// bare root names walked under a root found at run time (scripts/copylint's
// retiredScanDirs shape). It errs toward selecting: "npm" is also a package
// ecosystem name, and a package that only mentions one next to an unrelated
// walk is selected too. It parses nothing when files is empty.
func walkReaders(root string, pkgs []pkgInfo, files []string) ([]string, error) {
	words := map[string]bool{}
	nameOnly := map[string]bool{}
	for _, f := range files {
		for _, w := range stampWords(f) {
			words[w] = true
		}
		for _, w := range nameOnlyWords(f) {
			nameOnly[w] = true
		}
	}
	if len(words) == 0 {
		return nil, nil
	}
	var res []string
	for _, p := range pkgs {
		walks, named, err := walkFacts(filepath.Join(root, filepath.FromSlash(p.rel)), p.files, words)
		if err != nil {
			return nil, err
		}
		if (walks && len(named) > 0) || anyKey(named, nameOnly) {
			res = append(res, p.rel)
		}
	}
	sort.Strings(res)
	if len(res) > 0 {
		fmt.Fprintf(os.Stderr, "cipkgs: %d package(s) may walk a changed file's root: %s\n", len(res), strings.Join(res, " "))
	}
	return res, nil
}

// walkCalls are the selector names of the calls that find files by walking
// a directory or matching a glob: filepath.Walk/WalkDir, fs.WalkDir,
// filepath.Glob/fs.Glob, os.ReadDir/fs.ReadDir and os.DirFS.
var walkCalls = map[string]bool{"Walk": true, "WalkDir": true, "Glob": true, "ReadDir": true, "DirFS": true}

// anyKey reports whether a and b share a key.
func anyKey(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

// walkFacts reports whether the package's Go files (tests included) call a
// walkCalls function, and which of words they hold as a whole string
// literal.
func walkFacts(dir string, files []string, words map[string]bool) (walks bool, named map[string]bool, err error) {
	named = map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		f, perr := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if perr != nil {
			continue // as treePathLiterals
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && walkCalls[sel.Sel.Name] {
					walks = true
				}
			case *ast.BasicLit:
				if w := strings.Trim(x.Value, "`\""); x.Kind == token.STRING && words[w] {
					named[w] = true
				}
			}
			return true
		})
	}
	return walks, named, nil
}

// treePathLiterals returns the path candidates in the package's _test.go
// files (with src, in every Go file) for readsFile: every string literal
// that holds a slash, and every run of string literal arguments of a Join
// call joined with "/" (a single literal argument too: filepath.Join(root,
// "web", name) names "web"). A bare word outside a Join call is not a path
// candidate: "web" and "docs" are also surface and tab names.
func treePathLiterals(dir string, files []string, src bool) ([]string, error) {
	fset := token.NewFileSet()
	var res []string
	for _, name := range files {
		if !src && !strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			// As testPathLiterals: the package's own compile failure is
			// what the run reports.
			continue
		}
		res = append(res, fileTreeLiterals(f)...)
	}
	return res, nil
}

func fileTreeLiterals(f *ast.File) []string {
	var res []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if v := strings.Trim(x.Value, "`\""); strings.Contains(v, "/") {
					res = append(res, v)
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Join" {
				return true
			}
			var run []string
			flush := func() {
				if len(run) > 0 {
					res = append(res, strings.Join(run, "/"))
				}
				run = nil
			}
			for _, a := range x.Args {
				if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					run = append(run, strings.Trim(lit.Value, "`\""))
					continue
				}
				flush()
			}
			flush()
		}
		return true
	})
	return res
}

// readsFile reports whether one of the literals, read from package pkgRel,
// names one of the files or a directory above one. A literal is resolved
// like readsAny resolves it: relative to the package directory and, when
// it does not climb, relative to the module root; a glob segment ends the
// path. A literal that resolves to the module root names every file.
func readsFile(pkgRel string, lits, files []string) bool {
	for _, l := range lits {
		l = filepath.ToSlash(l)
		if l == "" || strings.ContainsAny(l, " \t\n") || path.IsAbs(l) {
			continue
		}
		segs := strings.Split(l, "/")
		for i, sg := range segs {
			if strings.ContainsAny(sg, "*?[") {
				segs = segs[:i]
				break
			}
		}
		l = strings.Join(segs, "/")
		if l == "" {
			continue
		}
		cands := []string{path.Join(pkgRel, l)}
		if c := path.Clean(l); !strings.HasPrefix(l, "..") && c != "." {
			// "." from the module root would name every file; from the
			// package directory (above) it names the package's own.
			cands = append(cands, c)
		}
		for _, c := range cands {
			if strings.HasPrefix(c, "..") {
				continue // climbs out of the module
			}
			for _, f := range files {
				if c == "." || c == f || strings.HasPrefix(f, c+"/") {
					return true
				}
			}
		}
	}
	return false
}
