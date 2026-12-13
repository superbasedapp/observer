package main

import (
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

// The command rows' reads of root files (v1.49.2 lane RELCI round 3, review
// M1). A carried gate selects the Go units through this package and a command
// row only through its when list (scripts/ci/gate-commands.tsv). A changed
// file the carry rule narrows (carryStampRules: CHANGELOG.md, PROGRESS.md
// and, since D2-15, every other root markdown file outside unreadRules) runs
// a command row only when that row's when list matches it. Before D2-15 a
// root README.md answered ALL, so a full gate ran website-accuracy;
// website/tools/accuracy-check.mjs reads README.md (Check B4) and the row did
// not declare it, so after D2-15 a README-only change carried without the
// check.
//
// TestCommandRowsDeclareTheRootFilesTheyRead reads each row's command, the
// Make recipes of the targets it names (prerequisites included) and every
// repository script they run (cmdRuns: a shell script is searched for the
// scripts it runs in turn, a .mjs, .js, .cjs or .py script is read once).
// In those texts it finds every name of a root file the carry rule narrows,
// as a quoted string, a bare word or a one-piece join(ROOT, 'x') call, and
// requires the row's when list to match it. A Go program a row runs (go
// run, go test, a Make target that runs one) is the Go reader scan's
// business (TestStampReadersFindTheKnownReaders, tools/testrunner/units'
// reads check), not this one's.
//
// cmdReadsExempt lists, as "row|file", a root file a row's texts name without
// the row reading it, each with its reason.
var cmdReadsExempt = map[string]string{
	"opsgate|README.md":       "test-ops.sh passes --exclude=README.md to a grep of deploy/saas-ovh/ops; it reads no root file",
	"gate-record|README.md":   "gen-module-stubs.py names the README.md it writes into each generated module directory",
	"drift:plugins|README.md": "assemble-plugins-repo.sh's UNSHIPPED_PATTERNS names plugins/README.md, relative to plugins/",
}

// cmdReadsRoot is the repository root from this package's directory.
var cmdReadsRoot = filepath.Join("..", "..", "..")

var (
	cmdQuoted   = regexp.MustCompile("'([^'\\n]*)'|\"([^\"\\n]*)\"|`([^`\\n]*)`")
	cmdJoin     = regexp.MustCompile(`join\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*((?:,\s*'[^'\n]+'\s*)+)\)`)
	cmdJoinPart = regexp.MustCompile(`'([^'\n]+)'`)
	cmdSplit    = regexp.MustCompile("[\\s;&|()<>\"'`=,:\\[\\]{}]+")
	cmdVarRoot  = regexp.MustCompile(`^"?(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\([^()]*(?:\([^()]*\)[^()]*)*\))"?/`)
	cmdRun      = regexp.MustCompile(`(?m)(?:(?:^|[;&|({]|\bthen|\bdo|\belse)\s*|\b(?:bash|sh|node|python3?|source|exec)\s+(?:-[-A-Za-z0-9=_]*\s+)*|(?:^|\s)\.\s+)((?:"?\$\(dirname "?\$(?:0|\{BASH_SOURCE\[0\]\})"?\)"?/)?"?[A-Za-z0-9_./${}()*"-]*\.(?:sh|bash|mjs|js|cjs|py))(?:["'\s;&|)]|$)`)
	cmdMake     = regexp.MustCompile(`(?:^|[\s;&|(])(?:make|\$\(MAKE\))((?:\s+(?:-[A-Za-z]+(?:\s+\S+)?|[A-Za-z0-9_.-]+))+)`)
	cmdShell    = map[string]bool{".sh": true, ".bash": true}
	cmdData     = map[string]bool{".mjs": true, ".js": true, ".cjs": true, ".py": true}
)

// cmdRow is one row of gate-commands.tsv: its name, when list and command.
type cmdRow struct {
	name    string
	when    []string
	command string
}

// readCmdRows parses gate-commands.tsv's rows (six tab-separated columns;
// tools/testrunner/units validates them, this reads the three it needs).
func readCmdRows(t *testing.T, root string) []cmdRow {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "scripts", "ci", "gate-commands.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []cmdRow
	for _, l := range strings.Split(string(b), "\n") {
		if s := strings.TrimSpace(l); s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 6 {
			t.Fatalf("gate-commands.tsv: %q: want 6 columns, got %d", l, len(f))
		}
		var when []string
		for _, w := range strings.Split(f[2], ",") {
			if w = strings.TrimSpace(w); w != "" {
				when = append(when, w)
			}
		}
		rows = append(rows, cmdRow{strings.TrimSpace(f[0]), when, strings.TrimSpace(f[5])})
	}
	return rows
}

// cmdMakeRules returns, per target of Makefile and Makefile.private, its
// prerequisites and recipe lines.
func cmdMakeRules(root string) map[string][2][]string {
	rules := map[string][2][]string{}
	target := regexp.MustCompile(`^([A-Za-z0-9_.%/ -]+?)\s*::?\s*([^=].*)?$`)
	for _, mf := range []string{"Makefile", "Makefile.private"} {
		b, err := os.ReadFile(filepath.Join(root, mf))
		if err != nil {
			continue
		}
		var cur []string
		for _, l := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			if strings.HasPrefix(l, "\t") {
				for _, c := range cur {
					r := rules[c]
					r[1] = append(r[1], strings.TrimSpace(l))
					rules[c] = r
				}
				continue
			}
			cur = nil
			s := strings.TrimSpace(l)
			if s == "" || strings.HasPrefix(s, "#") || strings.Contains(strings.SplitN(l, ":", 2)[0], "=") {
				continue
			}
			if m := target.FindStringSubmatch(l); m != nil {
				for _, name := range strings.Fields(m[1]) {
					r := rules[name]
					r[0] = append(r[0], strings.Fields(strings.SplitN(m[2], ";", 2)[0])...)
					rules[name] = r
					cur = append(cur, name)
				}
			}
		}
	}
	return rules
}

// cmdTexts returns a row's texts: its command, the recipes of the Make
// targets it names, and the repository scripts they run (cmdRuns), keyed by
// where each came from. A shell script's own text is searched for the
// scripts it runs in turn; a .mjs, .js, .cjs or .py script is read once.
func cmdTexts(root, command string, rules map[string][2][]string) map[string]string {
	texts := map[string]string{"(command)": command}
	type item struct{ text, dir string }
	queue := []item{{command, ""}}
	seenTarget := map[string]bool{}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		for _, m := range cmdMake.FindAllStringSubmatch(it.text, -1) {
			for _, f := range strings.Fields(m[1]) {
				if strings.HasPrefix(f, "-") || seenTarget[f] {
					continue
				}
				seenTarget[f] = true
				r, ok := rules[f]
				if !ok {
					continue
				}
				rec := strings.Join(r[1], "\n")
				texts["make "+f] = rec
				queue = append(queue, item{rec, ""}, item{"make " + strings.Join(r[0], " "), ""})
			}
		}
		for _, run := range cmdRuns(it.text) {
			for _, rel := range cmdResolve(root, it.dir, run) {
				if _, seen := texts[rel]; seen {
					continue
				}
				b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
				if err != nil {
					continue
				}
				texts[rel] = string(b)
				if cmdShell[path.Ext(rel)] {
					queue = append(queue, item{string(b), path.Dir(rel)})
				}
			}
		}
	}
	return texts
}

// cmdRuns returns the script paths a text runs: a word with a script
// extension right after bash, sh, node, python, python3, source, exec or
// ".", options between them skipped, or in command position (at the start
// of a line or after ;, &&, ||, |, (, {, then, do or else).
func cmdRuns(text string) []string {
	var out []string
	for _, m := range cmdRun.FindAllStringSubmatch(text, -1) {
		out = append(out, strings.Trim(m[1], `"'`))
	}
	return out
}

// cmdResolve returns the repository files a script word names: from the
// root, or from the running script's directory (a $(dirname "$0")/x.sh or a
// bare sibling), a leading $VAR/, $(...)/ or ./ removed and a glob
// expanded.
func cmdResolve(root, dir, word string) []string {
	word = strings.TrimPrefix(cmdVarRoot.ReplaceAllString(word, ""), "./")
	if word == "" || strings.ContainsAny(word, "$`") {
		return nil
	}
	var out []string
	for _, base := range []string{"", dir} {
		rel := path.Clean(path.Join(base, word))
		if strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
			continue
		}
		matches := []string{rel}
		if strings.ContainsAny(rel, "*?[") {
			ms, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(rel)))
			matches = matches[:0]
			for _, m := range ms {
				r, _ := filepath.Rel(root, m)
				matches = append(matches, filepath.ToSlash(r))
			}
		}
		for _, m := range matches {
			if fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(m))); err == nil && fi.Mode().IsRegular() {
				out = append(out, m)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return out
}

// cmdRootFiles returns the root files a text names that the carry rule
// narrows (isStamp): a quoted string, a bare word or a one-piece
// join(X, 'name') call, a leading $VAR/, $(...)/ or ./ removed.
func cmdRootFiles(root, text string) []string {
	var cands []string
	for _, m := range cmdQuoted.FindAllStringSubmatch(text, -1) {
		cands = append(cands, m[1]+m[2]+m[3])
	}
	for _, m := range cmdJoin.FindAllStringSubmatch(text, -1) {
		var parts []string
		for _, p := range cmdJoinPart.FindAllStringSubmatch(m[1], -1) {
			parts = append(parts, p[1])
		}
		cands = append(cands, strings.Join(parts, "/"))
	}
	cands = append(cands, cmdSplit.Split(text, -1)...)
	seen := map[string]bool{}
	var out []string
	for _, c := range cands {
		c = strings.TrimPrefix(cmdVarRoot.ReplaceAllString(strings.TrimSpace(c), ""), "./")
		if c == "" || seen[c] || strings.Contains(c, "/") || !isStamp(c) {
			continue
		}
		seen[c] = true
		if fi, err := os.Stat(filepath.Join(root, c)); err == nil && fi.Mode().IsRegular() {
			out = append(out, c)
		}
	}
	return out
}

// whenCovers reports whether a when list matches a changed file the way
// tools/testrunner/units.Triggered does for the entries a non-Go read can
// rely on: *.ext a suffix, dir/ a prefix, a go: entry its package's
// directory (go:./dir/... below it), anything else an exact path.
func whenCovers(when []string, file string) bool {
	for _, w := range when {
		switch {
		case w == "*":
			return true
		case strings.HasPrefix(w, "go:"):
			p := strings.TrimPrefix(strings.TrimPrefix(w, "go:"), "./")
			if rest, ok := strings.CutSuffix(p, "..."); ok {
				if rest == "" || strings.HasPrefix(file, rest) {
					return true
				}
			} else if path.Dir(file) == strings.TrimSuffix(p, "/") {
				return true
			}
		case strings.HasPrefix(w, "*"):
			if strings.HasSuffix(file, w[1:]) {
				return true
			}
		case strings.HasSuffix(w, "/"):
			if strings.HasPrefix(file, w) {
				return true
			}
		case w == file:
			return true
		}
	}
	return false
}

func TestCommandRowsDeclareTheRootFilesTheyRead(t *testing.T) {
	root := cmdReadsRoot
	rules := cmdMakeRules(root)
	used := map[string]bool{}
	for _, row := range readCmdRows(t, root) {
		texts := cmdTexts(root, row.command, rules)
		var from []string
		for k := range texts {
			from = append(from, k)
		}
		sort.Strings(from)
		reported := map[string]bool{}
		for _, k := range from {
			for _, f := range cmdRootFiles(root, texts[k]) {
				key := row.name + "|" + f
				if cmdReadsExempt[key] != "" {
					used[key] = true
					continue
				}
				if reported[f] || whenCovers(row.when, f) {
					continue
				}
				reported[f] = true
				t.Errorf("%s: %s names the root file %s, which a carried gate narrows, and the row's when list does not match it: add %s to the row in scripts/ci/gate-commands.tsv (or to cmdReadsExempt with the reason it is not read)", row.name, k, f, f)
			}
		}
	}
	if publictree.In(root) {
		return // a private-only script's exemption has nothing to name here
	}
	for key := range cmdReadsExempt {
		if !used[key] {
			t.Errorf("cmdReadsExempt %s: no longer named, remove it", key)
		}
	}
}

// TestWebsiteAccuracyRowDeclaresWhatTheCheckReads pins what review M1 found
// directly: every file accuracy-check.mjs reads from the repository root
// (the Check B4 lists EXTERNAL_ADAPTER_COUNT_FILES and
// EXTERNAL_ADAPTER_COUNT_PACKAGE_JSONS, and every join(ROOT, ...) path) is
// matched by the website-accuracy row's when list. The check lives under
// website/, a private-only tree, so the public tree skips it.
func TestWebsiteAccuracyRowDeclaresWhatTheCheckReads(t *testing.T) {
	root := cmdReadsRoot
	b, err := os.ReadFile(filepath.Join(root, "website", "tools", "accuracy-check.mjs"))
	if err != nil {
		if publictree.In(root) {
			t.Skip("website/ is private-only")
		}
		t.Fatal(err)
	}
	reads := accuracyCheckRootReads(string(b))
	for _, list := range []string{"EXTERNAL_ADAPTER_COUNT_FILES", "EXTERNAL_ADAPTER_COUNT_PACKAGE_JSONS"} {
		if len(reads[list]) == 0 {
			t.Errorf("accuracy-check.mjs: no %s array found; this test reads it by that name", list)
		}
	}
	if len(reads["join(ROOT)"]) == 0 {
		t.Errorf("accuracy-check.mjs: no join(ROOT, ...) read found")
	}
	var when []string
	for _, row := range readCmdRows(t, root) {
		if row.name == "website-accuracy" {
			when = row.when
		}
	}
	if when == nil {
		t.Fatal("gate-commands.tsv: no website-accuracy row")
	}
	for from, files := range reads {
		for _, f := range files {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(f))); err != nil {
				t.Errorf("accuracy-check.mjs %s names %s, which does not exist", from, f)
			}
			if !whenCovers(when, f) {
				t.Errorf("accuracy-check.mjs %s reads %s and the website-accuracy row's when list does not match it", from, f)
			}
		}
	}
}

// accuracyCheckRootReads returns, per source, the root-relative files
// accuracy-check.mjs reads: the two Check B4 arrays by name, and the
// join(ROOT, ...) calls.
func accuracyCheckRootReads(src string) map[string][]string {
	out := map[string][]string{}
	for _, name := range []string{"EXTERNAL_ADAPTER_COUNT_FILES", "EXTERNAL_ADAPTER_COUNT_PACKAGE_JSONS"} {
		m := regexp.MustCompile(`const\s+` + name + `\s*=\s*\[([^\]]*)\]`).FindStringSubmatch(src)
		if m == nil {
			continue
		}
		for _, q := range cmdJoinPart.FindAllStringSubmatch(m[1], -1) {
			out[name] = append(out[name], q[1])
		}
	}
	for _, m := range regexp.MustCompile(`join\(\s*ROOT\s*((?:,\s*'[^'\n]+'\s*)+)\)`).FindAllStringSubmatch(src, -1) {
		var parts []string
		for _, p := range cmdJoinPart.FindAllStringSubmatch(m[1], -1) {
			parts = append(parts, p[1])
		}
		out["join(ROOT)"] = append(out["join(ROOT)"], strings.Join(parts, "/"))
	}
	return out
}

// TestCommandReadScanFindsRootNames drives the scan over a fixture: a row
// whose command runs a shell script that runs a node script naming
// README.md, quoted and through join(ROOT, 'README.md'), and a sibling
// script by $(dirname "$0"); and a row that only names a script in an echo.
func TestCommandReadScanFindsRootNames(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "# x\n")
	write("PRIVACY.md", "# x\n")
	write("LICENSE", "x\n")
	write("CLAUDE.md", "# x\n")
	write("scripts/a.sh", "#!/bin/sh\nset -e\nnode tools/check.mjs --strict\n\"$(dirname \"$0\")/b.sh\"\n")
	write("scripts/b.sh", "#!/bin/sh\ncat \"$ROOT/PRIVACY.md\" LICENSE CLAUDE.md\n")
	write("tools/check.mjs", "const f = ['README.md'];\nreadFileSync(join(ROOT, 'README.md'));\n")
	write("scripts/c.sh", "#!/bin/sh\necho see scripts/a.sh\n")
	cases := []struct {
		command string
		want    []string
	}{
		{"bash scripts/a.sh", []string{"PRIVACY.md", "README.md"}},
		{"bash scripts/c.sh", nil},
		{"cat README.md", []string{"README.md"}},
	}
	for _, c := range cases {
		texts := cmdTexts(root, c.command, nil)
		got := map[string]bool{}
		for _, text := range texts {
			for _, f := range cmdRootFiles(root, text) {
				got[f] = true
			}
		}
		if g := keys(got); !reflect.DeepEqual(sortedOrNil(g), c.want) {
			t.Errorf("%s: root names %v, want %v (texts %v)", c.command, g, c.want, keys(boolKeys(texts)))
		}
	}
	for _, c := range []struct {
		when []string
		file string
		want bool
	}{
		{[]string{"website/", "CHANGELOG.md"}, "README.md", false},
		{[]string{"README.md"}, "README.md", true},
		{[]string{"*.md"}, "README.md", true},
		{[]string{"go:./..."}, "README.md", true},
		{[]string{"go:./tools/x"}, "README.md", false},
		{[]string{"docs/"}, "docs/distribution/README-body.md", true},
	} {
		if got := whenCovers(c.when, c.file); got != c.want {
			t.Errorf("whenCovers(%v, %s) = %v, want %v", c.when, c.file, got, c.want)
		}
	}
}

func sortedOrNil(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	sort.Strings(s)
	return s
}

func boolKeys(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}
