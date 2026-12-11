package secassess

import (
	"fmt"
	"strings"
	"testing"
)

// reviewFixtureTree is a project the way a real repository looks: a few hundred small
// support files (empty-ish YAML fixtures, SQL migrations, test data) around source code that is
// bigger than the review's budget. The first review of NVIDIA's OpenShell (Q6b) sent the 60
// smallest files: 19 KiB of a 160 KiB budget, none of them logic.
func reviewFixtureTree() []BoxReviewCand {
	var c []BoxReviewCand
	add := func(path string, size int64) { c = append(c, BoxReviewCand{Path: path, Size: size}) }
	for i := 0; i < 80; i++ {
		add(fmt.Sprintf("testdata/fixtures/case%02d.yaml", i), int64(20+i%40)) // near-empty YAML fixtures
	}
	for i := 0; i < 30; i++ {
		add(fmt.Sprintf("migrations/%04d_change.sql", i), int64(150+i*20)) // SQL migrations
	}
	for i := 0; i < 20; i++ {
		add(fmt.Sprintf("crates/core/src/thing%02d_test.rs", i), 900) // tests
	}
	for i := 0; i < 5; i++ {
		add(fmt.Sprintf("docs/examples/sample%d.py", i), 700)
	}
	// The source: far more than 160 KiB.
	for i := 0; i < 20; i++ {
		add(fmt.Sprintf("crates/server/src/service%02d.rs", i), 7000)
		add(fmt.Sprintf("crates/cli/src/command%02d.rs", i), 6000)
		add(fmt.Sprintf("crates/sandbox/src/policy%02d.rs", i), 8000)
	}
	add("crates/server/src/main.rs", 5000)
	add("crates/server/src/auth.rs", 9000)
	add("crates/server/src/handlers/exec.rs", 9000)
	add("crates/server/src/handlers/upload.rs", 6000)
	add("crates/server/src/parse_request.rs", 4000)
	return c
}

func TestBoxReviewSelectPrefersRealSourceOverFixturesAndFillsTheBudget(t *testing.T) {
	cands := reviewFixtureTree()
	sel := BoxReviewSelect(cands, nil, nil, BoxReviewMaxFiles, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	sizes := map[string]int64{}
	for _, c := range cands {
		sizes[c.Path] = c.Size
	}
	var used int64
	for _, p := range sel.Picked {
		used += min(sizes[p.Path], BoxReviewMaxFileBytes)
		low := strings.HasPrefix(p.Path, "testdata/") || strings.HasPrefix(p.Path, "migrations/") || strings.HasPrefix(p.Path, "docs/") || strings.HasSuffix(p.Path, "_test.rs")
		if low {
			t.Errorf("a support file was picked while source was left unread: %s", p.Path)
		}
	}
	if len(sel.Picked) == 0 || len(sel.Picked) > BoxReviewMaxFiles {
		t.Fatalf("picked %d files", len(sel.Picked))
	}
	// The byte budget is filled (the old rule used 12%).
	if used < BoxReviewMaxBytes*9/10 {
		t.Errorf("only %d of %d bytes were used", used, BoxReviewMaxBytes)
	}
	// The risky and entry files are in, ahead of the plain ones.
	picked := map[string]int{}
	for i, p := range sel.Picked {
		picked[p.Path] = i
	}
	for _, must := range []string{"crates/server/src/auth.rs", "crates/server/src/handlers/exec.rs", "crates/server/src/handlers/upload.rs", "crates/server/src/main.rs"} {
		if _, ok := picked[must]; !ok {
			t.Errorf("%s was not picked", must)
		}
	}
	if picked["crates/server/src/auth.rs"] > picked["crates/cli/src/command00.rs"] && picked["crates/cli/src/command00.rs"] != 0 {
		// command00 is plain source; the auth file is ranked before it when both are in.
		if _, in := picked["crates/cli/src/command00.rs"]; in {
			t.Errorf("a plain file ranks ahead of the auth file: %v", sel.Picked[:6])
		}
	}
	// No folder takes the whole review while others have source.
	perDir := map[string]int{}
	for _, p := range sel.Picked {
		perDir[boxReviewDir(p.Path)]++
	}
	if len(perDir) < 4 {
		t.Errorf("the review reads only %d folders: %v", len(perDir), perDir)
	}
}

func TestBoxReviewSelectReadsSupportFilesLastNotNever(t *testing.T) {
	// A project that is only fixtures and a little source: the source comes first, then the support files fill the room.
	cands := []BoxReviewCand{
		{Path: "src/main.go", Size: 3000},
		{Path: "testdata/a.yaml", Size: 500},
		{Path: "migrations/001.sql", Size: 800},
		{Path: "pkg/x_test.go", Size: 1200},
	}
	sel := BoxReviewSelect(cands, nil, nil, 60, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	var got []string
	for _, p := range sel.Picked {
		got = append(got, p.Path)
	}
	if len(got) != 4 || got[0] != "src/main.go" {
		t.Errorf("order %v", got)
	}
	if sel.Skipped[SkipOverBudget] != 0 {
		t.Errorf("skipped: %v", sel.Skipped)
	}
}

func TestBoxReviewSelectKeepsTheHoldBackRules(t *testing.T) {
	cands := []BoxReviewCand{
		{Path: "src/secret_holder.py", Size: 2000},
		{Path: "vendor/lib/auth.go", Size: 2000},
		{Path: "src/generated_dist/x.py", Size: 2000},
		{Path: "dist/main.js", Size: 2000},
		{Path: "src/huge.py", Size: 300 << 10},
		{Path: "package-lock.json", Size: 90 << 10},
		{Path: "src/app.min.js", Size: 2000},
		{Path: "src/ok.py", Size: 2000},
	}
	// A file the secrets step flagged is held back even when a scanner also flagged it.
	flagged := map[string]bool{"src/secret_holder.py": true, "vendor/lib/auth.go": true, "src/huge.py": true}
	withheld := map[string]bool{"src/secret_holder.py": true}
	sel := BoxReviewSelect(cands, flagged, withheld, 60, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	var got []string
	for _, p := range sel.Picked {
		got = append(got, p.Path)
	}
	if strings.Join(got, ",") != "src/generated_dist/x.py,src/ok.py" && strings.Join(got, ",") != "src/ok.py,src/generated_dist/x.py" {
		t.Errorf("picked %v", got)
	}
	for reason, n := range map[string]int{SkipWithheld: 1, SkipVendored: 4, SkipTooLarge: 1} {
		if sel.Skipped[reason] != n {
			t.Errorf("skipped %s: %d, want %d (%v)", reason, sel.Skipped[reason], n, sel.Skipped)
		}
	}
	// The file cap and the byte budget still bound the pick.
	many := make([]BoxReviewCand, 0, 200)
	for i := 0; i < 200; i++ {
		many = append(many, BoxReviewCand{Path: fmt.Sprintf("d%d/f%d.go", i%20, i), Size: 6000})
	}
	sel = BoxReviewSelect(many, nil, nil, BoxReviewMaxFiles, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	if len(sel.Picked) > BoxReviewMaxFiles || int64(len(sel.Picked))*6000 > BoxReviewMaxBytes {
		t.Errorf("over the limits: %d files", len(sel.Picked))
	}
	if sel.Skipped[SkipOverBudget] != 200-len(sel.Picked) {
		t.Errorf("over budget %d, picked %d", sel.Skipped[SkipOverBudget], len(sel.Picked))
	}
}

func TestBoxReviewSelectRecentAndSignalsRaiseAFile(t *testing.T) {
	base := []BoxReviewCand{
		{Path: "a/plain.go", Size: 3000},
		{Path: "b/plain.go", Size: 3000},
		{Path: "c/plain.go", Size: 3000},
	}
	order := func(c []BoxReviewCand) string {
		var out []string
		for _, p := range BoxReviewSelect(c, nil, nil, 1, BoxReviewMaxBytes, BoxReviewMaxFileBytes).Picked {
			out = append(out, p.Path+":"+p.Why)
		}
		return strings.Join(out, ",")
	}
	if got := order(base); got != "a/plain.go:source" {
		t.Errorf("equal files: %s", got)
	}
	recent := append([]BoxReviewCand(nil), base...)
	recent[2].Recent = true
	if got := order(recent); got != "c/plain.go:recent" {
		t.Errorf("a recent file: %s", got)
	}
	signal := append([]BoxReviewCand(nil), base...)
	signal[1].Signals = 3
	if got := order(signal); got != "b/plain.go:risk" {
		t.Errorf("a file that shows shell and SQL use: %s", got)
	}
	// Signals beat recency, and a fixture that shows both stays below source.
	both := append([]BoxReviewCand(nil), base...)
	both[2].Recent, both[1].Signals = true, 3
	if got := order(both); got != "b/plain.go:risk" {
		t.Errorf("signals and recency: %s", got)
	}
	fixture := []BoxReviewCand{{Path: "testdata/x.go", Size: 3000, Recent: true, Signals: 3}, {Path: "src/y.go", Size: 3000}}
	if got := order(fixture); got != "src/y.go:source" {
		t.Errorf("a fixture ranked above source: %s", got)
	}
}

func TestBoxReviewSelectLimitsOneFolderInTheFirstPass(t *testing.T) {
	var cands []BoxReviewCand
	for i := 0; i < 30; i++ {
		cands = append(cands, BoxReviewCand{Path: fmt.Sprintf("big/handler%02d.go", i), Size: 9000}) // risky: handler
	}
	for _, d := range []string{"x", "y", "z"} {
		cands = append(cands, BoxReviewCand{Path: d + "/util.go", Size: 2000})
	}
	// Room for 10 files: the big folder takes its cap of 6, the three others are read, then the second pass fills.
	sel := BoxReviewSelect(cands, nil, nil, 10, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	in := map[string]int{}
	for _, p := range sel.Picked {
		in[boxReviewDir(p.Path)]++
	}
	if in["x"] != 1 || in["y"] != 1 || in["z"] != 1 || in["big"] != 7 {
		t.Errorf("per folder %v", in)
	}
	// With room to spare the cap does not leave budget unused.
	sel = BoxReviewSelect(cands, nil, nil, 60, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	if len(sel.Picked) < 20 {
		t.Errorf("only %d picked", len(sel.Picked))
	}
}

func TestBoxReviewSignals(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		min  int
	}{
		"empty":    {"", 0},
		"plain":    {"package main\n\nfunc add(a, b int) int { return a + b }\n", 0},
		"shell":    {"cmd := exec.Command(\"sh\", \"-c\", input)", 1},
		"python":   {"import subprocess\nsubprocess.run(user_cmd, shell=True)\n", 1},
		"sql":      {"rows, err := db.Query(\"SELECT id FROM users WHERE name = '\" + name + \"'\")", 1},
		"handler":  {"http.HandleFunc(\"/x\", func(w http.ResponseWriter, r *http.Request) { r.FormValue(\"q\") })", 1},
		"parse":    {"json.Unmarshal(body, &v)\nos.ReadFile(filepath.Join(dir, name))", 1},
		"auth":     {"if password == stored { token = jwt.Sign(user) }", 1},
		"network":  {"resp, err := http.Get(url)", 1},
		"several":  {"exec.Command(x)\ndb.Query(q)\nhttp.HandleFunc(\"/\", h)\nos.ReadFile(p)\npassword := ''\nhttp.Get(u)", 6},
		"comments": {"// this explains how to be careful", 0},
	} {
		got := BoxReviewSignals(c.text)
		if c.min == 0 && got != 0 || c.min > 0 && got < c.min {
			t.Errorf("%s: %d, want at least %d", name, got, c.min)
		}
	}
	if got := BoxReviewSignals("exec.Command(x)\nexec.Command(y)\nexec.Command(z)"); got != 1 {
		t.Errorf("one kind counts once: %d", got)
	}
}

func TestBoxReviewShortlist(t *testing.T) {
	cands := []BoxReviewCand{
		{Path: "vendor/x.go", Size: 100},
		{Path: "src/a.go", Size: 0},
		{Path: "src/b.png", Size: 100},
		{Path: "src/huge.go", Size: 1 << 20},
		{Path: "testdata/t.yaml", Size: 500},
		{Path: "src/auth/login.go", Size: 3000},
		{Path: "src/plain.go", Size: 3000},
		{Path: "cmd/main.go", Size: 3000},
	}
	got := BoxReviewShortlist(cands, 100)
	var paths []string
	for _, i := range got {
		paths = append(paths, cands[i].Path)
	}
	if len(paths) != 4 || paths[0] != "cmd/main.go" || paths[len(paths)-1] != "testdata/t.yaml" {
		t.Errorf("shortlist %v", paths)
	}
	if len(BoxReviewShortlist(cands, 2)) != 2 {
		t.Error("the limit was not applied")
	}
}
