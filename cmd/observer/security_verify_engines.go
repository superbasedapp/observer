//go:build !sbo_omit_security

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/gitview"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/seciac"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secverify"
)

// security_verify_engines.go is the engine step of `observer security
// verify --driver-dir` (lane S2a), the I/O half of internal/secverify's
// engine rows. For each engine whose binary is in the driver directory it
// writes the changed files as they are at the merge base and at the head
// from git objects (cat-file: no checkout, no filters, no hooks), runs the
// engine on both through the same driver the node uses (the digest is
// checked against the pins compiled into this binary before every start,
// so the fetch job's download is re-hashed before use), and hands
// secverify the head's findings minus the base's. Trivy gets the whole
// directories that hold changed infrastructure files (a Terraform module
// needs its neighbours); Opengrep gets the changed files.
//
// Nothing here reads the configuration or the environment beyond what
// verify's hermetic mode allows: the drivers run with in-memory state,
// the embedded rule pack and directories under a fresh temporary
// directory, removed at the end.

// The engine binaries' names in --driver-dir.
const (
	verifyOpengrepBin = "opengrep"
	verifyTrivyBin    = "trivy"
)

// The engine step's limits; each has a flag.
const (
	verifyEngineTimeoutDefault  = 10 * time.Minute
	verifyEngineFileCapDefault  = 8 << 20
	verifyEngineTotalCapDefault = 1 << 30
	verifyLsTreeCap             = 256 << 20
)

// verifyEngineOpts are the engine step's flags.
type verifyEngineOpts struct {
	driverDir string
	timeout   time.Duration
	fileCap   int64
	totalCap  int64
}

// verifyEngineOutput is one engine run: the driver's result and, when the
// engine reports it, the files it read.
type verifyEngineOutput struct {
	res secscan.Result
	// read are the snapshot files the run read (relative, slash
	// separated); nil when the engine does not report them.
	read []string
	// readLimit is the largest file the engine reads, 0 when it has none.
	readLimit int64
}

// verifyEngineScanner runs one engine over one target. The Opengrep
// scanner is set by security_opengrep_verify.go; nil means the
// engine is not in this build.
type verifyEngineScanner func(ctx context.Context, bin, work string, noNetwork bool, t secscan.Target) verifyEngineOutput

var verifyOpengrepScanner verifyEngineScanner

// verifyOpengrepReads reports a file Opengrep reads (an extension of one
// of the rule pack's languages); set with verifyOpengrepScanner.
var verifyOpengrepReads func(rel string) bool

// verifyTrivyScanner runs Trivy through its registered binding (absent in
// a build without security.scan.trivy).
func verifyTrivyScanner() verifyEngineScanner {
	b, ok := iacBindings[seciac.Trivy]
	if !ok {
		return nil
	}
	return func(ctx context.Context, bin, work string, noNetwork bool, t secscan.Target) verifyEngineOutput {
		mk := func(name string) string { return filepath.Join(work, name) }
		cache, out, canary := mk("engine"), mk("out"), mk("canary")
		for _, d := range []string{cache, out, canary, filepath.Join(out, "canary")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return verifyEngineOutput{res: verifyEngineFailed(seciac.Trivy, "the run directory could not be made")}
			}
		}
		for name, body := range seciac.CanaryFiles {
			if err := os.WriteFile(filepath.Join(canary, name), []byte(body), 0o600); err != nil {
				return verifyEngineOutput{res: verifyEngineFailed(seciac.Trivy, "the canary could not be written")}
			}
		}
		if err := os.WriteFile(filepath.Join(out, "empty-config.json"), []byte("{}\n"), 0o600); err != nil {
			return verifyEngineOutput{res: verifyEngineFailed(seciac.Trivy, "the run directory could not be made")}
		}
		r := extrunhost.NewRunner(extrunhost.Options{})
		env := seciac.Env{
			Engine: seciac.Trivy, Runner: r, CacheDir: cache, OutDir: out, CanaryDir: canary,
			Installed: bin, Managed: true, State: &verifyIaCState{}, TopNames: iacTopNames,
			ListTree: listIaCTree, ReadFile: iacReadCapped, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		}
		env.Isolate, env.IsolatedRunner = verifyIsolation(noNetwork)
		res, err := b.newDriver(env).Scan(ctx, t)
		if err != nil {
			return verifyEngineOutput{res: verifyEngineFailed(seciac.Trivy, "the run failed")}
		}
		return verifyEngineOutput{res: res}
	}
}

// verifyTrivyReads reports a file Trivy reads in a directory it is given:
// an infrastructure file, or a text config beside one (a Helm chart's
// templates and values, a policy document a Terraform file loads). Only
// such a file over a limit is a gap; an image or an archive beside them is
// left out.
func verifyTrivyReads(rel string) bool {
	if seciac.ClassOf(rel) != "" {
		return true
	}
	switch strings.ToLower(path.Ext(rel)) {
	case ".yaml", ".yml", ".json", ".tpl", ".tftpl", ".hcl", ".txt":
		return true
	}
	return path.Base(rel) == ".helmignore"
}

// verifyNeutraliseInlineIgnores turns Trivy's inline ignore markers
// (trivy:ignore and tfsec:ignore, in any case) into trivy_ignore and
// tfsec_ignore in a snapshot copy, in place: the pull request's author
// writes those comments, so they must not hide the change's own
// mistakes. The length is kept, so lines and columns do not move, and a
// marker already at the base is neutralised there too and cancels out in
// the subtraction. Trivy 0.75.0 has no switch that turns them off.
func verifyNeutraliseInlineIgnores(b []byte) []byte {
	for i := 0; i+12 <= len(b); i++ {
		w := b[i : i+12]
		if bytes.EqualFold(w, []byte("trivy:ignore")) || bytes.EqualFold(w, []byte("tfsec:ignore")) {
			b[i+5] = '_'
		}
	}
	return b
}

func verifyEngineFailed(id seciac.EngineID, reason string) secscan.Result {
	return secscan.Result{Engine: secscan.EngineIdentity{Name: string(id)}, Coverage: secscan.Coverage{Outcome: secscan.OutcomeFailed, Reason: reason}}
}

// verifyIaCState is the Trivy driver's state for one verify run: in
// memory, so nothing a previous run recorded is trusted.
type verifyIaCState struct{ s seciac.State }

func (m *verifyIaCState) Load() (seciac.State, error) { return m.s, nil }
func (m *verifyIaCState) Save(s seciac.State) error   { m.s = s; return nil }

// verifyNoNetworkProvider is the isolation of a verify run inside an empty
// network namespace (the template's `sudo unshare --net`): the whole
// process, and so every engine it starts, has no interface but loopback.
// It wraps nothing; it is offered only when verifyHasNoNetwork saw that.
type verifyNoNetworkProvider struct{}

func (verifyNoNetworkProvider) Name() string { return "empty_network_namespace" }
func (verifyNoNetworkProvider) Wrap(_ context.Context, p extrun.Plan) (extrun.Plan, error) {
	return p, nil
}

// verifyIsolation returns the drivers' isolation hooks: the empty network
// namespace when the process is in one, none otherwise (Opengrep then
// runs labelled "not isolated", and Trivy, whose Terraform scanner can
// fetch remote modules, refuses).
func verifyIsolation(noNetwork bool) (func(extrun.OneShotDirs) (extrun.IsolationProvider, error), func(extrun.IsolationProvider) *extrun.Runner) {
	if !noNetwork {
		return nil, nil
	}
	return func(extrun.OneShotDirs) (extrun.IsolationProvider, error) { return verifyNoNetworkProvider{}, nil },
		func(p extrun.IsolationProvider) *extrun.Runner {
			return extrunhost.NewRunner(extrunhost.Options{Isolation: p})
		}
}

// verifyHasNoNetwork reports whether this process's network namespace
// holds no interface but loopback. /proc/self/net/dev is read, not
// /sys/class/net: sysfs shows the namespace that mounted it, so it lists
// the host's interfaces inside `unshare --net`.
func verifyHasNoNetwork() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/self/net/dev")
	if err != nil {
		return false
	}
	return verifyOnlyLoopback(b)
}

// verifyOnlyLoopback parses /proc/net/dev: two header lines, then one
// "name: counters" line per interface.
func verifyOnlyLoopback(b []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(b))
	n, seen := 0, 0
	for sc.Scan() {
		n++
		if n <= 2 {
			continue
		}
		name, _, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			return false
		}
		seen++
		if strings.TrimSpace(name) != "lo" {
			return false
		}
	}
	return sc.Err() == nil && seen > 0
}

// verifyTreeEntry is one ls-tree row.
type verifyTreeEntry struct{ mode, oid string }

// verifyLsTree lists a commit's files (path -> mode and blob id).
func verifyLsTree(ctx context.Context, root, commit string) (map[string]verifyTreeEntry, error) {
	out, over, err := gitview.RunReadOnlyTimeout(ctx, root, verifyLsTreeCap, verifyGitTimeout,
		"ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	if over {
		return nil, errors.New("the repository's file list is larger than verify reads")
	}
	m := map[string]verifyTreeEntry{}
	for _, rec := range strings.Split(string(out), "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		if !ok {
			return nil, errors.New("ls-tree printed a row verify does not read")
		}
		f := strings.Fields(meta)
		if len(f) != 3 {
			return nil, errors.New("ls-tree printed a row verify does not read")
		}
		m[p] = verifyTreeEntry{mode: f[0], oid: f[2]}
	}
	return m, nil
}

// verifyRegularBlob is a file an engine reads: a regular or executable
// blob (a symlink or a submodule is not one).
func verifyRegularBlob(e verifyTreeEntry) bool { return e.mode == "100644" || e.mode == "100755" }

// verifySnapshot is one copy of files written from git objects.
type verifySnapshot struct {
	dir     string
	files   int
	bytes   int64
	partial string // why a file was left out, "" when none was
	// written is each written file's size.
	written map[string]int64
	// rewrite changes a file's bytes as written (same length), nil for none.
	rewrite func([]byte) []byte
}

// write copies one path of a tree into the snapshot. reads is whether the
// engine would read the file: only such a file over a limit leaves the
// snapshot partial; any other is left out without a gap.
func (s *verifySnapshot) write(ctx context.Context, root string, tree map[string]verifyTreeEntry, rel string, reads bool, o verifyEngineOpts) error {
	e, ok := tree[rel]
	if !ok || !verifyRegularBlob(e) {
		return nil
	}
	if secverify.ValidRelPath(rel) != nil {
		s.partial = "a changed path verify does not write"
		return nil
	}
	b, over, err := gitview.RunReadOnlyTimeout(ctx, root, int(o.fileCap)+1, verifyGitTimeout, "cat-file", "blob", e.oid)
	if err != nil {
		return err
	}
	if over || int64(len(b)) > o.fileCap {
		if reads {
			s.partial = fmt.Sprintf("%s, over the %d-byte per-file limit (--engine-max-file-bytes),", secverify.QuotePath(rel), o.fileCap)
		}
		return nil
	}
	if s.bytes+int64(len(b)) > o.totalCap {
		if reads {
			s.partial = fmt.Sprintf("the files past the %d-byte total limit (--engine-max-bytes)", o.totalCap)
		}
		return nil
	}
	if s.rewrite != nil {
		b = s.rewrite(b)
	}
	dst := filepath.Join(s.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		return err
	}
	s.files++
	s.bytes += int64(len(b))
	if s.written == nil {
		s.written = map[string]int64{}
	}
	s.written[rel] = int64(len(b))
	return nil
}

// verifyUnread names a written file the engine did not read, "" when it
// read them all. An empty file has nothing to read. A pull request can
// pad a file past the engine's own size limit, so an unread file is a
// gap, never a pass.
func verifyUnread(written map[string]int64, read []string, limit int64) string {
	seen := make(map[string]bool, len(read))
	for _, r := range read {
		seen[r] = true
	}
	var missing []string
	for p, n := range written {
		if n > 0 && !seen[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	sort.Strings(missing)
	why := "the engine left it out"
	if limit > 0 && written[missing[0]] > limit {
		why = fmt.Sprintf("it is over the engine's own %d-byte file limit", limit)
	}
	note := fmt.Sprintf("did not read %s (%s)", secverify.QuotePath(missing[0]), why)
	if len(missing) > 1 {
		note += fmt.Sprintf(" and %d more file(s)", len(missing)-1)
	}
	return note
}

// verifyTrivyDirs are the directories Trivy reads: each that holds a
// changed infrastructure file, and, for a Helm file, the chart's root
// (the nearest directory above it with a Chart.yaml at either commit).
// recursive marks a chart root.
func verifyTrivyDirs(changed []string, trees ...map[string]verifyTreeEntry) map[string]bool {
	dirs := map[string]bool{}
	for _, p := range changed {
		class := seciac.ClassOf(p)
		if class == "" {
			continue
		}
		d := path.Dir(p)
		if class == "helm" {
			if chart := verifyChartRoot(d, trees...); chart != "" {
				dirs[chart] = true
				continue
			}
		}
		if _, ok := dirs[d]; !ok {
			dirs[d] = false
		}
	}
	return dirs
}

func verifyChartRoot(d string, trees ...map[string]verifyTreeEntry) string {
	for {
		for _, t := range trees {
			if _, ok := t[path.Join(d, "Chart.yaml")]; ok {
				return d
			}
		}
		if d == "." || d == "/" || d == "" {
			return ""
		}
		d = path.Dir(d)
	}
}

// verifyInDirs reports whether rel is directly in one of dirs, or anywhere
// under one marked recursive.
func verifyInDirs(rel string, dirs map[string]bool) bool {
	d := path.Dir(rel)
	if _, ok := dirs[d]; ok {
		return true
	}
	for dir, rec := range dirs {
		if rec && (dir == "." || strings.HasPrefix(rel, dir+"/")) {
			return true
		}
	}
	return false
}

// verifyOutsideRepoRefusal refuses a --driver-dir or --install-index
// inside the repository under test, so a pull request cannot supply its
// own engines or its own package index.
func verifyOutsideRepoRefusal(root string, o securityVerifyOpts) string {
	for _, a := range []struct{ flag, path string }{
		{"--driver-dir", o.engines.driverDir},
		{"--install-index", o.installIndex},
	} {
		if a.path == "" {
			continue
		}
		if inside, err := pathInside(root, a.path); err != nil || inside {
			return a.flag + " must be outside the repository under test"
		}
	}
	return ""
}

// verifyEngines runs the engines when --driver-dir was given. A change
// that could not be read in full leaves every engine not checked.
func verifyEngines(ctx context.Context, stderr io.Writer, root, base, head string, req secverify.Request, o verifyEngineOpts) map[string]secverify.EngineRun {
	if o.driverDir == "" {
		return nil
	}
	if req.ReadErr != nil || req.Truncated {
		return verifyEnginesNotChecked("the change could not be read in full")
	}
	return verifyEngineStep(ctx, stderr, root, base, head, req.NameStatus, req.Policy, o)
}

// verifyEngineStep runs the engines in --driver-dir over the change and
// returns their runs for secverify, keyed by engine id.
func verifyEngineStep(ctx context.Context, stderr io.Writer, root, base, head string, ns []byte, pol secverify.Policy, o verifyEngineOpts) map[string]secverify.EngineRun {
	runs := map[string]secverify.EngineRun{}
	notChecked := func(why string) { runs = verifyEnginesNotChecked(why) }
	files, err := secverify.ParseNameStatus(ns, secverify.Limits{})
	if err != nil {
		notChecked("the changed files could not be listed")
		return runs
	}
	mbOut, _, err := gitview.RunReadOnlyTimeout(ctx, root, 4096, verifyGitTimeout, "merge-base", base, head)
	if err != nil {
		notChecked("the base and the head have no merge base in this clone (fetch-depth: 0)")
		return runs
	}
	mergeBase := strings.TrimSpace(string(mbOut))
	headTree, err := verifyLsTree(ctx, root, head)
	if err != nil {
		notChecked("the head's files could not be listed: " + err.Error())
		return runs
	}
	baseTree, err := verifyLsTree(ctx, root, mergeBase)
	if err != nil {
		notChecked("the base's files could not be listed: " + err.Error())
		return runs
	}
	work, err := os.MkdirTemp("", "observer-verify-engines-")
	if err != nil {
		notChecked("a working directory could not be made")
		return runs
	}
	defer func() { _ = os.RemoveAll(work) }()
	noNetwork := verifyHasNoNetwork()

	var changed []string
	for _, f := range files {
		changed = append(changed, f.Path)
	}
	trivyDirs := verifyTrivyDirs(changed, headTree, baseTree)

	opengrepReads := verifyOpengrepReads
	if opengrepReads == nil {
		opengrepReads = func(string) bool { return false }
	}
	engines := []verifyEngine{
		{
			id: secverify.EngineOpengrep, bin: verifyOpengrepBin, scanner: verifyOpengrepScanner, reads: opengrepReads,
			// Opengrep gets the changed files in the rule pack's languages.
			candidates: func(tree map[string]verifyTreeEntry) []string {
				var out []string
				for _, p := range changed {
					if _, ok := tree[p]; ok && opengrepReads(p) {
						out = append(out, p)
					}
				}
				return out
			},
		},
		{
			id: secverify.EngineTrivy, bin: verifyTrivyBin, scanner: verifyTrivyScanner(), reads: verifyTrivyReads,
			rewrite: verifyNeutraliseInlineIgnores,
			// Trivy gets every file of the directories that hold a changed
			// infrastructure file.
			candidates: func(tree map[string]verifyTreeEntry) []string {
				var out []string
				if len(trivyDirs) == 0 {
					return nil
				}
				for p := range tree {
					if verifyInDirs(p, trivyDirs) {
						out = append(out, p)
					}
				}
				sort.Strings(out)
				return out
			},
		},
	}
	for _, e := range engines {
		start := time.Now()
		run := verifyOneEngine(ctx, root, work, e, filepath.Join(o.driverDir, e.bin), headTree, baseTree, pol, noNetwork, o)
		fmt.Fprintf(stderr, "observer security verify: %s: %s in %s\n", e.id, verifyRunWords(run), time.Since(start).Round(time.Second))
		runs[e.id] = run
	}
	return runs
}

// verifyEnginesNotChecked is every engine left not checked for one reason.
func verifyEnginesNotChecked(why string) map[string]secverify.EngineRun {
	runs := map[string]secverify.EngineRun{}
	for _, id := range secverify.EngineIDs() {
		runs[id] = secverify.EngineRun{Engine: id, Note: why}
	}
	return runs
}

// verifyNeedsIsolation names the engines that run only in an empty
// network namespace: Trivy (its driver refuses to run with network
// access). On a runner that cannot cut the network they are "not run: no
// isolation" and the others run alone.
var verifyNeedsIsolation = map[string]bool{secverify.EngineTrivy: true}

// verifyEnginesCannotRun lists the engines this process cannot run.
func verifyEnginesCannotRun() []string {
	if verifyHasNoNetwork() {
		return nil
	}
	var out []string
	for _, id := range secverify.EngineIDs() {
		if verifyNeedsIsolation[id] {
			out = append(out, id)
		}
	}
	return out
}

// verifyRunWords is the progress line of one engine run.
func verifyRunWords(r secverify.EngineRun) string {
	if strings.HasPrefix(r.Note, secverify.NotRunNoIsolation) {
		return r.Note
	}
	if !r.Checked {
		return "not checked (" + r.Note + ")"
	}
	return fmt.Sprintf("checked %d file(s), %d new finding(s)", r.Files, len(r.New))
}

// verifyEngine is one row of the engine step.
type verifyEngine struct {
	id, bin string
	scanner verifyEngineScanner
	// candidates are the files of one tree the engine is given.
	candidates func(tree map[string]verifyTreeEntry) []string
	// reads reports a file the engine would read: only such a file over a
	// limit, or skipped by policy, is counted.
	reads func(rel string) bool
	// rewrite changes a file's bytes as written for the engine (the same
	// length), nil for none.
	rewrite func([]byte) []byte
}

// verifyPolicyKept drops the files the policy's engine_skip_paths name and
// counts those the engine would have read.
func verifyPolicyKept(paths []string, pol secverify.Policy, reads func(string) bool) (kept []string, skipped int) {
	for _, p := range paths {
		if pol.EngineSkips(p) {
			if reads(p) {
				skipped++
			}
			continue
		}
		kept = append(kept, p)
	}
	return kept, skipped
}

// verifyOneEngine writes the two snapshots, runs the engine on both and
// subtracts. Any failure, refusal, cap or file the engine did not read
// leaves the engine "not checked".
func verifyOneEngine(ctx context.Context, root, work string, e verifyEngine, bin string,
	headTree, baseTree map[string]verifyTreeEntry, pol secverify.Policy, noNetwork bool, o verifyEngineOpts,
) secverify.EngineRun {
	id, scan := e.id, e.scanner
	run := secverify.EngineRun{Engine: id}
	headPaths, skipped := verifyPolicyKept(e.candidates(headTree), pol, e.reads)
	basePaths, _ := verifyPolicyKept(e.candidates(baseTree), pol, e.reads)
	run.PolicySkipped = skipped
	if scan == nil {
		run.Note = "this observer build does not carry it"
		return run
	}
	if fi, err := os.Lstat(bin); err != nil || !fi.Mode().IsRegular() {
		run.Note = "it is not in --driver-dir (fetch it in the workflow's fetch job)"
		return run
	}
	if len(headPaths) == 0 {
		run.Checked, run.Note = true, "the change has no file this engine reads"
		if skipped > 0 {
			run.Note = "every file of the change this engine reads is skipped by policy (engine_skip_paths)"
		}
		return run
	}
	if verifyNeedsIsolation[id] && !noNetwork {
		run.Note = secverify.NotRunNoIsolation + " (verify was not started in an empty network namespace, and " +
			strings.ToUpper(id[:1]) + id[1:] + " runs only with no network; the change has files it reads)"
		return run
	}
	dir := filepath.Join(work, id)
	head := &verifySnapshot{dir: filepath.Join(dir, "head"), rewrite: e.rewrite}
	baseSnap := &verifySnapshot{dir: filepath.Join(dir, "base"), rewrite: e.rewrite}
	for _, s := range []*verifySnapshot{head, baseSnap} {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			run.Note = "a working directory could not be made"
			return run
		}
	}
	for _, p := range headPaths {
		if err := head.write(ctx, root, headTree, p, e.reads(p), o); err != nil {
			run.Note = "a changed file could not be read at the head"
			return run
		}
	}
	for _, p := range basePaths {
		if err := baseSnap.write(ctx, root, baseTree, p, e.reads(p), o); err != nil {
			run.Note = "a changed file could not be read at the base"
			return run
		}
	}
	for _, s := range []*verifySnapshot{head, baseSnap} {
		if s.partial != "" {
			run.Note = "it would have seen only part of the change: " + s.partial + " was left out"
			return run
		}
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	target := func(snap string) secscan.Target {
		return secscan.Target{ProjectRoot: root, CheckoutRoot: snap, Scope: policy.FindingScopeCI}
	}
	headOut := scan(ctx, bin, filepath.Join(dir, "run-head"), noNetwork, target(head.dir))
	headRes := headOut.res
	run.Version = headRes.Engine.Version
	if why := verifyResultGap(headRes); why != "" {
		run.Note = "the head run " + why
		return run
	}
	if headOut.read != nil {
		if why := verifyUnread(head.written, headOut.read, headOut.readLimit); why != "" {
			run.Note = "the head run " + why
			return run
		}
	}
	var baseFindings []secverify.EngineFinding
	if baseSnap.files > 0 {
		// A base file the engine did not read only makes more of the
		// head's findings count as new: never a gap.
		baseRes := scan(ctx, bin, filepath.Join(dir, "run-base"), noNetwork, target(baseSnap.dir)).res
		if why := verifyResultGap(baseRes); why != "" {
			run.Note = "the base run " + why + ", so new findings could not be told from old ones"
			return run
		}
		baseFindings = verifyEngineFindings(baseRes)
	}
	run.Checked = true
	run.Files = head.files
	run.New = secverify.NewEngineFindings(verifyEngineFindings(headRes), baseFindings)
	run.Note = "ran at the base and the head"
	if baseSnap.files == 0 {
		run.Note = "ran at the head (the base has none of these files)"
	}
	if noNetwork {
		run.Note += " with no network"
	} else {
		run.Note += " with network access (verify was not started in an empty network namespace)"
	}
	return run
}

// verifyResultGap says why a run cannot be trusted in full, "" when it can.
func verifyResultGap(r secscan.Result) string {
	c := r.Coverage
	switch {
	case c.Outcome != secscan.OutcomeClean && c.Outcome != secscan.OutcomeFindings:
		why := string(c.Outcome)
		if c.Reason != "" {
			why += ": " + c.Reason
		}
		return "did not complete (" + why + ")"
	case len(c.Skipped) > 0:
		return fmt.Sprintf("skipped %d file(s) (%s)", len(c.Skipped), c.Skipped[0].Reason)
	case c.Truncated:
		return "reached its output limit"
	}
	return ""
}

// verifyEngineFindings maps a run's findings onto secverify's.
func verifyEngineFindings(r secscan.Result) []secverify.EngineFinding {
	out := make([]secverify.EngineFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, secverify.EngineFinding{
			RuleID: f.Rule.ID, Path: f.Location.RelPath, Line: f.Location.StartLine,
			Category: f.Category, Severity: f.Severity, Confidence: f.Confidence,
			Message: f.Message, Key: f.LocalKey,
			Blocking: f.Confidence == policy.FindingConfidenceHigh,
		})
	}
	return out
}
