//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// security_upgrade_lookup.go answers "what to upgrade" for a package pulled
// in by others (security gap closure plan section 3 S6, first version): who
// brings it in (the chains, from the committed lock file, or for Go from
// the module graph) and, for each direct package that does, the smallest
// version whose own dependency ranges reach a version the advisories do not
// name. The registry is read only inside a sandbox box like a trial's step
// (the same egress gateway and registry host list, the sandbox.egress
// lane), started by a person, with no agent and none of the project's code:
// the box holds an empty folder (npm) or copies of go.mod and go.sum (Go),
// and a package name is sent only when the same private-name check the
// install gate uses says it is public (upgradeLookupPublic). The answer is
// stored under <observer dir>/upgrade-lookups, keyed by the finding and the
// lock file's bytes, so a changed lock file is looked up again. No table,
// no migration.

// upgradeLookupDirName holds one answer per finding and lock file.
const upgradeLookupDirName = "upgrade-lookups"

// upgradeLookupOutputMax caps the registry output one lookup box keeps.
const upgradeLookupOutputMax = 16 << 20

// upgradeLookupNotice is what the lookup does.
const upgradeLookupNotice = "Observer reads the package registry in a sandbox to find which version of each package that pulls this one in brings in a fixed version. No agent runs and none of the project's code runs; the sandbox reaches only the registry hosts listed. Private package names are never sent."

// upgradeLookupPublic returns the check that a package name of an
// ecosystem may be sent to its public registry, for a project's folder. It
// is set by the build that has the install gate's private-name check
// (security_upgrade_lookup_scope.go); nil means no name is public, and
// every answer is "could not tell".
var upgradeLookupPublic func(root, dir, eco string) func(name string) bool

// setEnvVars sets each NAME=value in env, replacing an earlier value.
func setEnvVars(env []string, kvs ...string) []string {
	out := make([]string, 0, len(env)+len(kvs))
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		keep := true
		for _, kv := range kvs {
			if n, _, _ := strings.Cut(kv, "="); n == name {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, e)
		}
	}
	return append(out, kvs...)
}

// upgradeLookupEco is the private-name check's ecosystem of a manager.
var upgradeLookupEco = map[secupgrade.Manager]string{
	secupgrade.ManagerNPM: "npm",
	secupgrade.ManagerGo:  "go",
}

// upgradeLookupFiles are the lock files a lookup reads, per manager, from
// the finding's folder at HEAD.
var upgradeLookupFiles = map[secupgrade.Manager][]string{
	secupgrade.ManagerNPM: {"package-lock.json"},
	secupgrade.ManagerGo:  {"go.mod", "go.sum"},
	secupgrade.ManagerUV:  {"uv.lock"},
}

// lockFilesAt reads a manager's lock files from HEAD (a missing one is
// absent).
func lockFilesAt(ctx context.Context, root, sub string, m secupgrade.Manager) map[string][]byte {
	out := map[string][]byte{}
	for _, name := range upgradeLookupFiles[m] {
		rel := name
		if sub != "." {
			rel = sub + "/" + name
		}
		b, err := trialGit(ctx, root, "show", "HEAD:"+rel)
		if err == nil && len(b) <= secupgrade.MaxLockBytes {
			out[name] = b
		}
	}
	return out
}

// lookupKey names a stored lookup: the finding and its lock files' bytes.
func lookupKey(f secupgrade.Finding, files map[string][]byte) string {
	h := sha256.New()
	fj, _ := json.Marshal(f)
	h.Write(fj)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(h, "\x00%s\x00%d\x00", n, len(files[n]))
		h.Write(files[n])
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func (u *upgradeTrialRunner) lookupDir() string {
	return filepath.Join(u.observerDir, upgradeLookupDirName)
}

// readLookup reads a stored lookup, nil when there is none.
func (u *upgradeTrialRunner) readLookup(key string) *secupgrade.Lookup {
	b, err := readRegularCapped(filepath.Join(u.lookupDir(), key+".json"), upgradeTrialRecordMax)
	if err != nil {
		return nil
	}
	var lk secupgrade.Lookup
	if json.Unmarshal(b, &lk) != nil {
		return nil
	}
	return &lk
}

// writeLookup stores a lookup (0600, through a temporary file and a
// rename).
func (u *upgradeTrialRunner) writeLookup(key string, lk secupgrade.Lookup) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := os.MkdirAll(u.lookupDir(), 0o700); err != nil {
		return fmt.Errorf("upgrade lookup: %w", err)
	}
	b, err := json.MarshalIndent(lk, "", "  ")
	if err != nil {
		return fmt.Errorf("upgrade lookup: %w", err)
	}
	tmp, err := os.CreateTemp(u.lookupDir(), ".lookup-*")
	if err != nil {
		return fmt.Errorf("upgrade lookup: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("upgrade lookup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("upgrade lookup: %w", err)
	}
	return os.Rename(tmp.Name(), filepath.Join(u.lookupDir(), key+".json"))
}

// indirect is the plan's part for a package pulled in by others: the
// chains the lock file shows (npm, uv) or the stored lookup's (Go), and
// the stored lookup of this lock file.
func (u *upgradeTrialRunner) indirect(ctx context.Context, root, sub string, f secupgrade.Finding, o secupgrade.Offer) *dashapi.UpgradeIndirect {
	in := &dashapi.UpgradeIndirect{NeedsLookup: secupgrade.NeedsLookup(o), Notice: upgradeLookupNotice}
	files := lockFilesAt(ctx, root, sub, o.Manager)
	var ch secupgrade.Chains
	switch o.Manager {
	case secupgrade.ManagerNPM:
		ch, _ = secupgrade.NPMChains(files["package-lock.json"], f.Name, f.Version)
	case secupgrade.ManagerUV:
		ch, _ = secupgrade.UVChains(files["uv.lock"], f.Name, f.Version)
	}
	if in.NeedsLookup {
		in.Lookup = u.readLookup(lookupKey(f, files))
		if in.Lookup != nil && o.Manager == secupgrade.ManagerGo {
			ch = in.Lookup.Chains
		}
	}
	in.Chains, in.Capped, in.Direct = ch.Shown(), ch.Capped, ch.Direct()
	if in.Chains == nil {
		in.Chains = []secupgrade.Chain{}
	}
	if in.Direct == nil {
		in.Direct = []secupgrade.Pkg{}
	}
	return in
}

// Lookup implements dashapi.UpgradeTrials.
func (u *upgradeTrialRunner) Lookup(ctx context.Context, root string, f secupgrade.Finding) (dashapi.UpgradeTrialPlan, error) {
	pl, _, err := u.plan(ctx, root, f, "")
	if err != nil {
		return pl, err
	}
	if !pl.Offered {
		return pl, fmt.Errorf("%w: %s", dashapi.ErrUpgradeTrialNotOffered, pl.Reason)
	}
	if pl.Indirect == nil || !pl.Indirect.NeedsLookup {
		return pl, fmt.Errorf("%w: nothing to look up for this finding", dashapi.ErrUpgradeTrialNotOffered)
	}
	if !pl.Indirect.LookupReady {
		if u.busy.Load() {
			return pl, dashapi.ErrUpgradeTrialBusy
		}
		return pl, fmt.Errorf("%w: %s", dashapi.ErrUpgradeTrialUnavailable, pl.Indirect.LookupNotReady)
	}
	if !u.busy.CompareAndSwap(false, true) {
		return pl, dashapi.ErrUpgradeTrialBusy
	}
	lk, key, err := u.runLookup(ctx, root, f, pl)
	u.busy.Store(false)
	if err != nil {
		return pl, err
	}
	if err := u.writeLookup(key, lk); err != nil {
		return pl, err
	}
	out, _, err := u.plan(ctx, root, f, "")
	return out, err
}

// lookupRun is one lookup's boxes: their folder, environment and hosts.
type lookupRun struct {
	u     *upgradeTrialRunner
	rt    *sandboxRuntime
	ws    preparedWorkspace
	box   trialBox
	hosts []string
}

// run runs one command in the lookup folder (or a folder under it) and
// returns its whole output; an error is a box that could not start.
func (l lookupRun) run(ctx context.Context, dir, command string) (stepResult, error) {
	return l.u.boxRun(ctx, l.rt, l.ws, dir, command, l.box, l.hosts, l.u.limits(), upgradeLookupOutputMax)
}

// runLookup reads the registry in boxes and answers each direct package.
func (u *upgradeTrialRunner) runLookup(ctx context.Context, root string, f secupgrade.Finding, pl dashapi.UpgradeTrialPlan) (secupgrade.Lookup, string, error) {
	sub := pl.Plan.Subdir
	files := lockFilesAt(ctx, root, sub, pl.Plan.Manager)
	key := lookupKey(f, files)
	rt := u.runtimeNow()
	if rt == nil {
		return secupgrade.Lookup{}, key, fmt.Errorf("%w: sandboxed terminals were turned off", dashapi.ErrUpgradeTrialUnavailable)
	}
	id, err := newWorkspaceID()
	if err != nil {
		return secupgrade.Lookup{}, key, err
	}
	runDir := filepath.Join(rt.managedRoot, id)
	dir := filepath.Join(runDir, "lookup")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return secupgrade.Lookup{}, key, fmt.Errorf("upgrade lookup: make its folder: %w", err)
	}
	defer func() { _ = removeTrialCopy(runDir) }()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return secupgrade.Lookup{}, key, err
	}
	if err := workspace.ValidateManagedWorkspace(resolved, rt.managedRoot); err != nil {
		return secupgrade.Lookup{}, key, err
	}
	box, err := trialBoxEnv(ctx, root, pl.Plan, filepath.Join(runDir, "cache"), u.observerDir)
	if err != nil {
		return secupgrade.Lookup{}, key, err
	}
	// No toolchain download, no workspace file above the folder, and the
	// graph may fill a go.sum that lacks a line.
	box.env = setEnvVars(box.env, "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=-modcacherw -mod=mod")
	l := lookupRun{u: u, rt: rt, ws: preparedWorkspace{id: id, dir: resolved}, box: box, hosts: pl.Hosts}
	public := func(string) bool { return false }
	if upgradeLookupPublic != nil {
		if p := upgradeLookupPublic(root, filepath.Join(root, filepath.FromSlash(sub)), upgradeLookupEco[pl.Plan.Manager]); p != nil {
			public = p
		}
	}
	switch pl.Plan.Manager {
	case secupgrade.ManagerNPM:
		lk := u.npmLookup(ctx, l, f, files, public)
		return lk, key, nil
	case secupgrade.ManagerGo:
		lk := u.goLookup(ctx, l, f, files, filepath.Join(runDir, "cache", "gomod"), public)
		return lk, key, nil
	}
	return secupgrade.Lookup{}, key, fmt.Errorf("%w: no lookup for %s", dashapi.ErrUpgradeTrialNotOffered, pl.Plan.Manager)
}

// lookupFailed is a lookup that could not answer: every direct package
// reads "could not tell" with the reason.
func lookupFailed(ch secupgrade.Chains, note string) secupgrade.Lookup {
	lk := secupgrade.Lookup{Chains: ch, Note: "Could not tell: " + note + "."}
	for _, d := range ch.Direct() {
		lk.Answers = append(lk.Answers, secupgrade.Answer{Direct: d, Kind: secupgrade.AnswerUnknown, Words: lk.Note})
	}
	return lk
}

// boxFailure is one plain reason a lookup box failed, with the end of its
// error output.
func boxFailure(what string, res stepResult) string {
	tail := strings.TrimSpace(res.out)
	if len(tail) > 300 {
		tail = "..." + tail[len(tail)-300:]
	}
	switch {
	case res.timedOut:
		return what + " took longer than the step time limit"
	case res.overflow:
		return what + " printed more than the lookup keeps"
	case tail != "":
		return fmt.Sprintf("%s failed (exit %d): %s", what, res.exit, tail)
	}
	return fmt.Sprintf("%s failed (exit %d)", what, res.exit)
}

// npmLookup reads each package of the chains with npm view in one box.
func (u *upgradeTrialRunner) npmLookup(ctx context.Context, l lookupRun, f secupgrade.Finding, files map[string][]byte, public func(string) bool) secupgrade.Lookup {
	ch, ok := secupgrade.NPMChains(files["package-lock.json"], f.Name, f.Version)
	if !ok {
		return lookupFailed(ch, "package-lock.json is not a version 2 or 3 lock file")
	}
	if len(ch.Chains) == 0 {
		return secupgrade.Lookup{Chains: ch, Note: "Could not tell: package-lock.json shows no package of the project that brings in " + f.Name + " " + f.Version + "."}
	}
	script, _ := secupgrade.NPMLookupScript(f, ch, public)
	res, err := l.run(ctx, l.ws.dir, script)
	if err != nil {
		return lookupFailed(ch, "the lookup sandbox did not start: "+err.Error())
	}
	if res.timedOut || res.overflow {
		return lookupFailed(ch, boxFailure("npm view", res))
	}
	info := secupgrade.ParseNPMLookup(res.stdout)
	return secupgrade.Lookup{Chains: ch, Answers: secupgrade.NPMAnswers(f, ch, info, public)}
}

// goLookup reads the module graph, the direct modules' releases and the
// newer releases' go.mod files, in three boxes.
func (u *upgradeTrialRunner) goLookup(ctx context.Context, l lookupRun, f secupgrade.Finding, files map[string][]byte, modCache string, public func(string) bool) secupgrade.Lookup {
	gomod := files["go.mod"]
	reqs, ok := secupgrade.GoRequires(gomod)
	if !ok {
		return lookupFailed(secupgrade.Chains{}, "go.mod does not read")
	}
	paths := make([]string, 0, len(reqs))
	for p := range reqs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if !secupgrade.ValidGoPath(p) || !public(p) {
			return lookupFailed(secupgrade.Chains{}, "go.mod requires "+p+", a private module, so the module graph was not read")
		}
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(l.ws.dir, name), b, 0o600); err != nil {
			return lookupFailed(secupgrade.Chains{}, "could not place "+name+" in the lookup folder")
		}
	}
	res, err := l.run(ctx, l.ws.dir, secupgrade.GoGraphScript)
	if err != nil {
		return lookupFailed(secupgrade.Chains{}, "the lookup sandbox did not start: "+err.Error())
	}
	if res.exit != 0 || res.timedOut || res.overflow {
		return lookupFailed(secupgrade.Chains{}, boxFailure("go mod graph", res))
	}
	ch, _ := secupgrade.GoChains(string(res.stdout), gomod, f.Name, f.Version)
	if len(ch.Chains) == 0 {
		return secupgrade.Lookup{Chains: ch, Note: "Could not tell: the module graph shows no module of the project that brings in " + f.Name + "."}
	}
	// The releases and go.mod files are read outside the module, in a
	// folder of their own.
	q := filepath.Join(l.ws.dir, "q")
	if err := os.MkdirAll(q, 0o700); err != nil {
		return lookupFailed(ch, "could not make the query folder")
	}
	var direct []string
	for _, d := range ch.Direct() {
		direct = append(direct, d.Name)
	}
	res, err = l.run(ctx, q, secupgrade.GoVersionsScript(direct))
	if err != nil {
		return lookupFailed(ch, "the lookup sandbox did not start: "+err.Error())
	}
	if res.exit != 0 || res.timedOut || res.overflow {
		return lookupFailed(ch, boxFailure("go list -m -versions", res))
	}
	versions := map[string][]string{}
	for _, m := range secupgrade.ParseGoList(res.stdout) {
		versions[m.Path] = m.Versions
	}
	type cands struct {
		list []string
		more bool
	}
	byDirect := map[string]cands{}
	var want []secupgrade.Pkg
	for _, d := range ch.Direct() {
		list, more := secupgrade.GoCandidates(d, versions[d.Name])
		byDirect[d.Name] = cands{list, more}
		for _, v := range list {
			want = append(want, secupgrade.Pkg{Name: d.Name, Version: v})
		}
	}
	mods := map[string]map[string][]byte{}
	if len(want) > 0 {
		res, err = l.run(ctx, q, secupgrade.GoModsScript(want))
		if err != nil {
			return lookupFailed(ch, "the lookup sandbox did not start: "+err.Error())
		}
		if res.timedOut || res.overflow {
			return lookupFailed(ch, boxFailure("go list -m", res))
		}
		for _, m := range secupgrade.ParseGoList(res.stdout) {
			b, ok := readCachedGoMod(modCache, m.GoMod)
			if !ok {
				continue
			}
			if mods[m.Path] == nil {
				mods[m.Path] = map[string][]byte{}
			}
			mods[m.Path][m.Version] = b
		}
	}
	lk := secupgrade.Lookup{Chains: ch}
	for _, d := range ch.Direct() {
		c := byDirect[d.Name]
		lk.Answers = append(lk.Answers, secupgrade.GoAnswer(f, d, c.list, c.more, mods[d.Name]))
	}
	return lk
}

// readCachedGoMod reads a go.mod file the lookup box downloaded: only a
// regular file under the lookup's own module cache.
func readCachedGoMod(cache, p string) ([]byte, bool) {
	if p == "" || !filepath.IsAbs(p) {
		return nil, false
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, false
	}
	base, err := filepath.EvalSymlinks(cache)
	if err != nil || !strings.HasPrefix(real, base+string(filepath.Separator)) {
		return nil, false
	}
	b, err := readRegularCapped(real, secupgrade.MaxManifestBytes)
	return b, err == nil
}
